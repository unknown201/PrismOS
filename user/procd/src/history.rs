//! Placement history (One-machine proposal W4): how each workload did on each node, so the
//! machine places and moves it by experience, not only by the load of the moment.
//!
//! One store node per (workload, node) at `/var/placement/<workload>/<node>`, tagged
//! `placement-history history-of:<workload> backup` (it outlives the node it describes):
//! `key=value` lines. The leader counts starts, crashes (an instance that ended without a
//! `stop`) and node losses; the node running an instance adds its run time, CPU time and
//! memory every half minute; a move records its pause on the destination. Counts and
//! totals only: nodes' clocks are their own, so nothing here is a timestamp.

use alloc::string::{String, ToString};
use alloc::vec::Vec;

use prism_abi::procd;
use prism_rt::{sys, thread};
use prism_store::Cluster;
use spin::Mutex;

/// How often a node adds its instances' run time and CPU time.
pub const SAMPLE_MS: u64 = 30_000;
/// Profiles are re-read from the store at most this often (the mover asks every window).
const CACHE_MS: u64 = 30_000;

fn store() -> Cluster {
    Cluster::new(crate::STORE, crate::FABRIC)
}

/// One workload on one node.
#[derive(Clone, Default, Debug)]
pub struct Rec {
    pub node: String,
    pub runs: u64,
    pub crashes: u64,
    pub lost: u64,
    pub moves_in: u64,
    pub run_s: u64,
    pub cpu_ms: u64,
    pub mem_kib: u64,
    pub move_ms: u64,
}

impl Rec {
    fn parse(node: &str, text: &str) -> Rec {
        let mut r = Rec { node: String::from(node), ..Rec::default() };
        for l in text.lines() {
            let Some((k, v)) = l.split_once('=') else { continue };
            let v: u64 = v.trim().parse().unwrap_or(0);
            match k.trim() {
                "runs" => r.runs = v,
                "crashes" => r.crashes = v,
                "lost" => r.lost = v,
                "moves_in" => r.moves_in = v,
                "run_s" => r.run_s = v,
                "cpu_ms" => r.cpu_ms = v,
                "mem_kib" => r.mem_kib = v,
                "move_ms" => r.move_ms = v,
                _ => {}
            }
        }
        r
    }

    fn text(&self) -> String {
        alloc::format!(
            "runs={}\ncrashes={}\nlost={}\nmoves_in={}\nrun_s={}\ncpu_ms={}\nmem_kib={}\nmove_ms={}\n",
            self.runs, self.crashes, self.lost, self.moves_in, self.run_s, self.cpu_ms, self.mem_kib, self.move_ms
        )
    }
}

fn path(workload: &str, node: &str) -> String {
    alloc::format!("/var/placement/{workload}/{node}")
}

/// Change one record (made when new).
pub fn update(workload: &str, node: &str, f: impl FnOnce(&mut Rec)) {
    let s = store();
    let p = path(workload, node);
    let mut r = match s.read_path(&p) {
        Ok(Some(b)) => Rec::parse(node, &String::from_utf8_lossy(&b)),
        _ => Rec { node: String::from(node), ..Rec::default() },
    };
    f(&mut r);
    let tag = alloc::format!("history-of:{workload}");
    let _ = s.write_path(&p, &["placement-history", &tag, "backup"], r.text().as_bytes());
    CACHE.lock().retain(|(w, _, _)| w != workload);
}

/// Everything known about a workload, one record per node it ran on.
#[derive(Clone, Default)]
pub struct Profile {
    pub recs: Vec<Rec>,
}

static CACHE: Mutex<Vec<(String, u64, Profile)>> = Mutex::new(Vec::new());

pub fn profile(workload: &str) -> Profile {
    let now = sys::uptime_ms();
    if let Some((_, at, p)) = CACHE.lock().iter().find(|(w, _, _)| w == workload)
        && now < at + CACHE_MS
    {
        return p.clone();
    }
    let s = store();
    let mut recs: Vec<Rec> = Vec::new();
    // Originals first; a backup copy stands in for a record whose node is gone.
    for q in ["placement-history -backup-copy", "placement-history backup-copy"] {
        for id in s.find(&alloc::format!("{q} history-of:{workload}")).unwrap_or_default() {
            let Ok(st) = s.stat(id) else { continue };
            let Some(alias) = st.aliases.first().cloned().or_else(|| st.tag_value("backup-alias").map(String::from)) else { continue };
            let node = alias.rsplit('/').next().unwrap_or("").to_string();
            if node.is_empty() || recs.iter().any(|r| r.node == node) {
                continue;
            }
            if let Ok(b) = s.read_all(id) {
                recs.push(Rec::parse(&node, &String::from_utf8_lossy(&b)));
            }
        }
    }
    let p = Profile { recs };
    let mut c = CACHE.lock();
    c.retain(|(w, _, _)| w != workload);
    c.push((String::from(workload), now, p.clone()));
    p
}

impl Profile {
    pub fn on(&self, node: &str) -> Option<&Rec> {
        self.recs.iter().find(|r| r.node == node)
    }

    /// Its average CPU use while running (percent of a node), over every node.
    pub fn cpu_pct(&self) -> u64 {
        let (cpu, run) = self.recs.iter().fold((0, 0), |(c, r), x| (c + x.cpu_ms, r + x.run_s));
        cpu.checked_div(run * 10).unwrap_or(0).min(100)
    }

    /// The most memory it was seen to use (MiB).
    pub fn mem_mib(&self) -> u64 {
        self.recs.iter().map(|r| r.mem_kib).max().unwrap_or(0).div_ceil(1024)
    }

    /// The longest pause a move of it took (ms), if it ever moved.
    pub fn move_ms(&self) -> Option<u64> {
        self.recs.iter().map(|r| r.move_ms).filter(|&m| m > 0).max()
    }

    /// What its past on `node` adds to that node's score, and why.
    pub fn adjust(&self, node: &str) -> (i64, String) {
        let Some(r) = self.on(node) else { return (0, String::new()) };
        let mut score = 0i64;
        let mut why: Vec<String> = Vec::new();
        // Arriving by a move is a run there too.
        let runs = (r.runs + r.moves_in).max(r.crashes).max(1);
        if r.crashes > 0 {
            // A crash weighs less the more often it ran there without one.
            let p = (400 * r.crashes / runs).min(600) as i64;
            score -= p;
            why.push(alloc::format!("crashed {} of {runs} runs here -{p}", r.crashes));
        } else if r.run_s >= 300 {
            score += 24;
            why.push(alloc::format!("ran here {} min without a crash +24", r.run_s / 60));
        }
        (score, why.join(", "))
    }
}

/// Every node: add its workload instances' run time, CPU time and memory to their records.
pub fn sample() {
    let me = crate::TABLE.lock().node.clone();
    let instances: Vec<(String, u64)> = crate::workload::rows().into_iter().filter_map(|r| r.instance.filter(|(n, _)| *n == me).map(|(_, p)| (r.name, p))).collect();
    let now = sys::uptime_ms();
    for (name, pid) in instances {
        let measured = {
            let mut t = crate::TABLE.lock();
            let Some(p) = t.procs.iter_mut().find(|p| p.pid == pid && p.state == procd::STATE_RUNNING) else { continue };
            let cpu_ms = thread::process_stats(p.cap).map(|(us, _)| us / 1000).unwrap_or(0);
            let pages = thread::process_info(p.cap).map(|(_, pg)| pg).unwrap_or(0);
            let (at, last_cpu) = p.sample;
            p.sample = (now, cpu_ms);
            // The first sample only starts the clock.
            (at != 0).then(|| ((now - at) / 1000, cpu_ms.saturating_sub(last_cpu), pages * 4))
        };
        if let Some((run_s, cpu_ms, mem_kib)) = measured
            && run_s > 0
        {
            update(&name, &me, |r| {
                r.run_s += run_s;
                r.cpu_ms += cpu_ms;
                r.mem_kib = r.mem_kib.max(mem_kib);
            });
        }
    }
}

/// `where <workload>`: its history, one line per node.
pub fn report(workload: &str) -> String {
    CACHE.lock().retain(|(w, _, _)| w != workload);
    let p = profile(workload);
    if p.recs.is_empty() {
        return alloc::format!("{workload}: no history yet");
    }
    let mut out = alloc::format!("{workload}: about {}% CPU, up to {} MiB", p.cpu_pct(), p.mem_mib());
    if let Some(m) = p.move_ms() {
        out.push_str(&alloc::format!(", a move pauses it up to {m} ms"));
    }
    out.push('\n');
    for r in &p.recs {
        let (adj, why) = p.adjust(&r.node);
        out.push_str(&alloc::format!(
            "  {}: {} run(s), {} crash(es), {} node loss(es), {} move(s) in, {} min, score {adj:+}{}{}\n",
            r.node,
            r.runs,
            r.crashes,
            r.lost,
            r.moves_in,
            r.run_s / 60,
            if why.is_empty() { "" } else { " (" },
            if why.is_empty() { String::new() } else { alloc::format!("{why})") },
        ));
    }
    out
}

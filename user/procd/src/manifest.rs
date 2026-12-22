//! Application manifests (spec Section 3.7): the subset of TOML we need, parsed by hand.
//! Supported: `[program]`, `[[component]]`, `[[network]]`, `key = "string"`, `key = ["a", "b"]`,
//! `key = true|false`, `key = 123`, `#` comments, and `[[component.share]]` (also written
//! `[[share]]`): a share the component above it declares (`name`, `mode = "ro"|"rw"`),
//! kept as a `share=<name>:<mode>` service entry. Anything else is ignored.

use alloc::string::String;
use alloc::vec::Vec;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Placement {
    Fixed,
    Hint,
    Auto,
}

#[derive(Clone, Debug)]
pub struct Component {
    pub name: String,
    pub binary: String,
    pub args: String,
    pub requires: Vec<String>,
    pub prefer: Vec<String>,
    pub placement: Placement,
    pub movable: bool,
    /// Local scheduler priority from `latency_class` (realtime 12, interactive 8, batch 4).
    pub priority: u64,
    /// Service endpoints to grant: `net`, `fabric`, `procd`, `pkgd` (console is always granted).
    /// Also carries the component's flavour: `linux` (run under `linuxd`), `rootfs=<file>`
    /// (its root file system archive), `trace` (log every syscall).
    pub services: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct Manifest {
    pub name: String,
    /// `program` (default), `command` (quiet: no start/exit log lines), `service`, ...
    pub kind: String,
    pub components: Vec<Component>,
    /// One instance for the whole machine, kept running by the leader (`singleton = true`).
    pub singleton: bool,
    /// The machine starts it without being asked (`autostart = true`, with `singleton`).
    pub autostart: bool,
    /// Its own network (One-machine W2): `dhcp`, `static <ip>/<prefix> [via <gateway>]` or
    /// `shared:<workload>`; empty = none (it may only connect out, through the node).
    pub network: String,
    /// Several networks (VLAN proposal V3): the `[[network]]` tables, in order (the first
    /// keeps the row's `mac`). Not together with `network`.
    pub networks: Vec<prism_netcfg::manifest::Network>,
    /// A workload that acts for the machine (`machine = true`: webd), not as a service
    /// principal of its own (gateway proposal G1).
    pub machine: bool,
    /// The tags a workload reads and writes besides its own name's (`reads = [...]`,
    /// `writes = [...]`).
    pub reads: Vec<String>,
    pub writes: Vec<String>,
    /// On the internal network: the services whose connections it accepts (`accept =
    /// ["gate"]`; none: any internal peer).
    pub accept: Vec<String>,
    /// The memory the workload's principal draws on, MiB (`memory = "6G"`): the budget
    /// procd makes for it on a node (ADR-018 step 3). None: authd's limit.
    pub memory_mib: Option<u64>,
    /// Store files the workload may have open at once (`open-files = 2048`), in place of
    /// `store::OPEN_FILES_DEFAULT`; at most `store::OPEN_FILES_MAX`.
    pub open_files: Option<u64>,
}

/// `"6G"`, `"512M"`, `"6GiB"`, `"1536MiB"`, `"1T"` (powers of 1024) in MiB; a bare number is
/// MiB.
pub fn parse_size_mib(s: &str) -> Option<u64> {
    let s = s.trim();
    let digits = s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len());
    let (n, unit) = s.split_at(digits);
    let n: u64 = n.parse().ok()?;
    let unit = unit.trim().trim_end_matches("iB").trim_end_matches('B');
    let mib = match unit {
        "" | "M" | "m" => n,
        "G" | "g" => n.checked_mul(1024)?,
        "T" | "t" => n.checked_mul(1024 * 1024)?,
        "K" | "k" => n.div_ceil(1024),
        _ => return None,
    };
    (mib > 0).then_some(mib)
}

/// Marks a component that said `abi = "native"`, until the program's flavour is applied.
const NATIVE: &str = "abi=native";

impl Manifest {
    /// A program without a manifest: one auto-placed component running the binary.
    pub fn single(program: &str, args: &str) -> Manifest {
        Manifest {
            name: String::from(program),
            kind: String::from("program"),
            singleton: false,
            autostart: false,
            network: String::new(),
            networks: Vec::new(),
            machine: false,
            reads: Vec::new(),
            writes: Vec::new(),
            accept: Vec::new(),
            memory_mib: None,
            open_files: None,
            components: alloc::vec![Component {
                name: String::from(program),
                binary: String::from(program),
                args: String::from(args),
                requires: Vec::new(),
                prefer: Vec::new(),
                placement: Placement::Auto,
                movable: true,
                priority: 8,
                services: Vec::new(),
            }],
        }
    }

    pub fn parse(program: &str, text: &str) -> Result<Manifest, String> {
        let mut m = Manifest {
            name: String::from(program),
            kind: String::from("program"),
            components: Vec::new(),
            singleton: false,
            autostart: false,
            network: String::new(),
            networks: Vec::new(),
            machine: false,
            reads: Vec::new(),
            writes: Vec::new(),
            accept: Vec::new(),
            memory_mib: None,
            open_files: None,
        };
        #[derive(PartialEq)]
        enum Section {
            None,
            Program,
            Component,
            Network,
            Share,
            Other,
        }
        let mut section = Section::None;
        let mut program_services: Vec<String> = Vec::new();
        let mut program_requires: Vec<String> = Vec::new();
        for (lineno, raw) in text.lines().enumerate() {
            let line = raw.split('#').next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }
            if let Some(h) = line.strip_prefix("[[").and_then(|l| l.strip_suffix("]]")) {
                section = if h.trim() == "component" {
                    m.components.push(Component {
                        name: String::new(),
                        binary: String::new(),
                        args: String::new(),
                        requires: Vec::new(),
                        prefer: Vec::new(),
                        placement: Placement::Auto,
                        movable: true,
                        priority: 8,
                        services: Vec::new(),
                    });
                    Section::Component
                } else if h.trim() == "network" {
                    m.networks.push(prism_netcfg::manifest::Network::default());
                    Section::Network
                } else if h.trim() == "component.share" || h.trim() == "share" {
                    let Some(c) = m.components.last_mut() else {
                        return Err(alloc::format!("line {}: [[component.share]] before any [[component]]", lineno + 1));
                    };
                    c.services.push(String::from("share=:ro"));
                    Section::Share
                } else {
                    Section::Other
                };
                continue;
            }
            if let Some(h) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
                section = if h.trim() == "program" { Section::Program } else { Section::Other };
                continue;
            }
            let Some((key, value)) = line.split_once('=') else {
                return Err(alloc::format!("line {}: expected key = value", lineno + 1));
            };
            let key = key.trim();
            let value = value.trim();
            match section {
                Section::Program => match key {
                    "name" => m.name = parse_string(value).unwrap_or_else(|| String::from(program)),
                    "services" => {
                        for service in parse_array(value) {
                            service_name(&service)?;
                            if !program_services.contains(&service) { program_services.push(service); }
                        }
                    },
                    "requires" => program_requires = parse_array(value),
                    "kind" => m.kind = parse_string(value).unwrap_or_else(|| String::from("program")),
                    "singleton" => m.singleton = value == "true",
                    "autostart" => m.autostart = value == "true",
                    "network" => m.network = parse_string(value).unwrap_or_default(),
                    "machine" => m.machine = value == "true",
                    // It may make memory executable in itself (a language runtime that
                    // compiles as it runs): ProcFlags::JIT for its native components.
                    // `jit = "write-execute"` also lets that memory be writable at the
                    // same time (ProcFlags::JIT_WX: V8 patches its code pages in place).
                    // `rights = "caller"`: a tool that stands between a program and what
                    // the tool starts for it (`sh -c`, `env`, `xargs`). It asks for nothing
                    // itself: started by a program it holds the inheritable rights that
                    // program holds, and it is never started on its own (review 4, M12).
                    "rights" => {
                        if parse_string(value).as_deref() != Some("caller") {
                            return Err(alloc::format!("line {}: rights is \"caller\"", lineno + 1));
                        }
                        if !program_services.iter().any(|p| p == AS_CALLER) {
                            program_services.push(String::from(AS_CALLER));
                        }
                    }
                    "jit" => {
                        let wx = parse_string(value).as_deref() == Some("write-execute");
                        if value != "true" && value != "false" && !wx {
                            return Err(alloc::format!("line {}: jit is true or \"write-execute\"", lineno + 1));
                        }
                        for s in ["jit", "jit-wx"] {
                            if (value == "true" || wx) && (s == "jit" || wx) && !program_services.iter().any(|p| p == s) {
                                program_services.push(String::from(s));
                            }
                        }
                    }
                    "reads" => m.reads = parse_array(value),
                    "writes" => m.writes = parse_array(value),
                    "accept" => m.accept = parse_array(value),
                    "memory" => {
                        let v = parse_string(value).unwrap_or_else(|| String::from(value));
                        m.memory_mib = Some(parse_size_mib(&v).ok_or_else(|| alloc::format!("line {}: memory is a size such as \"6G\" or \"512M\"", lineno + 1))?);
                    }
                    "open-files" => {
                        let max = prism_abi::store::OPEN_FILES_MAX;
                        m.open_files = Some(value.trim().parse::<u64>().ok().filter(|n| (1..=max).contains(n)).ok_or_else(|| alloc::format!("line {}: open-files is a number from 1 to {max}", lineno + 1))?);
                    }
                    "abi" if parse_string(value).as_deref() == Some("linux") => program_services.push(String::from("linux")),
                    _ => {}
                },
                Section::Share => {
                    let c = m.components.last_mut().unwrap();
                    let entry = c.services.iter_mut().rev().find(|s| s.starts_with("share=")).unwrap();
                    let (name, mode) = entry["share=".len()..].split_once(':').map(|(n, m)| (String::from(n), String::from(m))).unwrap_or_default();
                    let v = parse_string(value).unwrap_or_default();
                    let (name, mode) = match key {
                        "name" => (v, mode),
                        "mode" if v == "ro" || v == "rw" => (name, v),
                        "mode" => return Err(alloc::format!("line {}: a share's mode is \"ro\" or \"rw\"", lineno + 1)),
                        _ => (name, mode),
                    };
                    *entry = alloc::format!("share={name}:{mode}");
                }
                Section::Network => {
                    let n = m.networks.last_mut().unwrap();
                    n.set(key, value).map_err(|e| alloc::format!("line {}: {e}", lineno + 1))?;
                }
                Section::Component => {
                    let c = m.components.last_mut().unwrap();
                    match key {
                        "name" => c.name = parse_string(value).unwrap_or_default(),
                        "binary" => c.binary = parse_string(value).unwrap_or_default(),
                        "args" => c.args = parse_string(value).unwrap_or_default(),
                        "requires" => c.requires = parse_array(value),
                        "services" => {
                            for service in parse_array(value) {
                                service_name(&service)?;
                                if !c.services.contains(&service) { c.services.push(service); }
                            }
                        },
                        "prefer" => c.prefer = parse_array(value),
                        "movable" => c.movable = value == "true",
                        "abi" => match parse_string(value).as_deref() {
                            Some("linux") => c.services.push(String::from("linux")),
                            // A native component of a Linux program (the recorder beside
                            // Frigate): the program's `abi = "linux"` is not its own.
                            Some("native") => c.services.push(String::from(NATIVE)),
                            _ => {}
                        },
                        "rootfs" => {
                            if let Some(f) = parse_string(value) {
                                c.services.push(alloc::format!("rootfs={f}"));
                            }
                        }
                        // A native component's own files (a tar archive installed beside
                        // it), shown to it read-only at /app; `app_digest` pins it as
                        // `rootfs_digest` pins a root file system.
                        "app" => {
                            if let Some(f) = parse_string(value) {
                                c.services.push(alloc::format!("app={f}"));
                            }
                        }
                        // Programs of its package that this component may become with
                        // `execve` when it is its workload's first process (names,
                        // separated by commas): they run with everything it was given.
                        "exec" => {
                            for f in parse_string(value).unwrap_or_default().split(',').map(str::trim).filter(|f| !f.is_empty()) {
                                c.services.push(alloc::format!("exec={f}"));
                            }
                        }
                        "app_digest" => {
                            let d = parse_string(value).unwrap_or_default();
                            if d.len() != 64 || !d.bytes().all(|b| b.is_ascii_hexdigit()) {
                                return Err(alloc::format!("line {}: app_digest is a 64-hex-digit BLAKE3 digest", lineno + 1));
                            }
                            c.services.push(alloc::format!("app-digest={}", d.to_ascii_lowercase()));
                        }
                        "rootfs_digest" => {
                            // The root file system's BLAKE3 (hex): procd refuses another.
                            let d = parse_string(value).unwrap_or_default();
                            if d.len() != 64 || !d.bytes().all(|b| b.is_ascii_hexdigit()) {
                                return Err(alloc::format!("line {}: rootfs_digest is a 64-hex-digit BLAKE3 digest", lineno + 1));
                            }
                            c.services.push(alloc::format!("rootfs-digest={}", d.to_ascii_lowercase()));
                        }
                        "mounts" => {
                            // `"/linux/path=/store/path [tags=a+b]"` or `"/linux/path=?query"`:
                            // the store seen from inside the Linux process (default `/data=/`).
                            for m in parse_array(value) {
                                c.services.push(alloc::format!("mount={m}"));
                            }
                        }
                        "ramdisk" => {
                            // Only these parts of the boot image (`ramdisk = ["ui/"]`): the
                            // gated `ramdisk` service, narrowed to the pages the entries under
                            // these prefixes span (procd: a FrameSub view).
                            for p in parse_array(value) {
                                if p.is_empty() || p.split('/').any(|x| x == "..") {
                                    return Err(alloc::format!("line {}: ramdisk entries are path prefixes in the boot image", lineno + 1));
                                }
                                c.services.push(alloc::format!("ramdisk-prefix={p}"));
                            }
                            if !c.services.iter().any(|s| s == "ramdisk") {
                                c.services.push(String::from("ramdisk"));
                            }
                        }
                        "trace" => {
                            if value == "true" {
                                c.services.push(String::from("trace"));
                            }
                        }
                        "linux_instance" => {
                            // A linuxd instance of its own (ADR-018) even while the node runs
                            // Linux programs under the node-wide linuxd (until S4.4).
                            if value == "true" {
                                c.services.push(String::from("linux-instance"));
                            }
                        }
                        "backup" => {
                            // What the component writes is backed up to another node.
                            if value == "true" {
                                c.services.push(String::from("backup"));
                            }
                        }
                        "latency_class" => {
                            c.priority = match parse_string(value).as_deref() {
                                Some("realtime") => 12,
                                Some("batch") => 4,
                                _ => 8,
                            }
                        }
                        "placement" => {
                            c.placement = match parse_string(value).as_deref() {
                                Some("fixed") => Placement::Fixed,
                                Some("hint") => Placement::Hint,
                                Some("auto") | None => Placement::Auto,
                                Some(other) => return Err(alloc::format!("line {}: unknown placement {other}", lineno + 1)),
                            }
                        }
                        _ => {}
                    }
                }
                _ => {}
            }
        }
        if !m.networks.is_empty() {
            if !m.network.trim().is_empty() {
                return Err(String::from("`network =` and [[network]] tables together: use one form"));
            }
            prism_netcfg::manifest::finish(&mut m.networks)?;
        }
        if m.components.iter().flat_map(|c| c.services.iter()).any(|s| s.starts_with("share=:")) {
            return Err(String::from("a [[component.share]] without a name"));
        }
        if m.components.is_empty() {
            // A manifest without components describes a single program of that name.
            m.components = Manifest::single(program, "").components;
        }
        if let Some(n) = m.open_files {
            for c in &mut m.components {
                c.services.push(alloc::format!("files={n}"));
            }
        }
        if let Some(mib) = m.memory_mib {
            // Every component's start sizes the principal's budget from it.
            for c in &mut m.components {
                c.services.push(alloc::format!("memory={mib}"));
            }
        }
        for c in &mut m.components {
            // Program-level services and flags apply to every component.
            let native = c.services.iter().any(|s| s == NATIVE);
            c.services.retain(|s| s != NATIVE);
            for s in &program_services {
                if !c.services.contains(s) && !(native && s == "linux") {
                    c.services.push(s.clone());
                }
            }
            for r in &program_requires {
                if !c.requires.contains(r) {
                    c.requires.push(r.clone());
                }
            }
            if c.binary.is_empty() {
                c.binary = c.name.clone();
            }
            if c.name.is_empty() {
                return Err(String::from("component without a name"));
            }
            if c.placement == Placement::Fixed || c.services.iter().any(|s| matches!(s.strip_suffix('?').unwrap_or(s), "gpu" | "gpu-buffer" | "gpu-detect")) {
                // A GPU context stays with its GPU. Everything else moves (W3): its services
                // are granted again on the destination (the store is one for the machine,
                // its network interface follows it, its own endpoint comes back empty), a
                // Linux program's state goes from one linuxd to the other, and its
                // connections are reset.
                c.movable = false;
            }
        }
        Ok(m)
    }
}

fn parse_string(v: &str) -> Option<String> {
    let v = v.trim();
    let inner = v.strip_prefix('"')?.strip_suffix('"')?;
    Some(String::from(inner))
}

fn parse_array(v: &str) -> Vec<String> {
    let v = v.trim();
    let Some(inner) = v.strip_prefix('[').and_then(|s| s.strip_suffix(']')) else {
        return Vec::new();
    };
    inner.split(',').filter_map(parse_string).filter(|s| !s.is_empty()).collect()
}

/// A service as a manifest may write it: a name of lower-case letters, digits and hyphens,
/// with at most one trailing `?` (optional, see `grant_services`).
fn service_name(service: &str) -> Result<(), String> {
    let name = service.strip_suffix('?').unwrap_or(service);
    if name.is_empty() || !name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-') {
        return Err(alloc::format!("`{service}` is not a service name"));
    }
    Ok(())
}

/// Which of a program's services its owner gets. `gated` services need the policy's leave
/// (`allowed`). One the owner may not use is left out, except that a program does not
/// start without a `machine` service it lists (the device or machine service it is for):
/// `Err` names it. A service written with a trailing `?` is optional: granted when the
/// policy allows it, left out otherwise, whatever kind it is; the program finds out when
/// it asks (a Linux program gets EACCES from the service's system call).
pub fn grant_services(services: &[String], gated: &[&str], machine: &[&str], allowed: impl Fn(&str) -> bool) -> Result<Vec<String>, String> {
    grant_services_asked(services, gated, machine, |s| Ok(allowed(s))).map_err(|r| match r {
        Refused::Needs(s) | Refused::Unanswered(s, _) => s,
    })
}

/// Why `grant_services_asked` refuses a run.
#[derive(Debug, PartialEq, Eq)]
pub enum Refused {
    /// A machine service the program lists and may not use.
    Needs(String),
    /// The policy could not be asked about this service (authd did not answer): the run is
    /// refused rather than started without it. A program missing a service it declares
    /// fails later in a way that names nothing (`user` printed `authd: InvalidCap`: its
    /// `auth` capability was never granted).
    Unanswered(String, String),
}

/// The entry `rights = "caller"` leaves among a program's services.
pub const AS_CALLER: &str = "as-caller";

/// `grant_services` with an `ask` that can fail: `Ok(false)` is the policy's no, `Err` is
/// no answer (which refuses the run, whatever kind the service is, unless it is optional).
pub fn grant_services_asked(services: &[String], gated: &[&str], machine: &[&str], ask: impl Fn(&str) -> Result<bool, String>) -> Result<Vec<String>, Refused> {
    let mut out = Vec::new();
    for s in services {
        let (name, optional) = match s.strip_suffix('?') {
            Some(name) => (name, true),
            None => (s.as_str(), false),
        };
        if !gated.contains(&name) {
            out.push(String::from(name));
            continue;
        }
        match ask(name) {
            Ok(true) => out.push(String::from(name)),
            Ok(false) if !optional && machine.contains(&name) => return Err(Refused::Needs(String::from(name))),
            Ok(false) => {}
            Err(why) if !optional => return Err(Refused::Unanswered(String::from(name), why)),
            Err(_) => {}
        }
    }
    Ok(out)
}

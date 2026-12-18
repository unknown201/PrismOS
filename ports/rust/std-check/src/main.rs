//! `run rust-std-check`: Rust's std on PrismOS's C library. One line per step and
//! `rust-std-check: OK` at the end (docs/proposals/2026-11-29-native-node.md).

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, mpsc};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use std::{env, fs, thread};

static FAILED: AtomicUsize = AtomicUsize::new(0);

fn step(what: &str, result: Result<String, String>) {
    match result {
        Ok(detail) => println!("rust-std-check: ok   {what}: {detail}"),
        Err(detail) => {
            FAILED.fetch_add(1, Ordering::Relaxed);
            println!("rust-std-check: FAIL {what}: {detail}");
        }
    }
}

fn e<T: std::fmt::Display>(what: &'static str) -> impl Fn(T) -> String {
    move |err| format!("{what}: {err}")
}

fn threads() -> Result<String, String> {
    // Eight threads add under a mutex and send on a channel; a condition variable
    // releases them together; thread-local storage is each thread's own.
    thread_local!(static MINE: std::cell::Cell<u64> = const { std::cell::Cell::new(0) });
    let total = Arc::new(Mutex::new(0u64));
    let gate = Arc::new((Mutex::new(false), Condvar::new()));
    let (tx, rx) = mpsc::channel();
    let handles: Vec<_> = (0..8u64)
        .map(|i| {
            let (total, gate, tx) = (total.clone(), gate.clone(), tx.clone());
            thread::Builder::new().name(format!("worker-{i}")).spawn(move || {
                let (lock, cv) = &*gate;
                let mut open = lock.lock().unwrap();
                while !*open {
                    open = cv.wait(open).unwrap();
                }
                drop(open);
                for _ in 0..10_000 {
                    *total.lock().unwrap() += 1;
                    MINE.with(|m| m.set(m.get() + 1));
                }
                tx.send((i, MINE.with(|m| m.get()), thread::current().name().map(str::to_owned))).unwrap();
                i * 2
            })
        })
        .collect::<Result<_, _>>()
        .map_err(e("spawn"))?;
    drop(tx);
    thread::sleep(Duration::from_millis(20));
    *gate.0.lock().unwrap() = true;
    gate.1.notify_all();
    let joined: u64 = handles.into_iter().map(|h| h.join().unwrap()).sum();
    let got: Vec<(u64, u64, Option<String>)> = rx.iter().collect();
    let sum = *total.lock().unwrap();
    if sum != 80_000 || joined != 56 || got.len() != 8 || got.iter().any(|(i, mine, name)| *mine != 10_000 || name.as_deref() != Some(&format!("worker-{i}"))) {
        return Err(format!("sum {sum}, joined {joined}, messages {got:?}"));
    }
    // A scoped thread borrows from this one, and a panic in a thread is its join's error.
    let mut local = [1, 2, 3];
    thread::scope(|s| {
        s.spawn(|| local.iter_mut().for_each(|x| *x *= 2));
    });
    Ok(format!("8 threads, sum {sum}, scoped {local:?}, {} CPUs", thread::available_parallelism().map_or(0, |n| n.get())))
}

fn files() -> Result<String, String> {
    let dir = env::temp_dir().join(format!("rust-std-check-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("a/b")).map_err(e("create_dir_all"))?;
    let file = dir.join("a/b/one.txt");
    fs::write(&file, b"first line\nsecond line\n").map_err(e("write"))?;
    let mut f = fs::OpenOptions::new().append(true).open(&file).map_err(e("open append"))?;
    writeln!(f, "third line").map_err(e("append"))?;
    f.sync_all().map_err(e("sync_all"))?;
    drop(f);
    let lines: Vec<String> = BufReader::new(fs::File::open(&file).map_err(e("open"))?).lines().collect::<Result<_, _>>().map_err(e("lines"))?;
    let meta = fs::metadata(&file).map_err(e("metadata"))?;
    let modified = meta.modified().map_err(e("modified"))?;
    let age = SystemTime::now().duration_since(modified).unwrap_or_default();
    let renamed = dir.join("a/two.txt");
    fs::rename(&file, &renamed).map_err(e("rename"))?;
    fs::copy(&renamed, dir.join("three.txt")).map_err(e("copy"))?;
    let mut names: Vec<String> = fs::read_dir(&dir).map_err(e("read_dir"))?.map(|d| d.map(|d| d.file_name().to_string_lossy().into_owned())).collect::<Result<_, _>>().map_err(e("read_dir entry"))?;
    names.sort();
    let gone = fs::metadata(&file).is_err();
    let copied = fs::read_to_string(dir.join("three.txt")).map_err(e("read_to_string"))?;
    fs::remove_dir_all(&dir).map_err(e("remove_dir_all"))?;
    if lines.len() != 3 || meta.len() != 34 || !meta.is_file() || names != ["a", "three.txt"] || !gone || copied.len() != 34 || dir.exists() || age > Duration::from_secs(60) {
        return Err(format!("lines {lines:?}, len {}, names {names:?}, gone {gone}, copied {}, age {age:?}", meta.len(), copied.len()));
    }
    Ok(format!("in {}: 34 bytes written, appended, renamed, copied, listed {names:?}, removed", dir.display()))
}

fn network() -> Result<String, String> {
    let listener = TcpListener::bind("127.0.0.1:0").map_err(e("bind"))?;
    let at = listener.local_addr().map_err(e("local_addr"))?;
    let server = thread::spawn(move || -> std::io::Result<usize> {
        let mut served = 0;
        for stream in listener.incoming().take(3) {
            let mut stream = stream?;
            let mut line = String::new();
            BufReader::new(stream.try_clone()?).read_line(&mut line)?;
            stream.write_all(line.to_uppercase().as_bytes())?;
            served += 1;
        }
        Ok(served)
    });
    let mut answers = Vec::new();
    for i in 0..3 {
        let mut c = TcpStream::connect(at).map_err(e("connect"))?;
        c.set_read_timeout(Some(Duration::from_secs(10))).map_err(e("set_read_timeout"))?;
        c.set_nodelay(true).map_err(e("set_nodelay"))?;
        writeln!(c, "hello {i}").map_err(e("send"))?;
        let mut answer = String::new();
        c.read_to_string(&mut answer).map_err(e("receive"))?;
        if c.peer_addr().map_err(e("peer_addr"))? != at {
            return Err("peer address".into());
        }
        answers.push(answer);
    }
    let served = server.join().unwrap().map_err(e("server"))?;
    let refused = TcpStream::connect_timeout(&at, Duration::from_secs(5)).is_err();
    if served != 3 || answers != ["HELLO 0\n", "HELLO 1\n", "HELLO 2\n"] {
        return Err(format!("served {served}, answers {answers:?}"));
    }
    Ok(format!("server on {at} answered 3 clients; closed listener refuses: {refused}"))
}

fn processes(me: &str) -> Result<String, String> {
    // A child with arguments, an environment variable and pipes on all three.
    let mut child = Command::new(me)
        .args(["child", "two words"])
        .env("RUST_STD_CHECK", "from the parent")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(e("spawn"))?;
    child.stdin.take().unwrap().write_all(b"to the child\n").map_err(e("write to child"))?;
    let out = child.wait_with_output().map_err(e("wait_with_output"))?;
    let (stdout, stderr) = (String::from_utf8_lossy(&out.stdout).into_owned(), String::from_utf8_lossy(&out.stderr).into_owned());
    if out.status.code() != Some(7) || stdout != "child: two words; from the parent; to the child\n" || stderr != "child: on stderr\n" {
        return Err(format!("status {:?}, stdout {stdout:?}, stderr {stderr:?}", out.status));
    }
    // One that is killed, and a program that is not there.
    let mut sleeper = Command::new(me).arg("sleep").stdout(Stdio::null()).spawn().map_err(e("spawn sleeper"))?;
    let running = sleeper.try_wait().map_err(e("try_wait"))?.is_none();
    sleeper.kill().map_err(e("kill"))?;
    let killed = sleeper.wait().map_err(e("wait"))?;
    let missing = Command::new("no-such-program-here").spawn().map(|_| ()).map_err(|err| err.kind());
    if !running || killed.success() || killed.code().is_some() || missing.is_ok() {
        return Err(format!("running {running}, killed {killed:?}, missing {missing:?}"));
    }
    Ok(format!("child exit 7 with its output; a killed child: {killed}; a missing program: {missing:?}"))
}

fn time() -> Result<String, String> {
    let (start, wall) = (Instant::now(), SystemTime::now());
    thread::sleep(Duration::from_millis(50));
    let slept = start.elapsed();
    let since = wall.duration_since(UNIX_EPOCH).map_err(e("before 1970"))?;
    let (tx, rx) = mpsc::channel::<()>();
    let waited = Instant::now();
    let timed_out = rx.recv_timeout(Duration::from_millis(30)).is_err();
    let waited = waited.elapsed();
    drop(tx);
    // (2026 or later, and the sleeps took about as long as asked.)
    if slept < Duration::from_millis(50) || slept > Duration::from_millis(500) || since.as_secs() < 1_767_000_000 || !timed_out || waited < Duration::from_millis(30) || waited > Duration::from_millis(500) {
        return Err(format!("slept {slept:?}, {} s since 1970, timed out {timed_out} after {waited:?}", since.as_secs()));
    }
    Ok(format!("slept {slept:?} of 50 ms, timed wait {waited:?} of 30 ms, {} s since 1970", since.as_secs()))
}

fn environment() -> Result<String, String> {
    let args: Vec<String> = env::args().collect();
    // SAFETY: no other thread runs here.
    unsafe { env::set_var("RUST_STD_CHECK_SET", "x y") };
    let set = env::var("RUST_STD_CHECK_SET").map_err(e("var"))?;
    unsafe { env::remove_var("RUST_STD_CHECK_SET") };
    let unset = env::var_os("RUST_STD_CHECK_SET").is_none();
    let cwd = env::current_dir().map_err(e("current_dir"))?;
    let count = env::vars().count();
    let (home, tmp) = (env::var("HOME").unwrap_or_default(), env::temp_dir());
    if args.is_empty() || set != "x y" || !unset || count == 0 {
        return Err(format!("args {args:?}, set {set:?}, unset {unset}, {count} variables"));
    }
    Ok(format!("args {args:?}, {count} variables, HOME {home:?}, temp {}, cwd {}", tmp.display(), cwd.display()))
}

fn main() {
    let args: Vec<String> = env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("child") => {
            let mut line = String::new();
            std::io::stdin().read_line(&mut line).unwrap();
            println!("child: {}; {}; {}", args[2], env::var("RUST_STD_CHECK").unwrap_or_default(), line.trim_end());
            eprintln!("child: on stderr");
            std::process::exit(7);
        }
        Some("sleep") => {
            thread::sleep(Duration::from_secs(60));
            return;
        }
        _ => {}
    }
    step("threads", threads());
    step("std::fs", files());
    step("std::net", network());
    step("std::process", processes(&env::var("RUST_STD_CHECK_SELF").unwrap_or_else(|_| "rust-std-child".into())));
    step("time", time());
    step("env", environment());
    // A panic is caught as a failed thread's join where unwinding is built in; this
    // program aborts on panic, so only the hook is shown to run.
    std::panic::set_hook(Box::new(|_| ()));
    match FAILED.load(Ordering::Relaxed) {
        0 => println!("rust-std-check: OK"),
        n => println!("rust-std-check: {n} step(s) FAILED"),
    }
}

//! `run rust-tokio-check`: tokio's multi-threaded runtime on PrismOS's C library (epoll
//! through mio, its worker threads, its timer). `rust-tokio-check: OK` at the end.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{Semaphore, mpsc};

async fn tcp() -> Result<String, String> {
    let listener = TcpListener::bind("127.0.0.1:0").await.map_err(|e| format!("bind: {e}"))?;
    let at = listener.local_addr().map_err(|e| format!("local_addr: {e}"))?;
    let served = Arc::new(AtomicUsize::new(0));
    let count = served.clone();
    let server = tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener.accept().await else { break };
            let count = count.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 256];
                while let Ok(n) = s.read(&mut buf).await {
                    if n == 0 || s.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
                count.fetch_add(1, Ordering::Relaxed);
            });
        }
    });
    // 32 clients at once, each sending 20 messages and reading them back.
    let mut clients = Vec::new();
    for i in 0..32u32 {
        clients.push(tokio::spawn(async move {
            let mut c = TcpStream::connect(at).await.map_err(|e| format!("connect: {e}"))?;
            for j in 0..20u32 {
                let msg = format!("client {i} message {j}");
                c.write_all(msg.as_bytes()).await.map_err(|e| format!("write: {e}"))?;
                let mut back = vec![0u8; msg.len()];
                c.read_exact(&mut back).await.map_err(|e| format!("read: {e}"))?;
                if back != msg.as_bytes() {
                    return Err(format!("client {i}: echo differs"));
                }
            }
            c.shutdown().await.map_err(|e| format!("shutdown: {e}"))?;
            Ok::<_, String>(())
        }));
    }
    for c in clients {
        c.await.map_err(|e| format!("join: {e}"))??;
    }
    let until = Instant::now() + Duration::from_secs(10);
    while served.load(Ordering::Relaxed) < 32 && Instant::now() < until {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    server.abort();
    match served.load(Ordering::Relaxed) {
        32 => Ok(format!("an echo server on {at} served 32 clients at once, 20 messages each")),
        n => Err(format!("the server finished {n} of 32 connections")),
    }
}

async fn udp() -> Result<String, String> {
    let a = UdpSocket::bind("127.0.0.1:0").await.map_err(|e| format!("bind: {e}"))?;
    let b = UdpSocket::bind("127.0.0.1:0").await.map_err(|e| format!("bind: {e}"))?;
    let at_b = b.local_addr().map_err(|e| format!("local_addr: {e}"))?;
    a.send_to(b"ping", at_b).await.map_err(|e| format!("send_to: {e}"))?;
    let mut buf = [0u8; 16];
    let (n, from) = tokio::time::timeout(Duration::from_secs(10), b.recv_from(&mut buf)).await.map_err(|_| "recv_from timed out".to_string())?.map_err(|e| format!("recv_from: {e}"))?;
    if &buf[..n] != b"ping" {
        return Err("datagram differs".into());
    }
    Ok(format!("a datagram from {from}"))
}

async fn tasks() -> Result<String, String> {
    // Timers, a channel, a semaphore and work spread over the worker threads.
    let began = Instant::now();
    tokio::time::sleep(Duration::from_millis(50)).await;
    let slept = began.elapsed();
    let late = tokio::time::timeout(Duration::from_millis(20), tokio::time::sleep(Duration::from_secs(5))).await.is_err();
    let (tx, mut rx) = mpsc::channel::<u64>(8);
    let gate = Arc::new(Semaphore::new(4));
    let mut threads = std::collections::HashSet::new();
    let mut workers = Vec::new();
    for i in 0..64u64 {
        let (tx, gate) = (tx.clone(), gate.clone());
        workers.push(tokio::spawn(async move {
            let _permit = gate.acquire().await.unwrap();
            tokio::task::yield_now().await;
            tx.send(i).await.unwrap();
            std::thread::current().id()
        }));
    }
    drop(tx);
    let mut sum = 0;
    while let Some(v) = rx.recv().await {
        sum += v;
    }
    for w in workers {
        threads.insert(w.await.map_err(|e| format!("join: {e}"))?);
    }
    let blocking = tokio::task::spawn_blocking(|| std::fs::read_dir(".").map(|d| d.count()).unwrap_or(0)).await.map_err(|e| format!("spawn_blocking: {e}"))?;
    // A task that panics is its join's error; the runtime goes on.
    let panicked = tokio::spawn(async { panic!("in a task") }).await.is_err();
    if sum != 2016 || slept < Duration::from_millis(50) || slept > Duration::from_millis(500) || !late || !panicked {
        return Err(format!("sum {sum}, slept {slept:?}, timeout {late}, panic caught {panicked}"));
    }
    Ok(format!("64 tasks on {} worker thread(s) through a channel and a semaphore; sleep 50 ms took {slept:?}; a timeout fires; a blocking call saw {blocking} entries; a panicking task is its join's error", threads.len()))
}

fn main() {
    std::panic::set_hook(Box::new(|_| ()));
    let rt = match tokio::runtime::Builder::new_multi_thread().worker_threads(4).enable_all().build() {
        Ok(rt) => rt,
        Err(e) => {
            println!("rust-tokio-check: FAIL runtime: {e}");
            return;
        }
    };
    let mut failed = 0;
    for (what, r) in [("tcp", rt.block_on(tcp())), ("udp", rt.block_on(udp())), ("tasks", rt.block_on(tasks()))] {
        match r {
            Ok(s) => println!("rust-tokio-check: ok   {what}: {s}"),
            Err(s) => {
                failed += 1;
                println!("rust-tokio-check: FAIL {what}: {s}");
            }
        }
    }
    rt.shutdown_timeout(Duration::from_secs(5));
    match failed {
        0 => println!("rust-tokio-check: OK"),
        n => println!("rust-tokio-check: {n} step(s) FAILED"),
    }
}

//! Native capability/transport acceptance for the restricted GPU buffer interface.
use crate::llm::gpu::{Frame, Gpu};
use alloc::string::String;
use prism_abi::{CapSlot, Rights, auth, gpu, gpu::buffer as p, slots};
use prism_rt::{cap, ipc, mem, thread};

struct Client(CapSlot);
impl Drop for Client {
    fn drop(&mut self) {
        let _ = ipc::Message::new(p::CLOSE).call(self.0);
        let _ = cap::delete(self.0);
    }
}

fn call(endpoint: CapSlot, message: ipc::Message<'static>) -> Result<ipc::Reply, String> {
    let r = message
        .call(endpoint)
        .map_err(|e| alloc::format!("GPU buffer IPC: {e:?}"))?;
    if r.label() != 0 {
        return Err(alloc::format!(
            "GPU buffer operation failed: errno {}",
            r.label()
        ));
    }
    Ok(r)
}

fn expected(endpoint: CapSlot, message: ipc::Message<'static>, error: u64) -> Result<(), String> {
    let r = message
        .call(endpoint)
        .map_err(|e| alloc::format!("GPU buffer IPC: {e:?}"))?;
    if r.label() == error {
        Ok(())
    } else {
        Err(alloc::format!(
            "GPU buffer: expected errno {error}, got {}",
            r.label()
        ))
    }
}

fn bind(endpoint: CapSlot) -> Result<Client, String> {
    bind_process(endpoint, slots::SELF_PROCESS)
}

fn bind_process(endpoint: CapSlot, process: CapSlot) -> Result<Client, String> {
    let r = call(
        endpoint,
        // Names another principal: gpud takes the owner from the capability's badge only
        // (the INFO check below wants the console's, who runs this).
        ipc::Message::new(p::BIND)
            .word(auth::P_NODE as u64)
            .cap(process),
    )?;
    r.caps()
        .first()
        .copied()
        .map(Client)
        .ok_or(String::from("GPU broker did not return a scoped endpoint"))
}

struct Process {
    cap: CapSlot,
    thread: Option<CapSlot>,
}
impl Drop for Process {
    fn drop(&mut self) {
        let _ = thread::process_destroy(self.cap);
        if let Some(t) = self.thread {
            let _ = cap::delete(t);
        }
        let _ = cap::delete(self.cap);
    }
}

fn process_death(endpoint: CapSlot, observer: &Client, has_device: bool) -> Result<(), String> {
    let before = call(observer.0, ipc::Message::new(p::INFO))?.word(3);
    let mut process = Process {
        cap: thread::process_create(prism_abi::ProcFlags::empty())
            .map_err(|e| alloc::format!("test process: {e:?}"))?,
        thread: None,
    };
    let code = Gpu::frame(4096)?;
    code.bytes()[..2].copy_from_slice(&[0xeb, 0xfe]); // A userspace spin, terminated by the test.
    let stack = Gpu::frame(4096)?;
    let ipc_page = Gpu::frame(4096)?;
    mem::map_into(
        process.cap,
        code.cap,
        0x400000,
        Rights::READ | Rights::EXEC,
        0,
        1,
    )
    .map_err(|e| alloc::format!("test code: {e:?}"))?;
    mem::map_into(process.cap, stack.cap, 0x800000, Rights::RW, 0, 1)
        .map_err(|e| alloc::format!("test stack: {e:?}"))?;
    let (child, _) = thread::create_indexed(process.cap, 0x400000, 0x801000, 0, ipc_page.cap)
        .map_err(|e| alloc::format!("test thread: {e:?}"))?;
    process.thread = Some(child);
    thread::start(child).map_err(|e| alloc::format!("start test thread: {e:?}"))?;
    let orphan = bind_process(endpoint, process.cap)?;
    call(orphan.0, ipc::Message::new(p::INFO))?;
    if has_device {
        call(orphan.0, ipc::Message::new(p::ALLOC).word(4096))?;
    }
    thread::process_destroy(process.cap)
        .map_err(|e| alloc::format!("destroy test process: {e:?}"))?;
    let deadline = prism_rt::sys::uptime_ms() + 1000;
    while thread::process_info(process.cap).is_ok_and(|(threads, _)| threads != 0) {
        if prism_rt::sys::uptime_ms() >= deadline {
            return Err(String::from("test process did not exit"));
        }
        prism_rt::sys::yield_now();
    }
    expected(orphan.0, ipc::Message::new(p::INFO), 9)?;
    if call(observer.0, ipc::Message::new(p::INFO))?.word(3) != before {
        return Err(String::from("exited GPU owner retained its quota charge"));
    }
    Ok(())
}

fn transfer(client: &Client, label: u64, buffer: u64, frame: &Frame) -> Result<(), String> {
    call(
        client.0,
        ipc::Message::new(label)
            .word(buffer)
            .word(0)
            .word(4096)
            .word(0)
            .cap(frame.cap),
    )
    .map(|_| ())
}

pub fn run(endpoint: CapSlot) -> Result<bool, String> {
    let a = bind(endpoint)?;
    let b = bind(endpoint)?;
    if cap::identify(a.0)
        .map_err(|e| alloc::format!("identify: {e:?}"))?
        .1
        .contains(Rights::DERIVE)
    {
        return Err(String::from("scoped GPU endpoint retained DERIVE"));
    }
    if let Ok(c) = cap::mint(0, a.0, 0, Rights::SEND | Rights::GRANT, 0) {
        let _ = cap::delete(c);
        return Err(String::from(
            "scoped GPU endpoint could mint privileged authority",
        ));
    }
    for label in [
        gpu::READ,
        gpu::WRITE,
        gpu::MEM_ALLOC,
        gpu::MEM_MAP,
        gpu::KERNEL_LOAD,
        gpu::LAUNCH_LIST,
        p::BIND,
    ] {
        expected(a.0, ipc::Message::new(label), 13)?;
    }
    let info = call(a.0, ipc::Message::new(p::INFO).word(0))?;
    if info.word(0) != p::VERSION
        || info.word(2) != auth::P_CONSOLE as u64
        || info.word(4) != p::OWNER_LIMIT
    {
        return Err(String::from(
            "GPU broker returned incorrect identity/version/limits",
        ));
    }
    let has_device = info.word(1) != 0;
    process_death(endpoint, &a, has_device)?;
    if has_device {
        let first = call(a.0, ipc::Message::new(p::ALLOC).word(4096))?.word(0);
        let frame = Gpu::frame(4096)?;
        for (i, byte) in frame.bytes().iter_mut().enumerate() {
            *byte = (i % 251) as u8;
        }
        transfer(&a, p::UPLOAD, first, &frame)?;
        frame.bytes().fill(0);
        transfer(&a, p::DOWNLOAD, first, &frame)?;
        if !frame
            .bytes()
            .iter()
            .enumerate()
            .all(|(i, byte)| *byte == (i % 251) as u8)
        {
            return Err(String::from("GPU broker transfer changed bytes"));
        }
        expected(
            b.0,
            ipc::Message::new(p::DOWNLOAD)
                .word(first)
                .word(0)
                .word(4096)
                .word(0)
                .cap(frame.cap),
            9,
        )?;
        // A read-only frame capability must not authorize device writes.
        let readonly = cap::copy(0, frame.cap, 0, Rights::READ | Rights::GRANT)
            .map_err(|e| alloc::format!("readonly frame: {e:?}"))?;
        let result = expected(
            a.0,
            ipc::Message::new(p::DOWNLOAD)
                .word(first)
                .word(0)
                .word(4096)
                .word(0)
                .cap(readonly),
            13,
        );
        let _ = cap::delete(readonly);
        result?;
        expected(
            a.0,
            ipc::Message::new(p::UPLOAD)
                .word(first)
                .word(u64::MAX)
                .word(1)
                .word(0)
                .cap(frame.cap),
            22,
        )?;
        call(a.0, ipc::Message::new(p::FREE).word(first))?;
        expected(a.0, ipc::Message::new(p::FREE).word(first), 9)?;
        let next = call(b.0, ipc::Message::new(p::ALLOC).word(4096))?.word(0);
        frame.bytes().fill(0xff);
        transfer(&b, p::DOWNLOAD, next, &frame)?;
        if !frame.bytes().iter().all(|v| *v == 0) {
            return Err(String::from("recycled GPU memory was not scrubbed"));
        }
        call(b.0, ipc::Message::new(p::FREE).word(next))?;
    } else {
        expected(a.0, ipc::Message::new(p::ALLOC).word(4096), 19)?;
    }
    call(a.0, ipc::Message::new(p::CLOSE))?;
    expected(a.0, ipc::Message::new(p::INFO), 9)?;
    expected(a.0, ipc::Message::new(p::CLOSE), 9)?;
    Ok(has_device)
}

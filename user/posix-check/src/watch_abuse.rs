//! `posix-check watch-abuse <folder> <watches> <changes>`: a client of the store that
//! takes as many change watches as it is given, makes changes they all see, and never
//! reads a notice (security review of the watches, finding C1). It talks to the store
//! itself: the C library's inotify has a limit of its own, which a hostile program would
//! not go through. It says what it got and then stays, holding the watches:
//! `watch-abuse: <made> of <asked> watches (first refusal: errno N), <changes> changes`.

use alloc::format;
use alloc::string::String;

use prism_abi::slots;
use prism_rt::ipc;
use prism_store::Store;

pub fn run(folder: &str, watches: usize, changes: usize) -> ! {
    let store = Store(slots::ARG6);
    let _ = store.mkdir(folder);
    let (mut made, mut refused) = (0, 0);
    for _ in 0..watches {
        // A notification each, as separate clients would hand over.
        let Ok(ntf) = ipc::notification_create() else { break };
        match store.watch(folder, ntf, 1) {
            Ok(_) => made += 1,
            Err(e) => {
                if refused == 0 {
                    refused = e.errno;
                }
            }
        }
    }
    // Long names, so that a notice costs what it may.
    let pad: String = core::iter::repeat_n('n', 180).collect();
    let mut done = 0;
    for i in 0..changes {
        if store.put(&[], Some(&format!("{folder}/{pad}-{i}")), true, b"x").is_ok() {
            done += 1;
        }
    }
    crate::say(&format!("watch-abuse: {made} of {watches} watches (first refusal: errno {refused}), {done} changes\n"));
    loop {
        crate::io::sleep_ms(1000);
    }
}

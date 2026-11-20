#![no_std]
#![no_main]

extern crate alloc;

#[allow(unused_imports)]
use prism_commands::{Console, cprint};

prism_rt::entry!(main);


fn main(_arg: u64) {
    let con = Console::new();
    #[allow(unused_variables)]
    let a = prism_commands::args();
    match a.trim() {
        "prof start" => match prism_rt::thread::prof(true) {
            Ok(()) => cprint!(&con, "profiling; `top prof stop` prints the report on the kernel console
"),
            Err(_) => cprint!(&con, "the profiler is not in this kernel (build it with PRISM_KERNEL_PROF=1)
"),
        },
        "prof stop" => {
            let _ = prism_rt::thread::prof(false);
        }
        _ => prism_commands::top(&con),
    }
}

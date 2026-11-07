//! Local buffer-broker acceptance, including nodes with no GPU.
#![no_std]
#![no_main]

extern crate alloc;

use prism_abi::slots;
use prism_commands::{Console, cprint};
prism_rt::entry!(main);

fn main(_: u64) {
    let con = Console::new();
    match prism_commands::gpu_buffer_test::run(slots::ARG7) {
        Ok(true) => con.write("gpu: broker isolation and hardware transfers OK\r\n"),
        Ok(false) => con.write("gpu: broker isolation OK (no GPU; hardware transfers untested)\r\n"),
        Err(e) => cprint!(&con, "gpu: broker test FAILED: {e}\r\n"),
    }
}

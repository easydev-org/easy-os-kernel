//! hello — smallest seL4-ABI program on base-linux: console + log + exit.
#![no_std]
#![no_main]
use easyrt as e;
fn main() -> ! {
    e::console_write(b"[baselinux] hello seL4 ABI\n");
    e::log(0xA0_0002);
    e::exit(0);
}
e::easy_entry!(main);

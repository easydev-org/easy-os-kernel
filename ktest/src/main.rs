//! ktest — self-contained kernel regression userland (seL4 ABI).
//!
//! A tiny freestanding root task built straight from the kernel repo with
//! `rustc` (dependencies: `core` + raw syscall asm only). It exercises the
//! kernel's seL4-compatible ABI and prints `KTEST PASS <name>` /
//! `KTEST FAIL <name>` lines, ending with `KTEST_ALL_PASS` or `KTEST_FAIL`.

#![no_std]
#![no_main]
#![allow(unsafe_code)]

mod harness;
mod tests;
pub use harness::*;
use core::panic::PanicInfo;

#[no_mangle]
pub extern "C" fn _start() -> ! {
    unsafe { main() }
}

unsafe fn main() -> ! {
    #[cfg(mcbench)]
    {
        tests::mcbench::run();
        exit(0);
    }
    put_str("KTEST_BEGIN\n");
    tests::boot::run();
    tests::cap::run();
    tests::ipc::run();
    tests::tcb::run();
    tests::mcs::run();
    tests::spawn::run();
    tests::robust::run();
    tests::stress::run();
    tests::vspace::run();
    tests::virt::run();
    tests::vmxguest::run();
    tests::a64guest::run();
    tests::smp::run();
    tests::smpstress::run();
    tests::errno::run();
    tests::ext::run();
    tests::finalise::run();
    tests::iommu::run();
    tests::audit::run();
    tests::audit::run_untyped_provenance();
    tests::audit::run_invariants();
    tests::align::run();
    let failed = FAILED;
    if failed == 0 {
        put_str("KTEST_ALL_PASS\n");
    } else {
        put_str("KTEST_FAIL ");
        put_hex(failed as u64);
        put_str("\n");
    }
    exit(if failed == 0 { 0 } else { 1 })
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    unsafe {
        put_str("KTEST PANIC\n");
        exit(2)
    }
}

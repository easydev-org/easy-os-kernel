//! frame_vspace — Untyped_Retype a Frame, map it into the root VSpace via
//! Page_Map, read/write it, Page_GetAddress, Page_Unmap.
#![no_std]
#![no_main]
use easyrt as e;
const PASS: u64 = 0xA0_0005;
const FAIL: u64 = 0xA0_00FF;
fn fail(b: u64) -> ! { e::log(FAIL | (b << 16)); e::exit(1) }
fn main() -> ! {
    unsafe {
        let ut = e::bi(e::BI_UNTYPED);
        #[cfg(target_arch = "x86_64")]
        let ty = e::OT_X86_4K;
        #[cfg(target_arch = "aarch64")]
        let ty = e::OT_ARM_SMALL_PAGE;
        #[cfg(target_arch = "riscv64")]
        let ty = e::OT_RISCV_4K_PAGE;
        if e::untyped_retype(ut, ty, 12, e::SELF_CNODE, 0, 0, 100, 1).is_err() { fail(1) }
        if e::debug_cap_identify(100) != 1 { fail(2) }
        let va: u64 = 0x7000_0000_0000;
        if e::frame_map(100, e::SELF_VSPACE, va, e::CAP_READ_WRITE, 0).is_err() { fail(3) }
        let p = va as *mut u64;
        core::ptr::write_volatile(p, 0xDEAD_BEEF_1234_5678);
        if core::ptr::read_volatile(p) != 0xDEAD_BEEF_1234_5678 { fail(4) }
        // Double map fails DeleteFirst.
        match e::frame_map(100, e::SELF_VSPACE, va, e::CAP_READ_WRITE, 0) {
            Err(e::Error::DeleteFirst) => {}
            _ => fail(5),
        }
        // Misaligned map fails AlignmentError.
        match e::frame_map(100, e::SELF_VSPACE, va + 8, e::CAP_READ_WRITE, 0) {
            Err(e::Error::AlignmentError) => {}
            _ => fail(6),
        }
        if e::frame_get_address(100).is_err() { fail(7) }
        if e::frame_unmap(100).is_err() { fail(8) }
        // Remap after unmap succeeds.
        if e::frame_map(100, e::SELF_VSPACE, va, e::CAP_READ_WRITE, 0).is_err() { fail(9) }
    }
    e::log(PASS);
    e::exit(0);
}
e::easy_entry!(main);

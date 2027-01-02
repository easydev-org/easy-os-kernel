//! aarch64 PL011 serial — same API as x86 serial.rs so shared core code works.

const UART0_PA: usize = 0x0900_0000;

#[inline(always)]
fn uart0() -> usize { crate::arch::aarch64::paging::pa_to_va(UART0_PA as u64) as usize }

unsafe fn putc_raw(c: u8) {
    let fr = (uart0() + 0x18) as *const u32;
    while (core::ptr::read_volatile(fr) & (1 << 5)) != 0 {}
    core::ptr::write_volatile(uart0() as *mut u32, c as u32);
}

pub fn init() {}
pub fn write_byte(b: u8) {
    if !crate::PRINTING { let _ = b; return; }
    #[cfg(easyos_no_printing)] { let _ = b; } unsafe { putc_raw(b) } }
pub fn write_str(s: &str) {
    if !crate::PRINTING { return; }
    for &b in s.as_bytes() {
        if b == b'\n' { unsafe { putc_raw(b'\r') }; }
        unsafe { putc_raw(b) };
    }
}
pub fn write_u32(v: u32) { write_u64(v as u64) }
pub fn write_u64(mut v: u64) {
    if v == 0 { write_byte(b'0'); return; }
    let mut buf = [0u8; 20];
    let mut i = 0;
    while v > 0 { let d = (v % 10) as u8; buf[i] = b'0' + d; i += 1; v /= 10; }
    while i > 0 { i -= 1; write_byte(buf[i]); }
}
pub fn write_hex(mut v: u64) {
    write_str("0x");
    if v == 0 { write_byte(b'0'); return; }
    let mut buf = [0u8; 16];
    let mut i = 0;
    while v > 0 { let d = (v & 0xf) as u8; buf[i] = if d < 10 { b'0'+d } else { b'a'+d-10 }; i += 1; v >>= 4; }
    while i > 0 { i -= 1; write_byte(buf[i]); }
}

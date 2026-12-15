//! aarch64 PL011 serial — same API as x86 serial.rs so shared core code works.

const UART0: usize = 0x0900_0000;

unsafe fn putc_raw(c: u8) {
    let fr = (UART0 + 0x18) as *const u32;
    while (core::ptr::read_volatile(fr) & (1 << 5)) != 0 {}
    core::ptr::write_volatile(UART0 as *mut u32, c as u32);
}

pub fn init() {}
pub fn write_byte(b: u8) { unsafe { putc_raw(b) } }
pub fn write_str(s: &str) {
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
pub fn io_seq() {}
pub fn debug_con(b: u8) { write_byte(b) }
pub fn debug_str(s: &str) { write_str(s) }
pub fn debug_hex(v: u64) { write_hex(v) }

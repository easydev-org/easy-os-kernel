//! Minimal COM1 (0x3f8) serial driver — the only output channel in M0.

use core::arch::asm;

const COM1: u16 = 0x3f8;

#[inline]
unsafe fn outb(port: u16, val: u8) {
    asm!("out dx, al", in("dx") port, in("al") val, options(nomem, nostack));
}

#[inline]
unsafe fn inb(port: u16) -> u8 {
    let v: u8;
    asm!("in al, dx", out("al") v, in("dx") port, options(nomem, nostack));
    v
}

pub fn init() {
    unsafe {
        outb(COM1 + 1, 0x00); // disable interrupts
        outb(COM1 + 3, 0x80); // enable DLAB
        outb(COM1 + 0, 0x03); // divisor 3 => 38400 baud
        outb(COM1 + 1, 0x00);
        outb(COM1 + 3, 0x03); // 8N1
        outb(COM1 + 2, 0xC7); // enable FIFO, clear, 14-byte threshold
        outb(COM1 + 4, 0x0B); // IRQs enabled, RTS/DSR set
    }
}

fn tx_ready() -> bool {
    unsafe { inb(COM1 + 5) & 0x20 != 0 }
}

pub fn write_byte(b: u8) {
    while !tx_ready() {
        core::hint::spin_loop();
    }
    unsafe { outb(COM1, b) }
}

pub fn write_str(s: &str) {
    for b in s.bytes() {
        if b == b'\n' {
            write_byte(b'\r');
        }
        write_byte(b);
    }
}

pub fn write_u32(mut v: u32) {
    if v == 0 {
        write_byte(b'0');
        return;
    }
    let mut buf = [0u8; 10];
    let mut i = 0;
    while v > 0 {
        buf[i] = b'0' + (v % 10) as u8;
        v /= 10;
        i += 1;
    }
    while i > 0 {
        i -= 1;
        write_byte(buf[i]);
    }
}

pub fn write_u64(mut v: u64) {
    if v == 0 {
        write_byte(b'0');
        return;
    }
    let mut buf = [0u8; 20];
    let mut i = 0;
    while v > 0 {
        buf[i] = b'0' + (v % 10) as u8;
        v /= 10;
        i += 1;
    }
    while i > 0 {
        i -= 1;
        write_byte(buf[i]);
    }
}

pub fn write_hex(v: u64) {
    write_str("0x");
    let mut started = false;
    let mut shift = 60i32;
    while shift >= 0 {
        let nib = ((v >> shift) & 0xf) as u8;
        if nib != 0 {
            started = true;
        }
        if started || shift == 0 {
            write_byte(if nib < 10 { b'0' + nib } else { b'a' + nib - 10 });
        }
        shift -= 4;
    }
}

/// QEMU debugcon (port 0xE9): fire-and-forget single-byte output used to trace
/// AP execution without COM1's TX-ready spin (which would deadlock an AP sharing
/// the UART with the BSP). Map to a file with `-debugcon file:<path>`.
#[inline]
/// A short, serializing I/O-port access used to order per-CPU setup before a
/// ring-3 handoff (port 0xE9 = QEMU debug port; harmless elsewhere).
#[inline]
pub fn io_seq() { unsafe { outb(0xE9, 0x00) } }

pub fn debug_con(b: u8) {
    unsafe { outb(0xE9, b) }
}
pub fn debug_str(s: &str) {
    for &b in s.as_bytes() { debug_con(b); }
}
pub fn debug_hex(v: u64) {
    debug_str("0x");
    let mut started = false;
    for i in (0..16).rev() {
        let nib = ((v >> (i * 4)) & 0xF) as u8;
        if nib != 0 || started || i == 0 {
            started = true;
            debug_con(if nib < 10 { b'0' + nib } else { b'a' + nib - 10 });
        }
    }
}

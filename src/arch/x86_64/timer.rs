//! 8253/8254 PIT timer + 8259 PIC remap, for preemptive scheduling.
//!
//! We remap the PIC so IRQ0 (timer) lands on vector 0x20, above the CPU
//! exception vectors. The timer tick drives `sched::preempt()`.

use core::arch::asm;

pub const IRQ_TIMER: u8 = 0x20;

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

/// Remap the master/slave PIC: IRQ0..7 -> 0x20..0x27, IRQ8..15 -> 0x28..0x2f.
unsafe fn remap_pic() {
    // Start initialization sequence (ICW1)
    outb(0x20, 0x11);
    outb(0xA0, 0x11);
    // ICW2: vector offsets
    outb(0x21, 0x20);
    outb(0xA1, 0x28);
    // ICW3: slave on master IRQ2
    outb(0x21, 0x04);
    outb(0xA1, 0x02);
    // ICW4: 8086 mode
    outb(0x21, 0x01);
    outb(0xA1, 0x01);
    // Mask everything except IRQ0 (timer) and IRQ2 (cascade).
    outb(0x21, 0b1111_1000); // 0 = enabled: IRQ0,1,2 ; we enable IRQ0 only
    outb(0x21, 0b1111_1110);
    outb(0xA1, 0xFF); // mask all slave IRQs
}

/// Program PIT channel 0 to fire IRQ0 at ~`hz`.
pub fn init(hz: u32) {
    unsafe {
        remap_pic();
        let divisor = (1_193_182u32 / hz) as u16;
        // Channel 0, access lo/hi, mode 2 (rate generator), binary.
        outb(0x43, 0x34);
        outb(0x40, (divisor & 0xFF) as u8);
        outb(0x40, (divisor >> 8) as u8);
    }
}

pub fn eoi() {
    unsafe { outb(0x20, 0x20) }
}

pub fn mask_all() {
    unsafe {
        outb(0x21, 0xFF);
        outb(0xA1, 0xFF);
    }
}

pub fn unmask_timer() {
    unsafe {
        // read-modify-write IMR, clear bit 0 (IRQ0)
        let cur = inb(0x21);
        outb(0x21, cur & !1);
    }
}

#[inline]
pub fn enable_interrupts() {
    unsafe { asm!("sti", options(nomem, nostack)) }
}

#[inline]
pub fn disable_interrupts() {
    unsafe { asm!("cli", options(nomem, nostack)) }
}

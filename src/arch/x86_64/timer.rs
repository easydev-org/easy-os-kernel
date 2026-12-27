//! 8253/8254 PIT timer + 8259 PIC remap, for preemptive scheduling.
//!
//! We remap the PIC so IRQ0 (timer) lands on vector 0x20, above the CPU
//! exception vectors. The timer tick drives `sched::preempt()`.

use core::arch::asm;

#[inline]
unsafe fn outb(port: u16, val: u8) {
    asm!("out dx, al", in("dx") port, in("al") val, options(nomem, nostack));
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

/// seL4 `pit_wait_wraparound` (src/plat/pc99/machine/pit.c): wait until the
/// PIT channel-0 counter wraps past its previous value. With the PIT in mode 2
/// at the boot divisor this takes ~PIT_WRAPAROUND_MS (50 ms) and is used to
/// measure the TSC frequency when CPUID/MSR cannot report it.
fn pit_wait_wraparound() {
    unsafe {
        outb(0x43, 0x00); // latch channel 0
        let mut count = inb(0x40) as u16;
        count |= (inb(0x40) as u16) << 8;
        let mut count_old = count;
        let mut guard = 0u32;
        while count <= count_old {
            count_old = count;
            outb(0x43, 0x00);
            count = inb(0x40) as u16;
            count |= (inb(0x40) as u16) << 8;
            guard += 1;
            if guard > 100_000_000 { break; }
        }
    }
}

#[inline]
unsafe fn inb(port: u16) -> u8 {
    let v: u8;
    asm!("in al, dx", out("al") v, in("dx") port, options(nomem, nostack));
    v
}

/// seL4 `tsc_mhz_from_pit` / `measure_tsc_khz`: measure the TSC frequency
/// against the PIT wraparound interval (~50 ms). Returns Hz.
pub fn calibrate_tsc_hz() -> u64 {
    // PIT channel 0 is already programmed by `init` (mode 2, divisor 11932
    // for 100 Hz, so the 16-bit counter wraps every ~11932 counts = ~10 ms;
    // seL4 programs the divisor for a 50 ms wrap). Use the same technique:
    // program a 50 ms wraparound divisor, measure TSC ticks, then restore.
    unsafe {
        let div: u16 = (1_193_182u64 * 50 / 1000) as u16; // ~59659 (50 ms)
        outb(0x43, 0x34);
        outb(0x40, (div & 0xFF) as u8);
        outb(0x40, (div >> 8) as u8);
        // Wait one wraparound so the counter is in a known phase.
        pit_wait_wraparound();
        let lo: u32; let hi: u32;
        asm!("rdtsc", out("eax") lo, out("edx") hi, options(nostack));
        let t0 = ((hi as u64) << 32) | lo as u64;
        pit_wait_wraparound();
        let lo2: u32; let hi2: u32;
        asm!("rdtsc", out("eax") lo2, out("edx") hi2, options(nostack));
        let t1 = ((hi2 as u64) << 32) | lo2 as u64;
        // Restore the 100 Hz tick divisor (caller's `init` value).
        let div100: u16 = (1_193_182u32 / 100) as u16;
        outb(0x43, 0x34);
        outb(0x40, (div100 & 0xFF) as u8);
        outb(0x40, (div100 >> 8) as u8);
        let dt = t1.wrapping_sub(t0);
        if dt == 0 { return 0; }
        // 50 ms window -> hz = dt * 20.
        dt.saturating_mul(20)
    }
}

pub fn eoi() {
    unsafe { outb(0x20, 0x20) }
}


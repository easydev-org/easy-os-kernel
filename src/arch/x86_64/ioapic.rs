//! Minimal IOAPIC driver: route a device GSI to a CPU vector.
//!
//! On qemu `microvm`/`q35` the virtio-mmio (and PCI) devices signal their IRQ
//! through an IOAPIC. To make a device IRQ reach a ring-3 driver we program the
//! IOAPIC redirection entry for the device's GSI to deliver to a chosen IDT vector
//! on the boot CPU. The vector's ISR then delivers the IRQ to the Notification a
//! driver bound to that GSI (see `object::notification_for_irq`).
//!
//! Registers: IOREGSEL(0x00) selects a 32-bit register; IOWIN(0x10) is the data.
//! Redirection entry for GSI g = 0x10 + 2*g (low dword) and +1 (high dword).

use core::sync::atomic::{AtomicU64, Ordering};

// Standard IOAPIC MMIO base on pc/q35/microvm (also in the DTB "intel,ce4100-ioapic").
const IOAPIC_BASE: u64 = 0xfec0_0000;

static IOAPIC_VA: AtomicU64 = AtomicU64::new(0);

#[inline]
unsafe fn ioapic_wr(reg: u32, val: u32) {
    let base = IOAPIC_VA.load(Ordering::Relaxed) as *mut u32;
    core::ptr::write_volatile(base, reg); // IOREGSEL
    core::ptr::write_volatile(base.add(4), val); // IOWIN (0x10 / 4)
}
#[inline]
unsafe fn ioapic_rd(reg: u32) -> u32 {
    let base = IOAPIC_VA.load(Ordering::Relaxed) as *mut u32;
    core::ptr::write_volatile(base, reg);
    core::ptr::read_volatile(base.add(4))
}

/// Initialise the IOAPIC: identity-map its MMIO window into the kernel and store
/// the VA. Safe to call once at boot.
pub fn init() {
    // The kernel identity-maps the low 1 GiB, and 0xfec00000 is above it, so map
    // it explicitly via paging (identity, kernel-writable). If already mapped by
    // the boot code this is a no-op re-map.
    let cr3 = crate::paging::read_cr3();
    if cr3 != 0 {
        crate::paging::map_mmio(cr3, IOAPIC_BASE);
    }
    IOAPIC_VA.store(IOAPIC_BASE, Ordering::Relaxed); // identity-mapped
}

/// Program redirection entry for `gsi` to deliver `vector` to the boot CPU
/// (APIC id 0), level-triggered active-low (typical for PCI/virtio INTx).
pub fn route(gsi: u32, vector: u8) -> bool {
    if IOAPIC_VA.load(Ordering::Relaxed) == 0 {
        return false;
    }
    if gsi >= 24 {
        return false; // IOAPIC has 24 redirection entries (GSI 0..23)
    }
    let reg = 0x10 + 2 * gsi;
    // low dword: vector | delivery=0 (fixed) | destmode=0 (physical) |
    //            polarity=1 (active low) | trigger=1 (level) | mask=0
    let low = (vector as u32) | (1 << 13) | (1 << 15);
    let high = 0u32; // destination APIC id 0 (boot CPU)
    unsafe {
        ioapic_wr(reg + 1, high);
        ioapic_wr(reg, low);
    }
    true
}

/// Mask (disable) a GSI's redirection entry.
pub fn mask(gsi: u32) {
    if IOAPIC_VA.load(Ordering::Relaxed) == 0 {
        return;
    }
    let reg = 0x10 + 2 * gsi;
    unsafe {
        let low = ioapic_rd(reg);
        ioapic_wr(reg, low | (1 << 16)); // set mask bit
    }
}

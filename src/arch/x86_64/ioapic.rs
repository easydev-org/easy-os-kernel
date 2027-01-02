//! Minimal IOAPIC driver: route/mask device GSIs (seL4 `ioapic_map_pin_to_vector`
//! / `ioapic_mask` model).
//!
//! Registers: IOREGSEL(0x00) selects a 32-bit register; IOWIN(0x10) is the data.
//! Redirection entry for GSI g = 0x10 + 2*g (low dword) and +1 (high dword).
#![allow(dead_code)]

use core::sync::atomic::{AtomicU64, Ordering};

const IOAPIC_BASE: u64 = 0xfec0_0000;
pub const NUM_IOAPICS: u32 = 1;
pub const IOAPIC_NIRQS: u32 = 24;

const IOREDTBL_LOW_MASK: u32 = 1 << 16;
const IOREDTBL_LOW_LEVEL: u32 = 1 << 15;
const IOREDTBL_LOW_POLARITY: u32 = 1 << 13;

static IOAPIC_VA: AtomicU64 = AtomicU64::new(0);
/// Cached low dwords of the redirection table (seL4 `ioredtbl_state`).
static mut IOREDTBL_LOW: [u32; (NUM_IOAPICS * IOAPIC_NIRQS) as usize] =
    [IOREDTBL_LOW_MASK; (NUM_IOAPICS * IOAPIC_NIRQS) as usize];

#[inline]
unsafe fn ioapic_wr(reg: u32, val: u32) {
    let base = IOAPIC_VA.load(Ordering::Relaxed) as *mut u32;
    core::ptr::write_volatile(base, reg); // IOREGSEL
    core::ptr::write_volatile(base.add(4), val); // IOWIN (0x10 / 4)
}

/// Initialise the IOAPIC: identity-map its MMIO window into the kernel, cache
/// every redirection entry as masked (seL4 `single_ioapic_init`).
pub fn init() {
    // seL4 maps the IOAPIC at PPTR_IOAPIC_START in the KDEV window.
    let va = crate::arch::x86_64::paging::map_mmio_global(IOAPIC_BASE);
    let _ = va;
    IOAPIC_VA.store(crate::arch::x86_64::paging::PPTR_IOAPIC_START, Ordering::Relaxed);
    for g in 0..IOAPIC_NIRQS {
        // seL4 masks all pins and sets vector 0 until a handler maps one.
        ioapic_map_pin(0, g, 0, 0, 0);
    }
}

fn ioapic_map_pin(ioapic: u32, pin: u32, level: u32, polarity: u32, vector: u8) {
    if IOAPIC_VA.load(Ordering::Relaxed) == 0 { return; }
    if ioapic >= NUM_IOAPICS || pin >= IOAPIC_NIRQS { return; }
    let reg = 0x10 + 2 * pin;
    let idx = (ioapic * IOAPIC_NIRQS + pin) as usize;
    let state = IOREDTBL_LOW_MASK
        | (if level != 0 { IOREDTBL_LOW_LEVEL } else { 0 })
        | (if polarity != 0 { IOREDTBL_LOW_POLARITY } else { 0 })
        | (vector as u32 & 0xff);
    unsafe {
        IOREDTBL_LOW[idx] = state;
        ioapic_wr(reg + 1, 0); // destination APIC id 0 (boot CPU)
        ioapic_wr(reg, state);
    }
}

/// seL4 `ioapic_decode_map_pin_to_vector`: validate an IOAPIC pin mapping.
/// Returns Err(seL4 error code) with the syscall error range filled in.
pub fn decode_map_pin(ioapic: u64, pin: u64, level: u64, polarity: u64) -> Result<(), u64> {
    if NUM_IOAPICS == 0 { return Err(crate::abi::SE_ILLEGAL_OPERATION); }
    if ioapic >= NUM_IOAPICS as u64 {
        crate::error::set_range_error(0, (NUM_IOAPICS - 1) as u64);
        return Err(crate::abi::SE_RANGE_ERROR);
    }
    if pin >= IOAPIC_NIRQS as u64 {
        crate::error::set_range_error(0, (IOAPIC_NIRQS - 1) as u64);
        return Err(crate::abi::SE_RANGE_ERROR);
    }
    if level > 1 {
        crate::error::set_range_error(0, 1);
        return Err(crate::abi::SE_RANGE_ERROR);
    }
    if polarity > 1 {
        crate::error::set_range_error(0, 1);
        return Err(crate::abi::SE_RANGE_ERROR);
    }
    Ok(())
}

/// seL4 `ioapic_map_pin_to_vector`: (re)program the pin and unmask it.
pub fn map_pin(ioapic: u32, pin: u32, level: u32, polarity: u32, vector: u8) -> bool {
    if IOAPIC_VA.load(Ordering::Relaxed) == 0 { return false; }
    if ioapic >= NUM_IOAPICS || pin >= IOAPIC_NIRQS { return false; }
    ioapic_map_pin(ioapic, pin, level, polarity, vector);
    mask_pin(ioapic, pin, false)
}

/// seL4 `ioapic_mask`: set/clear the redirection-entry mask bit (0x10000).
pub fn mask_pin(ioapic: u32, pin: u32, disable: bool) -> bool {
    if IOAPIC_VA.load(Ordering::Relaxed) == 0 { return false; }
    if ioapic >= NUM_IOAPICS || pin >= IOAPIC_NIRQS { return false; }
    let idx = (ioapic * IOAPIC_NIRQS + pin) as usize;
    let reg = 0x10 + 2 * pin;
    unsafe {
        if disable {
            IOREDTBL_LOW[idx] |= IOREDTBL_LOW_MASK;
        } else {
            // seL4 asserts a vector was assigned before unmasking.
            if IOREDTBL_LOW[idx] & 0xff == 0 { return false; }
            IOREDTBL_LOW[idx] &= !IOREDTBL_LOW_MASK;
        }
        ioapic_wr(reg, IOREDTBL_LOW[idx]);
    }
    true
}

/// Backwards-compatible helper: program GSI `gsi` (IOAPIC 0) to deliver
/// `vector`, level-triggered active-low (PCI/virtio INTx), unmasked.
pub fn route(gsi: u32, vector: u8) -> bool {
    map_pin(0, gsi, 1, 1, vector)
}

/// Mask (or unmask) GSI `gsi` on IOAPIC 0.
pub fn mask(gsi: u32, disable: bool) -> bool {
    mask_pin(0, gsi, disable)
}

//! Platform description — NOT a driver.
//!
//! Where the virtio-mmio transport windows live is a *platform* fact. On a
//! device-tree platform (ARM/RISC-V, qemu `-machine virt`) the bootloader passes a
//! DTB and we enumerate the `virtio,mmio` nodes from it — device-tree-driven
//! discovery. On the x86 microvm there is no DTB (ACPI/PVH), so we fall back to the
//! known fixed MMIO window. Either way the kernel only *describes* the slots; a
//! ring-3 driver asks for a `Device` capability, maps it (SYS_DEVICE_MAP) and
//! programs the registers itself.

use crate::fdt;

pub const MMIO_BASE: u64 = 0xfeb0_0000;
pub const MMIO_STRIDE: u64 = 0x200;
pub const MMIO_SLOTS: u64 = 32;

/// Where the slot table came from.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Source {
    /// Build-time fixed window (x86 microvm, no DTB).
    Fixed,
    /// Enumerated from a bootloader-supplied device tree.
    DeviceTree,
}

/// A discovered slot window.
#[derive(Clone, Copy)]
struct Slot {
    base: u64,
    size: u64,
    irq: u32,
}

const MAX_DISCOVERED: usize = 32;
static mut SLOTS: [Slot; MAX_DISCOVERED] = [Slot { base: 0, size: 0, irq: 0xFFFF_FFFF }; MAX_DISCOVERED];
static mut SLOT_COUNT: usize = 0;
static mut SOURCE: Source = Source::Fixed;

/// Initialise platform discovery. If `dtb` is Some and contains `virtio,mmio`
/// nodes, the slot table is enumerated from the device tree (device-tree-driven
/// configuration); otherwise the fixed build-time window is used. Returns true if
/// the source is the device tree.
pub fn init(dtb: Option<&[u8]>) -> bool {
    if let Some(blob) = dtb {
        let mut nodes = [fdt::FdtNode { compatible: [0; 32], compat_len: 0, base: 0, size: 0, irq: 0xFFFF_FFFF };
                        MAX_DISCOVERED];
        let n = fdt::find_compatible(blob, "virtio,mmio", &mut nodes);
        if n > 0 {
            unsafe {
                let cnt = n.min(MAX_DISCOVERED);
                for i in 0..cnt {
                    SLOTS[i] = Slot { base: nodes[i].base, size: nodes[i].size, irq: nodes[i].irq };
                }
                SLOT_COUNT = cnt;
                SOURCE = Source::DeviceTree;
            }
            return true;
        }
        // DTB present but no virtio,mmio nodes: fall through to fixed.
    }
    // Fall back to the build-time window: MMIO_SLOTS windows of MMIO_STRIDE.
    unsafe {
        let cnt = (MMIO_SLOTS as usize).min(MAX_DISCOVERED);
        for i in 0..cnt {
            SLOTS[i] = Slot { base: MMIO_BASE + (i as u64) * MMIO_STRIDE, size: MMIO_STRIDE, irq: 0xFFFF_FFFF };
        }
        // Keep the remainder implicit via the fixed path (slot_window handles it).
        SLOT_COUNT = cnt;
        SOURCE = Source::Fixed;
    }
    false
}

/// The active discovery source (for tests/diagnostics).
pub fn source() -> Source {
    unsafe { SOURCE }
}

/// Number of slots the current source describes.
pub fn slot_count() -> usize {
    unsafe { SLOT_COUNT }
}

/// The MMIO window (base,len) for slot `i`, from the active source.
pub fn slot_window(i: u64) -> Option<(u64, u64)> {
    let n = slot_count() as u64;
    if i >= n {
        // Fixed source historically allows up to MMIO_SLOTS via the formula even
        // if the table is capped; compute directly for the fixed source.
        if source() == Source::Fixed && i < MMIO_SLOTS {
            return Some((MMIO_BASE + i * MMIO_STRIDE, MMIO_STRIDE));
        }
        return None;
    }
    let s = unsafe { SLOTS[i as usize] };
    Some((s.base, s.size))
}

/// The interrupt line (GSI) for slot `i`, if the platform describes one (device
/// tree `interrupts` property). Returns None on the fixed x86 fallback.
pub fn slot_irq(i: u64) -> Option<u32> {
    let n = slot_count() as u64;
    if i >= n {
        return None;
    }
    let s = unsafe { SLOTS[i as usize] };
    if s.irq != 0xFFFF_FFFF {
        return Some(s.irq);
    }
    // Fixed (x86 microvm) source: qemu wires virtio-mmio slot i to GSI == i
    // (verified: 0xfeb02c00->GSI 22, 0xfeb02e00->GSI 23, and slot i is at
    // 0xfeb00000 + i*0x200). So the device IRQ line for slot i is i.
    if source() == Source::Fixed {
        return Some(i as u32);
    }
    None
}

/// Enumerate the bus to find which slot hosts device id `dev_id`. This is
/// platform enumeration: it only reads the read-only MAGIC and DEVICE_ID registers
/// to identify a device, then the kernel hands that slot to a ring-3 driver as a
/// Device capability. It walks the slots from the active source (device tree or
/// fixed window).
pub fn find_slot(dev_id: u32) -> Option<u64> {
    find_slot_nth(dev_id, 0)
}

/// Enumerate the bus for the `nth` (0-based) slot hosting device id `dev_id`.
/// Lets the kernel drive several instances of the same device class (e.g. both a
/// virtio-keyboard and a virtio-tablet, each its own ring-3 driver).
pub fn find_slot_nth(dev_id: u32, nth: usize) -> Option<u64> {
    let n = slot_count() as u64;
    let mut seen = 0usize;
    for i in 0..n {
        let (base, _size) = match slot_window(i) {
            Some(w) => w,
            None => continue,
        };
        let magic = unsafe { core::ptr::read_volatile(base as *const u32) };
        if magic != 0x7472_6976 {
            continue;
        }
        let id = unsafe { core::ptr::read_volatile((base + 0x008) as *const u32) };
        if id == dev_id {
            if seen == nth {
                return Some(i);
            }
            seen += 1;
        }
    }
    None
}

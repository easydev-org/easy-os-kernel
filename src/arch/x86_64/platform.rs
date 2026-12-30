//! Platform description — NOT a driver.
//!
//! Where the virtio-mmio transport windows live is a *platform* fact. On a
//! device-tree platform (ARM/RISC-V, qemu `-machine virt`) the bootloader passes a
//! DTB and we enumerate the `virtio,mmio` nodes from it — device-tree-driven
//! discovery. On the x86 microvm there is no DTB (ACPI/PVH), so we fall back to the
//! known fixed MMIO window. Either way the kernel only *describes* the slots; a
//! ring-3 driver asks for a `Device` capability, maps it (SYS_DEVICE_MAP) and
//! programs the registers itself.
#![allow(dead_code)]

use crate::fdt;
use crate::sync::SyncCell;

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
/// Discovered platform slots; written once in `init`, read-only afterwards.
static SLOTS: SyncCell<[Slot; MAX_DISCOVERED]> = SyncCell::new([Slot { base: 0, size: 0, irq: 0xFFFF_FFFF }; MAX_DISCOVERED]);
/// Written once in `init`, read-only afterwards.
static SLOT_COUNT: SyncCell<usize> = SyncCell::new(0);
/// Written once in `init`, read-only afterwards.
static SOURCE: SyncCell<Source> = SyncCell::new(Source::Fixed);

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
                    (*SLOTS.get())[i] = Slot { base: nodes[i].base, size: nodes[i].size, irq: nodes[i].irq };
                }
                *SLOT_COUNT.get() = cnt;
                *SOURCE.get() = Source::DeviceTree;
            }
            return true;
        }
        // DTB present but no virtio,mmio nodes: fall through to fixed.
    }
    // Fall back to the build-time window: MMIO_SLOTS windows of MMIO_STRIDE.
    unsafe {
        let cnt = (MMIO_SLOTS as usize).min(MAX_DISCOVERED);
        for i in 0..cnt {
            (*SLOTS.get())[i] = Slot { base: MMIO_BASE + (i as u64) * MMIO_STRIDE, size: MMIO_STRIDE, irq: 0xFFFF_FFFF };
        }
        // Keep the remainder implicit via the fixed path (slot_window handles it).
        *SLOT_COUNT.get() = cnt;
        *SOURCE.get() = Source::Fixed;
    }
    false
}

/// The active discovery source (for tests/diagnostics).
pub fn source() -> Source {
    unsafe { *SOURCE.get() }
}

/// Number of slots the current source describes.
pub fn slot_count() -> usize {
    unsafe { *SLOT_COUNT.get() }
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
    let s = unsafe { (*SLOTS.get())[i as usize] };
    Some((s.base, s.size))
}

/// The interrupt line (GSI) for slot `i`, if the platform describes one (device
/// tree `interrupts` property). Returns None on the fixed x86 fallback.
pub fn slot_irq(i: u64) -> Option<u32> {
    let n = slot_count() as u64;
    if i >= n {
        return None;
    }
    let s = unsafe { (*SLOTS.get())[i as usize] };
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


/// Boot DTB physical address/size (none on x86).
pub fn dtb_info() -> Option<(u64, u64)> { None }

/// Physical MMIO/device ranges that are not RAM (seL4 boot.c: device untypeds
/// cover the platform's non-RAM physical space). On x86 microvm the device
/// space is the [0xF000_0000, 0x1_0000_0000) MMIO hole (LAPIC, IOAPIC, PCI
/// ECAM/MCFG, virtio-mmio, ...). Entries are (base, len).
pub fn device_ranges(out: &mut [(u64, u64)]) -> usize {
    // The PCI/MMIO hole is split around the ACPI GED register page
    // (0xfea0_0000..0xfea0_1000, QEMU microvm hw-reduced ACPI sleep/reset
    // registers) so the kernel can hand that page out as its own 4 KiB
    // device untyped (the merge pass gives the lower-base coarse range
    // priority, so the page must not be covered by it). The split points are
    // 2 MiB-aligned / leave the virtio-mmio window (0xfeb0_0000) as its own
    // page-granular slot windows.
    let ranges: [(u64, u64); 10] = [
        (0x0000_0000_000f_0000, 0x1000),   // legacy BIOS/ROM area (low)
        // q35 PCIe ECAM (MMCONFIG): 256 buses x 1 MiB at 0xb000_0000
        // (0xb000_0000..0xc000_0000). Microvm places its ECAM at 0xe000_0000
        // (covered by the range below); offering both lets init find the
        // machine's ECAM by probing the PCI hole. RAM clipping in boot_task
        // keeps these out of RAM on larger-memory machines.
        (0xb000_0000, 0x1000_0000),
        (0xe000_0000, 0x1ea0_0000),        // PCI ECAM/MCFG + MMIO up to GED
        (0xfea0_1000, 0x000f_f000),        // GED+1 .. virtio-mmio window
        (0xfeb0_4000, 0x1f4f_c000),        // above virtio-mmio .. 0x1_2000_0000
        (0xfec0_0000, 0x0001_0000),        // IOAPIC + LAPIC window
        (0xfed0_0000, 0x0010_0000),        // HPET / TPM / I/O APIC window
        (0xfee0_0000, 0x0010_0000),        // LAPIC + reserved MMIO
        (0xfeb0_0000, 0x0000_4000),        // virtio-mmio window (microvm)
        (0xfff0_0000, 0x0010_0000),        // firmware ROM
    ];
    let n = ranges.len().min(out.len());
    for i in 0..n { out[i] = ranges[i]; }
    n
}

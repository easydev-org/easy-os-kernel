//! riscv64 platform topology from the device tree (the ARM equivalent of ACPI
//! MADT/SRAT/PPTT on this platform): CPU count/ids, memory bank, GIC
//! interrupt-controller addresses, PSCI method and the RTC/PL011 nodes.
//! Exposes the same `Topology`/`probe_topology`/`parse_dmar` API as the x86
//! ACPI module so shared core code compiles unchanged.
#![allow(dead_code)]

use crate::serial;
use crate::sync::SyncCell;

pub const MAX_CPUS: usize = 8;

/// Boot-time DT topology cache (written once in `parse_dtb`, read-only after).
static TOPO_COUNT: SyncCell<usize> = SyncCell::new(0);
static TOPO_IDS: SyncCell<[u8; MAX_CPUS]> = SyncCell::new([0; MAX_CPUS]);
static TOPO_GICD: SyncCell<u64> = SyncCell::new(0);
static TOPO_GICC: SyncCell<u64> = SyncCell::new(0);
static TOPO_GICR: SyncCell<u64> = SyncCell::new(0);
static TOPO_UART: SyncCell<u64> = SyncCell::new(0);
static TOPO_RTC: SyncCell<u64> = SyncCell::new(0);
static TOPO_PSM: SyncCell<u64> = SyncCell::new(0);
static TOPO_IOMMU: SyncCell<u64> = SyncCell::new(0);

/// Base address of the platform IOMMU/SMMU node from the device tree (0 when
/// no IOMMU is described, e.g. QEMU virt without `-device arm-smmuv3`).
pub fn iommu_base() -> u64 { unsafe { *TOPO_IOMMU.get() } }
fn be32(p: *const u8) -> u32 {
    unsafe { u32::from_be_bytes([*p, *p.add(1), *p.add(2), *p.add(3)]) }
}
fn be64(p: *const u8) -> u64 {
    ((be32(p) as u64) << 32) | be32(unsafe { p.add(4) }) as u64
}

/// Walk the DTB: count `cpu@N` nodes, record the GIC distributor/CPU/redistributor
/// addresses, UART, RTC, PSCI method and memory bank. Returns the CPU count.
pub fn parse_dtb(dtb: usize) -> usize {
    // `dtb` is the physical address from the boot ABI; the kernel reads it
    // through the direct map (pa_to_va).
    let va = crate::arch::riscv64::paging::pa_to_va(dtb as u64) as usize;
    unsafe {
        parse_dtb_inner(va)
    }
}

unsafe fn parse_dtb_inner(dtb: usize) -> usize {
    unsafe {
        *TOPO_COUNT.get() = 0;
        *TOPO_GICD.get() = 0; *TOPO_GICC.get() = 0; *TOPO_GICR.get() = 0; *TOPO_UART.get() = 0; *TOPO_RTC.get() = 0; *TOPO_PSM.get() = 0; *TOPO_IOMMU.get() = 0;
    }
    if dtb == 0 { return 0; }
    let base = dtb as *const u8;
    if be32(base) != 0xd00d_feed { return 0; }
    let total = be32(base.add(4)) as usize;
    let off_struct_off = be32(base.add(8)) as usize;
    let off_strings = dtb + be32(base.add(12)) as usize;
    let off_struct = dtb + off_struct_off;
    let end = dtb + total;
    let mut p = off_struct as *const u8;
    #[derive(Clone, Copy)]
    struct Node { name: [u8; 32], nlen: usize, compat: [u8; 32], clen: usize, reg: Option<(u64, u64)> }
    let empty = Node { name: [0; 32], nlen: 0, compat: [0; 32], clen: 0, reg: None };
    let mut stack: [Node; 8] = [empty; 8];
    let mut depth = 0usize;
    while (p as usize) < end {
        let tok = be32(p); p = p.add(4);
        match tok {
            1 => {
                let mut l = 0usize;
                while *p.add(l) != 0 && l < 31 { l += 1; }
                if depth < 8 {
                    stack[depth] = empty;
                    for i in 0..l { stack[depth].name[i] = *p.add(i); }
                    stack[depth].nlen = l;
                }
                depth += 1;
                p = p.add((l + 1 + 3) & !3);
            }
            2 => {
                if depth > 0 {
                    depth -= 1;
                    if depth < 8 {
                        let nd = stack[depth];
                        let nm = &nd.name[..nd.nlen];
                        let cs = &nd.compat[..nd.clen];
                        if nm.starts_with(b"cpu@") {
                            if *TOPO_COUNT.get() < MAX_CPUS {
                                let id = match nd.reg { Some((r, _)) => r as u8, None => *TOPO_COUNT.get() as u8 };
                                (*TOPO_IDS.get())[*TOPO_COUNT.get()] = id;
                                *TOPO_COUNT.get() += 1;
                            }
                        } else if cs.windows(10).any(|w| w == b"arm,gic-v3") || cs.windows(13).any(|w| w == b"arm,cortex-a15") || cs.windows(11).any(|w| w == b"sifive,plic") || cs.windows(11).any(|w| w == b"sifive,clin") {
                            if let Some((r, _)) = nd.reg {
                                if *TOPO_GICD.get() == 0 { *TOPO_GICD.get() = r; }
                                else if *TOPO_GICC.get() == 0 { *TOPO_GICC.get() = r; }
                                else if *TOPO_GICR.get() == 0 { *TOPO_GICR.get() = r; }
                            }
                        } else if cs.windows(9).any(|w| w == b"arm,pl011") || cs.windows(8).any(|w| w == b"ns16550a") {
                            if let Some((r, _)) = nd.reg { *TOPO_UART.get() = r; }
                        } else if cs.windows(8).any(|w| w == b"pl031") || cs.windows(14).any(|w| w == b"goldfish-rtc") {
                            if let Some((r, _)) = nd.reg { *TOPO_RTC.get() = r; }
                        } else if cs.windows(11).any(|w| w == b"arm,psci-0") || cs.windows(9).any(|w| w == b"arm,psci") {
                            if let Some((r, _)) = nd.reg { *TOPO_PSM.get() = r; }
                        } else if cs.windows(10).any(|w| w == b"arm,smmu-v") || cs.windows(12).any(|w| w == b"riscv,iommu") || cs.windows(11).any(|w| w == b"sifive,iomm") {
                            if let Some((r, _)) = nd.reg { *TOPO_IOMMU.get() = r; }
                        }
                    }
                }
            }
            3 => {
                let len = be32(p) as usize; let no = be32(p.add(4)) as usize; p = p.add(8);
                let nm = (off_strings + no) as *const u8;
                let val = p; p = p.add((len + 3) & !3);
                let mut nl = 0usize; while *nm.add(nl) != 0 { nl += 1; }
                let n = core::slice::from_raw_parts(nm, nl);
                if depth > 0 && depth <= 8 {
                    let nd = &mut stack[depth - 1];
                    if n == b"compatible" {
                        let c = len.min(32);
                        for i in 0..c { nd.compat[i] = *val.add(i); }
                        nd.clen = c;
                    } else if n == b"reg" && len >= 16 {
                        nd.reg = Some((be64(val), be64(val.add(8))));
                    } else if n == b"reg" && len >= 8 {
                        nd.reg = Some((be32(val) as u64, be32(val.add(4)) as u64));
                    }
                }
            }
            4 => {} 9 => break, _ => {}
        }
    }
    let n = unsafe { *TOPO_COUNT.get() };
    serial::write_str("[mk] DT: cpus=");
    serial::write_u32(n as u32);
    serial::write_str(" gicd=");
    serial::write_hex(unsafe { *TOPO_GICD.get() });
    serial::write_str("\n");
    n
}

pub fn probe_topology(dtb: u64) -> bool {
    parse_dtb(dtb as usize) > 0
}


/// ACPI RSDP physical address (absent on DT platforms; seL4 BootInfo chunk 3).
pub fn rsdp_pa() -> Option<u64> { None }

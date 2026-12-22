//! riscv64 platform topology from the device tree (the ARM equivalent of ACPI
//! MADT/SRAT/PPTT on this platform): CPU count/ids, memory bank, GIC
//! interrupt-controller addresses, PSCI method and the RTC/PL011 nodes.
//! Exposes the same `Topology`/`probe_topology`/`parse_dmar` API as the x86
//! ACPI module so shared core code compiles unchanged.

use crate::serial;

pub const MAX_CPUS: usize = 8;

pub struct Topology {
    pub cpu_count: usize,
    pub lapic_base: u64,            // GIC distributor base (ARM analogue)
    pub local_apic_ids: [u8; MAX_CPUS],
}

#[derive(Clone, Copy)]
pub struct DmarUnit {
    pub base: u64,
    pub segment: u16,
    pub flags: u8,
    pub scope_count: u8,
}

static mut TOPO_COUNT: usize = 0;
static mut TOPO_IDS: [u8; MAX_CPUS] = [0; MAX_CPUS];
static mut TOPO_GICD: u64 = 0;
static mut TOPO_GICC: u64 = 0;
static mut TOPO_GICR: u64 = 0;
static mut TOPO_UART: u64 = 0;
static mut TOPO_RTC: u64 = 0;
static mut TOPO_PSM: u64 = 0;
static mut TOPO_IOMMU: u64 = 0;

static mut DMAR_UNITS: [DmarUnit; 4] = [DmarUnit { base: 0, segment: 0, flags: 0, scope_count: 0 }; 4];
static mut DMAR_COUNT: usize = 0;

pub fn topo_count() -> usize { unsafe { TOPO_COUNT } }
pub fn topo_ids() -> [u8; MAX_CPUS] { unsafe { TOPO_IDS } }
pub fn topo_lapic_base() -> u64 { unsafe { TOPO_GICD } }
pub fn gicd_base() -> u64 { unsafe { TOPO_GICD } }
pub fn gicc_base() -> u64 { unsafe { TOPO_GICC } }
pub fn gicr_base() -> u64 { unsafe { TOPO_GICR } }
pub fn uart_base() -> u64 { unsafe { TOPO_UART } }
pub fn rtc_base() -> u64 { unsafe { TOPO_RTC } }
pub fn psci_method() -> u64 { unsafe { TOPO_PSM } }
/// Base address of the platform IOMMU/SMMU node from the device tree (0 when
/// no IOMMU is described, e.g. QEMU virt without `-device arm-smmuv3`).
pub fn iommu_base() -> u64 { unsafe { TOPO_IOMMU } }
pub fn dmar_count() -> usize { unsafe { DMAR_COUNT } }
pub fn dmar_unit(i: usize) -> Option<DmarUnit> {
    unsafe { if i < DMAR_COUNT { Some(DMAR_UNITS[i]) } else { None } }
}

fn be32(p: *const u8) -> u32 {
    unsafe { u32::from_be_bytes([*p, *p.add(1), *p.add(2), *p.add(3)]) }
}
fn be64(p: *const u8) -> u64 {
    ((be32(p) as u64) << 32) | be32(unsafe { p.add(4) }) as u64
}

/// Walk the DTB: count `cpu@N` nodes, record the GIC distributor/CPU/redistributor
/// addresses, UART, RTC, PSCI method and memory bank. Returns the CPU count.
pub fn parse_dtb(dtb: usize) -> usize {
    unsafe {
        parse_dtb_inner(dtb)
    }
}

unsafe fn parse_dtb_inner(dtb: usize) -> usize {
    unsafe {
        TOPO_COUNT = 0;
        TOPO_GICD = 0; TOPO_GICC = 0; TOPO_GICR = 0; TOPO_UART = 0; TOPO_RTC = 0; TOPO_PSM = 0; TOPO_IOMMU = 0;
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
                            if TOPO_COUNT < MAX_CPUS {
                                let id = match nd.reg { Some((r, _)) => r as u8, None => TOPO_COUNT as u8 };
                                TOPO_IDS[TOPO_COUNT] = id;
                                TOPO_COUNT += 1;
                            }
                        } else if cs.windows(10).any(|w| w == b"arm,gic-v3") || cs.windows(13).any(|w| w == b"arm,cortex-a15") || cs.windows(11).any(|w| w == b"sifive,plic") || cs.windows(11).any(|w| w == b"sifive,clin") {
                            if let Some((r, _)) = nd.reg {
                                if TOPO_GICD == 0 { TOPO_GICD = r; }
                                else if TOPO_GICC == 0 { TOPO_GICC = r; }
                                else if TOPO_GICR == 0 { TOPO_GICR = r; }
                            }
                        } else if cs.windows(9).any(|w| w == b"arm,pl011") || cs.windows(8).any(|w| w == b"ns16550a") {
                            if let Some((r, _)) = nd.reg { TOPO_UART = r; }
                        } else if cs.windows(8).any(|w| w == b"pl031") || cs.windows(14).any(|w| w == b"goldfish-rtc") {
                            if let Some((r, _)) = nd.reg { TOPO_RTC = r; }
                        } else if cs.windows(11).any(|w| w == b"arm,psci-0") || cs.windows(9).any(|w| w == b"arm,psci") {
                            if let Some((r, _)) = nd.reg { TOPO_PSM = r; }
                        } else if cs.windows(10).any(|w| w == b"arm,smmu-v") || cs.windows(12).any(|w| w == b"riscv,iommu") || cs.windows(11).any(|w| w == b"sifive,iomm") {
                            if let Some((r, _)) = nd.reg { TOPO_IOMMU = r; }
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
    let n = unsafe { TOPO_COUNT };
    serial::write_str("[mk] DT: cpus=");
    serial::write_u32(n as u32);
    serial::write_str(" gicd=");
    serial::write_hex(unsafe { TOPO_GICD });
    serial::write_str("\n");
    n
}

pub fn probe_topology(dtb: u64) -> bool {
    parse_dtb(dtb as usize) > 0
}

/// ACPI is not used on riscv64 virt; the device tree is the platform table.
/// Kept for API parity with x86: returns 0 units.
pub fn parse_dmar(_rsdp: u64) -> usize { 0 }

pub fn init(_rsdp: u64) -> bool { false }

/// Parse a synthetic ACPI table blob (used by tests / future ACPI boot).
pub fn parse(_rsdp: u64) -> Option<Topology> { None }

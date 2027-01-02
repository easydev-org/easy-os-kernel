//! Minimal ACPI parsing for SMP: RSDP -> XSDT/RSDT -> MADT -> CPU count + LAPIC
//! base. This is platform enumeration only (no device driving).
#![allow(dead_code)]

use crate::serial;
use crate::sync::SyncCell;

// ACPI tables live in low RAM (the identity map covers exactly the RAM the
// PMM manages: [new_reserved_end, pmm::ram_top())). A large -initrd loaded at
// the top of RAM can overwrite the ACPI tables before the kernel runs, leaving
// the RSDP/XSDT/MADT bytes garbage; a garbage table pointer can then point at
// or past ram_top() (e.g. exactly 0xc0000000, unmapped), which faulted with an
// unhandled kernel #PF during early boot. Make every ACPI read bounds-checked:
// out-of-range reads behave as zero so parsing fails cleanly and falls back.
#[inline]
fn acpi_mapped(a: u64) -> bool {
    // The boot identity map covers at least the low 1 GiB (extended to ram_top
    // when RAM is larger). QEMU microvm places the ACPI tables in the last
    // pages of that window (e.g. XSDT at 0x3fffff97 with RAM ending at
    // 0x3fffc000), and the RSDP itself lives in the legacy BIOS area
    // (seL4 `acpi_get_rsdp` scans BIOS_PADDR_START 0xe0000 .. 0x100000).
    // Guard reads only against addresses outside the identity-mapped window.
    let top = crate::pmm::ram_top().max(1u64 << 30);
    (a >= 0x100000 || (a >= 0xe0000 && a < 0x100000)) && a < top
}
#[inline]
fn rd8(a: u64) -> u8 { if !acpi_mapped(a) { return 0; } unsafe { core::ptr::read_unaligned(crate::arch::pa_to_va(a) as *const u8) } }
#[inline]
fn rd16(a: u64) -> u16 { if !acpi_mapped(a) || !acpi_mapped(a + 1) { return 0; } unsafe { core::ptr::read_unaligned(crate::arch::pa_to_va(a) as *const u16) } }
#[inline]
fn rd32(a: u64) -> u32 { if !acpi_mapped(a) || !acpi_mapped(a + 3) { return 0; } unsafe { core::ptr::read_unaligned(crate::arch::pa_to_va(a) as *const u32) } }

pub const MAX_CPUS: usize = 8;

pub struct Topology {
    pub cpu_count: usize,
    pub lapic_base: u64,
    pub local_apic_ids: [u8; MAX_CPUS],
}

fn checksum_ok(addr: u64, len: usize) -> bool {
    if len == 0 || len > (1 << 20) || !acpi_mapped(addr) || !acpi_mapped(addr + len as u64 - 1) {
        return false;
    }
    let mut sum: u8 = 0;
    for i in 0..len {
        sum = sum.wrapping_add(rd8(addr + i as u64));
    }
    sum == 0
}

/// Cached CPU topology from ACPI MADT (parsed once before pmm::init hands out
/// the top-of-RAM ACPI tables as free frames, which would overwrite them).
/// Boot-time topology cache (written once before SMP starts, read-only after).
static TOPO_COUNT: SyncCell<usize> = SyncCell::new(0);
static TOPO_IDS: SyncCell<[u8; MAX_CPUS]> = SyncCell::new([0; MAX_CPUS]);
static TOPO_LAPIC: SyncCell<u64> = SyncCell::new(0);

static RSDP_PA: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
pub fn set_rsdp_pa(rsdp: u64) { RSDP_PA.store(rsdp, core::sync::atomic::Ordering::Relaxed); }
/// Physical address of the ACPI RSDP discovered at boot (seL4 BootInfo chunk 3).
pub fn rsdp_pa() -> Option<u64> {
    let v = RSDP_PA.load(core::sync::atomic::Ordering::Relaxed);
    if v != 0 { Some(v) } else { None }
}

pub fn probe_topology(rsdp: u64) -> bool {
    if rsdp != 0 { set_rsdp_pa(rsdp); }
    if let Some(t) = parse(rsdp) {
        unsafe {
            *TOPO_COUNT.get() = t.cpu_count.min(MAX_CPUS);
            *TOPO_IDS.get() = t.local_apic_ids;
            *TOPO_LAPIC.get() = t.lapic_base;
        }
        return true;
    }
    // Fallback: qemu microvm puts the ACPI tables at the very top of RAM; a
    // large initrd loaded there can overwrite the MADT before the kernel runs.
    // CPUID topology leaves still report the logical CPU count, and QEMU/KVM
    // assigns consecutive APIC IDs 0..N-1 (BSP = 0), so the APIC ID list is
    // the index range.
    let (n, bsp) = crate::cpu::cpuid_topology();
    if n > 1 && bsp == 0 {
        unsafe {
            *TOPO_COUNT.get() = n.min(MAX_CPUS);
            for i in 0..*TOPO_COUNT.get() { (*TOPO_IDS.get())[i] = i as u8; }
            *TOPO_LAPIC.get() = 0xfee0_0000;
        }
        serial::write_str("[mk]   ACPI MADT unavailable; CPUID topology cpus=");
        serial::write_u32(n as u32);
        serial::write_str("\n");
        true
    } else {
        false
    }
}
/// Reserve the physical pages holding the ACPI tables (RSDP's XSDT/RSDT and the
/// tables it lists) so the PMM never hands them out as free RAM. On QEMU
/// microvm the ACPI tables sit in the last pages of the highest RAM region;
/// without this reserve a user service that gets those frames overwrites the
/// FADT/DSDT/etc. before ring-3 `platform` maps and parses them.
/// Must run before `pmm::init`.
pub fn reserve_tables(rsdp: u64) {
    if rsdp == 0 { return; }
    let raw8 = |a: u64| -> u8 { unsafe { core::ptr::read_unaligned(crate::arch::pa_to_va(a) as *const u8) } };
    let raw32 = |a: u64| -> u32 { unsafe { core::ptr::read_unaligned(crate::arch::pa_to_va(a) as *const u32) } };
    let raw64 = |a: u64| -> u64 { unsafe { core::ptr::read_unaligned(crate::arch::pa_to_va(a) as *const u64) } };
    if raw8(rsdp) != b'R' || raw8(rsdp + 1) != b'S' || raw8(rsdp + 2) != b'D' || raw8(rsdp + 3) != b' ' { return; }
    let rev = raw8(rsdp + 15);
    let root = if rev >= 2 { raw64(rsdp + 24) } else { raw32(rsdp + 16) as u64 };
    if root == 0 { return; }
    let mut lo = root & !0xfff;
    let mut hi = (root + 36).min(root + 0x1000);
    let rd32 = |a: u64| -> u32 { raw32(a) };
    let rd64 = |a: u64| -> u64 { raw64(a) };
    let is_sig = |a: u64, sig: &[u8; 4]| -> bool {
        raw8(a) == sig[0] && raw8(a + 1) == sig[1] && raw8(a + 2) == sig[2] && raw8(a + 3) == sig[3]
    };
    // Walk the XSDT/RSDT entries and cover every listed table too.
    if is_sig(root, b"XSDT") || is_sig(root, b"RSDT") {
        let len = rd32(root + 4) as usize;
        let esz = if is_sig(root, b"XSDT") { 8 } else { 4 };
        if len >= 36 && len <= 0x10000 {
            let n = (len - 36) / esz;
            for i in 0..n {
                let e = if esz == 8 { rd64(root + 36 + (i as u64) * 8) } else { rd32(root + 36 + (i as u64) * 4) as u64 };
                if e == 0 { continue; }
                let elen = rd32(e + 4) as u64;
                let e_len = if elen >= 36 && elen <= 0x10000 { elen } else { 0x1000 };
                let es = e & !0xfff;
                let ee = e + e_len;
                if es < lo { lo = es; }
                if ee > hi { hi = ee; }
            }
        }
    }
    // Also cover the RSDP page and a guard page span (tables often share pages).
    let rs = rsdp & !0xfff;
    crate::pmm::reserve_range(rs, 0x1000);
    // Round the end UP so the last table's bytes are covered.
    let hi = (hi + 0xfff) & !0xfff;
    crate::pmm::reserve_range(lo, hi.saturating_sub(lo));
    crate::serial::write_str("[mk]   ACPI tables reserved [");
    crate::serial::write_hex(lo);
    crate::serial::write_str(", ");
    crate::serial::write_hex(hi);
    crate::serial::write_str(")\n");
}

pub fn topo_count() -> usize { unsafe { *TOPO_COUNT.get() } }
pub fn topo_ids() -> [u8; MAX_CPUS] { unsafe { *TOPO_IDS.get() } }
// ---- ACPI DMAR (DMA Remapping Reporting) table discovery ----
//
// DMAR is the VT-d platform description: one or more DMA remapping hardware
// units (DRHD, each with its register base and a device scope = the PCI
// requester IDs it translates) plus optionally a RMRR (reserved memory).
// The kernel parses it so the Iommu (DMA domain) object can be wired to the
// hardware unit that owns a device, rather than only existing as a table.

#[derive(Clone, Copy)]
pub struct DmarUnit {
    /// Register base of the remapping hardware unit (DRHD base_address).
    pub base: u64,
    /// Number of device-scope entries (PCI requester IDs) parsed.
    pub scope_count: u8,
}

const MAX_DMAR_UNITS: usize = 8;
/// Boot-time DMAR cache (written once during ACPI parse, read-only after).
static DMAR_UNITS: SyncCell<[DmarUnit; MAX_DMAR_UNITS]> = SyncCell::new([DmarUnit { base: 0, scope_count: 0 }; MAX_DMAR_UNITS]);
static DMAR_COUNT: SyncCell<usize> = SyncCell::new(0);

pub fn dmar_count() -> usize { unsafe { *DMAR_COUNT.get() } }
pub fn dmar_unit(i: usize) -> Option<DmarUnit> {
    unsafe { if i < *DMAR_COUNT.get() { Some((*DMAR_UNITS.get())[i]) } else { None } }
}

/// Locate the DMAR table through RSDP->XSDT/RSDT and parse its DRHD entries.
/// Returns the number of DMA remapping units discovered (0 when no IOMMU is
/// described, e.g. QEMU microvm without `-device intel-iommu`).
pub fn parse_dmar(rsdp: u64) -> usize {
    unsafe { *DMAR_COUNT.get() = 0; }
    if rsdp == 0 { return 0; }
    if rd8(rsdp) != b'R' || rd8(rsdp + 1) != b'S' || rd8(rsdp + 2) != b'D' { return 0; }
    let rev = rd8(rsdp + 15);
    let xsdt = if rev >= 2 {
        (rd32(rsdp + 24) as u64) | ((rd32(rsdp + 28) as u64) << 32)
    } else {
        rd32(rsdp + 16) as u64
    };
    if xsdt == 0 { return 0; }
    let is_xsdt = rev >= 2;
    let sdt_len = rd32(xsdt + 4) as usize;
    if sdt_len < 36 || sdt_len > (1 << 20) || !checksum_ok(xsdt, sdt_len) { return 0; }
    let entries_start = xsdt + 36;
    let mut dmar = 0u64;
    if is_xsdt {
        let count = (sdt_len - 36) / 8;
        for i in 0..count {
            let p = entries_start + (i as u64) * 8;
            let tbl = (rd32(p) as u64) | ((rd32(p + 4) as u64) << 32);
            if rd8(tbl) == b'D' && rd8(tbl + 1) == b'M' && rd8(tbl + 2) == b'A' && rd8(tbl + 3) == b'R' {
                dmar = tbl; break;
            }
        }
    } else {
        let count = (sdt_len - 36) / 4;
        for i in 0..count {
            let p = entries_start + (i as u64) * 4;
            let tbl = rd32(p) as u64;
            if rd8(tbl) == b'D' && rd8(tbl + 1) == b'M' && rd8(tbl + 2) == b'A' && rd8(tbl + 3) == b'R' {
                dmar = tbl; break;
            }
        }
    }
    if dmar == 0 { return 0; }
    let len = rd32(dmar + 4) as usize;
    if len < 48 || len > (1 << 20) || !checksum_ok(dmar, len) { return 0; }
    // DMAR header: 36-byte ACPI header + host_address_width(1) + flags(1) +
    // reserved(10) = 48 bytes; then remapping structures, each with
    // type(2) length(2) then structure-specific fields.
    let mut off = 48usize;
    while off + 4 <= len {
        let ty = rd16(dmar + off as u64);
        let slen = rd16(dmar + off as u64 + 2) as usize;
        if slen < 4 || off + slen > len { break; }
        if ty == 0 && slen >= 24 {
            // DRHD: flags(1) reserved(1) segment(2) base(8) reserved(1)...
            // Layout: type(2) len(2) flags(1) size(1) segment(2) base(8)
            //         device_scope_offset(1) reserved(1) device_scope[..]
            let base = (rd32(dmar + off as u64 + 8) as u64)
                | ((rd32(dmar + off as u64 + 12) as u64) << 32);
            // DeviceScopeOffset (byte at +16) is the offset from the start of
            // this DRHD structure to the first device-scope entry (0 = none).
            // Each scope entry: type(1) length(1) enumeration_id(2) ...
            let scope_off = rd8(dmar + off as u64 + 16) as usize;
            let mut scopes = 0u8;
            if scope_off >= 18 && scope_off < slen {
                let mut so = scope_off;
                while so + 6 <= slen {
                    let dlen = rd8(dmar + off as u64 + so as u64 + 1) as usize;
                    if dlen < 6 || so + dlen > slen { break; }
                    scopes = scopes.saturating_add(1);
                    so += dlen;
                }
            }
            unsafe {
                if *DMAR_COUNT.get() < MAX_DMAR_UNITS {
                    (*DMAR_UNITS.get())[*DMAR_COUNT.get()] = DmarUnit { base, scope_count: scopes };
                    *DMAR_COUNT.get() += 1;
                }
            }
        }
        off += slen;
    }
    if unsafe { *DMAR_COUNT.get() } > 0 {
        serial::write_str("[mk]   ACPI DMAR: units=");
        serial::write_u32(unsafe { *DMAR_COUNT.get() } as u32);
        serial::write_str(" base0=");
        serial::write_hex(unsafe { (*DMAR_UNITS.get())[0].base });
        serial::write_str(" scopes0=");
        serial::write_u32(unsafe { (*DMAR_UNITS.get())[0].scope_count } as u32);
        serial::write_str("\n");
    }
    unsafe { *DMAR_COUNT.get() }
}

/// Parse ACPI to discover CPUs. `rsdp` is the physical RSDP address from PVH.
pub fn parse(rsdp: u64) -> Option<Topology> {
    if rsdp == 0 {
        return None;
    }
    // RSDP: signature "RSD PTR ", v2 has XSDT at offset 24 (u64), length 36+.
    if rd8(rsdp) != b'R' || rd8(rsdp + 1) != b'S' || rd8(rsdp + 2) != b'D' {
        return None;
    }
    let rev = rd8(rsdp + 15);
    let xsdt = if rev >= 2 {
        // ACPI 2.0+ RSDP: XSDT address is a 63-bit field at offset 24.
        let lo = rd32(rsdp + 24) as u64;
        let hi = rd32(rsdp + 28) as u64;
        lo | (hi << 32)
    } else {
        // ACPI 1.0 RSDT address: a single 32-bit cell at offset 16.
        rd32(rsdp + 16) as u64
    };
    if xsdt == 0 {
        return None;
    }
    let is_xsdt = rev >= 2;
    if rd8(xsdt) != b'X' || rd8(xsdt + 1) != b'S' || rd8(xsdt + 2) != b'D' || rd8(xsdt + 3) != b'T' {
        // maybe it's "RSDT"
        if !(rd8(xsdt) == b'R' && rd8(xsdt + 1) == b'S' && rd8(xsdt + 2) == b'D' && rd8(xsdt + 3) == b'T') {
            return None;
        }
    }
    let sdt_len = rd32(xsdt + 4) as usize;
    if sdt_len < 36 || sdt_len > (1 << 20) || !checksum_ok(xsdt, sdt_len) {
        return None;
    }
    let entries_start = xsdt + 36;
    let mut madt = 0u64;
    if is_xsdt {
        let count = (sdt_len - 36) / 8;
        for i in 0..count {
            let p = entries_start + (i as u64) * 8;
            let lo = rd32(p) as u64;
            let hi = rd32(p + 4) as u64;
            let tbl = lo | (hi << 32);
            if rd8(tbl) == b'A' && rd8(tbl + 1) == b'P' && rd8(tbl + 2) == b'I' && rd8(tbl + 3) == b'C' {
                let sig = [rd8(tbl), rd8(tbl + 1), rd8(tbl + 2), rd8(tbl + 3)];
                let _ = sig;
                // MADT is "APIC" for type... actually MADT signature is "APIC".
                madt = tbl;
                break;
            }
        }
    } else {
        let count = (sdt_len - 36) / 4;
        for i in 0..count {
            let p = entries_start + (i as u64) * 4;
            let tbl = rd32(p) as u64;
            if rd8(tbl) == b'A' && rd8(tbl + 1) == b'P' && rd8(tbl + 2) == b'I' && rd8(tbl + 3) == b'C' {
                madt = tbl;
                break;
            }
        }
    }
    if madt == 0 {
        return None;
    }
    // MADT: header 36 bytes, then records: type(1) len(1) ...
    let madt_len = rd32(madt + 4) as usize;
    if madt_len < 44 || madt_len > (1 << 20) { return None; }
    let lapic_base = rd32(madt + 36) as u64; // local APIC address
    let mut cpus = 0usize;
    let mut ids = [0u8; MAX_CPUS];
    let mut off = 44usize; // records start after 8-byte LAPIC addr+flags
    while off + 2 <= madt_len {
        let ty = rd8(madt + off as u64);
        let len = rd8(madt + off as u64 + 1) as usize;
        if len < 2 {
            break;
        }
        // type 0 = Processor Local APIC: acpi_uid(1) apic_id(1) flags(4)
        if ty == 0 && len >= 8 {
            let apic_id = rd8(madt + off as u64 + 3);
            let flags = rd32(madt + off as u64 + 4);
            if flags & 1 != 0 && cpus < MAX_CPUS {
                ids[cpus] = apic_id;
                cpus += 1;
            }
        }
        off += len;
    }
    serial::write_str("[mk]   ACPI: cpus=");
    serial::write_u32(cpus as u32);
    serial::write_str(" lapic_base=");
    serial::write_hex(lapic_base);
    serial::write_str("\n");
    Some(Topology { cpu_count: cpus, lapic_base, local_apic_ids: ids })
}

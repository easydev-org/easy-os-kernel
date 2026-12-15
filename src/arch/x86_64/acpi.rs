//! Minimal ACPI parsing for SMP: RSDP -> XSDT/RSDT -> MADT -> CPU count + LAPIC
//! base. This is platform enumeration only (no device driving).

use crate::serial;

#[inline]
fn rd8(a: u64) -> u8 { unsafe { core::ptr::read_unaligned(a as *const u8) } }
#[inline]
fn rd32(a: u64) -> u32 { unsafe { core::ptr::read_unaligned(a as *const u32) } }

pub const MAX_CPUS: usize = 8;

pub struct Topology {
    pub cpu_count: usize,
    pub lapic_base: u64,
    pub local_apic_ids: [u8; MAX_CPUS],
}

fn checksum_ok(addr: u64, len: usize) -> bool {
    let mut sum: u8 = 0;
    for i in 0..len {
        sum = sum.wrapping_add(rd8(addr + i as u64));
    }
    sum == 0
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
    let mut xsdt = 0u64;
    if rev >= 2 {
        // XSDT address (u64) at offset 24
        let lo = rd32(rsdp + 24) as u64;
        let hi = rd32(rsdp + 28) as u64;
        xsdt = lo | (hi << 32);
    } else {
        // RSDT (u32) at offset 16
        let lo = rd32(rsdp + 16) as u64;
        let hi = rd32(rsdp + 20) as u64;
        xsdt = lo | (hi << 32);
    }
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
    if !checksum_ok(xsdt, sdt_len) {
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

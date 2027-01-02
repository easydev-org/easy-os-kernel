#![allow(dead_code)]
use crate::sync::SyncCell;

/// Boot DTB address, written once at boot and read-only afterwards.
static DTB: SyncCell<usize> = SyncCell::new(0);
/// Discovered MMIO windows; written once during boot discovery.
static SLOTS: SyncCell<[(u64, u64, u32); 32]> = SyncCell::new([(0, 0, 0xFFFF_FFFF); 32]);
/// Written once during boot discovery; read-only afterwards.
static NSLOTS: SyncCell<usize> = SyncCell::new(0);

pub fn init(dtb: Option<&[u8]>) -> bool { dtb.is_some() }
pub fn set_dtb(addr: usize) { unsafe { *DTB.get() = addr } }
pub fn slot_count() -> usize { unsafe { *NSLOTS.get() } }

pub fn scan_virtio() {
    unsafe {
        let dtb_pa = *DTB.get(); if dtb_pa == 0 { return; }
        let dtb = crate::arch::riscv64::paging::pa_to_va(dtb_pa as u64) as usize;
        let base = dtb as *const u8;
        let be32 = |p: *const u8| u32::from_be_bytes([*p, *p.add(1), *p.add(2), *p.add(3)]);
        if be32(base) != 0xd00d_feed { return; }
        let total = be32(base.add(4)) as usize;
        let off_rsv = be32(base.add(16)) as usize;
        let off_struct = dtb + off_rsv;
        let off_strings = dtb + be32(base.add(12)) as usize;
        let end = dtb + total;
        let mut p = off_struct as *const u8;
        let mut nb: Option<(u64,u64)> = None; let mut m = false;
        let mut ni: u32 = 0xFFFF_FFFF;
        *NSLOTS.get() = 0;
        while (p as usize) < end {
            let tok = be32(p); p = p.add(4);
            match tok {
                1 => { let mut l=0; while *p.add(l)!=0 {l+=1;} p=p.add((l+1+3)&!3); nb=None; m=false; ni=0xFFFF_FFFF; }
                2 => { if m { if let Some(r)=nb { if *NSLOTS.get()<32 { (*SLOTS.get())[*NSLOTS.get()]=(r.0, r.1, ni); *NSLOTS.get()+=1; } } } m=false; }
                3 => { let len=be32(p) as usize; let no=be32(p.add(4)) as usize; p=p.add(8);
                    let nm=(off_strings+no) as *const u8; let val=p; p=p.add((len+3)&!3);
                    let mut nl=0; while *nm.add(nl)!=0 {nl+=1;}
                    let n=core::slice::from_raw_parts(nm,nl);
                    if n==b"compatible" { let cs=core::slice::from_raw_parts(val,len);
                        if has(cs,b"virtio,mmio") { m=true; } }
                    else if n==b"reg" && len>=16 {
                        let hi=be32(val) as u64; let lo=be32(val.add(4)) as u64;
                        let shi=be32(val.add(8)) as u64; let slo=be32(val.add(12)) as u64;
                        nb=Some(((hi<<32)|lo, (shi<<32)|slo)); }
                    else if n==b"interrupts" && len>=4 {
                        // PLIC source number (single cell).
                        ni = be32(val);
                    } }
                4 => {} 9 => break, _ => {}
            }
        }
    }
}
fn has(cs:&[u8],w:&[u8])->bool{let mut i=0;while i<cs.len(){let s=i;while i<cs.len()&&cs[i]!=0{i+=1;}if &cs[s..i]==w{return true;}i+=1;}false}

pub fn slot_window(i: u64) -> Option<(u64, u64)> {
    unsafe { if (i as usize) < *NSLOTS.get() { let s = (*SLOTS.get())[i as usize]; Some((s.0, s.1)) } else { None } }
}
/// PLIC source number of the device on slot `i` (from the DTB `interrupts`).
pub fn slot_irq(i: u64) -> Option<u32> {
    unsafe {
        if (i as usize) < *NSLOTS.get() {
            let irq = (*SLOTS.get())[i as usize].2;
            if irq != 0xFFFF_FFFF { return Some(irq); }
        }
        None
    }
}

/// Boot DTB physical address and total size (seL4 BootInfo FDT chunk).
pub fn dtb_info() -> Option<(u64, u64)> {
    unsafe {
        let dtb_pa = *DTB.get();
        if dtb_pa == 0 { return None; }
        let dtb_va = crate::arch::riscv64::paging::pa_to_va(dtb_pa as u64) as usize;
        let be32 = |p: *const u8| u32::from_be_bytes([*p, *p.add(1), *p.add(2), *p.add(3)]);
        if be32(dtb_va as *const u8) != 0xd00d_feed { return None; }
        let total = be32((dtb_va as *const u8).add(4)) as u64;
        Some((dtb_pa as u64, total))
    }
}

/// Non-RAM MMIO ranges discovered (DT platforms: the discovered device windows;
/// the GIC/UART/platform windows are additionally carved by the boot loader).
pub fn device_ranges(out: &mut [(u64, u64)]) -> usize {
    // seL4 create_untypeds covers all non-RAM platform MMIO: qemu-riscv-virt
    // CLINT, PLIC, PL011 UART and the Goldfish RTC.
    const PLATFORM_MMIO: [(u64, u64); 4] = [
        (0x0200_0000, 0x0001_0000), // CLINT
        (0x0c00_0000, 0x0040_0000), // PLIC
        (0x1000_0000, 0x0000_1000), // PL011 UART
        (0x0010_1000, 0x0000_1000), // Goldfish RTC
    ];
    unsafe {
        let mut n = (*NSLOTS.get()).min(out.len());
        for i in 0..n {
            let s = (*SLOTS.get())[i];
            out[i] = (s.0 & !0xfff, (s.1 + 0xfff) & !0xfff);
        }
        for &(b, l) in PLATFORM_MMIO.iter() {
            if n >= out.len() { break; }
            let mut dup = false;
            for k in 0..n { if out[k].0 == b { dup = true; break; } }
            if !dup { out[n] = (b, l); n += 1; }
        }
        n
    }
}

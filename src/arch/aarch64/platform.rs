//! aarch64 platform device discovery from the DTB (virtio,mmio windows).
#![allow(dead_code)]

use crate::sync::SyncCell;

/// Boot DTB address, written once at boot and read-only afterwards.
static DTB: SyncCell<usize> = SyncCell::new(0);
/// Discovered MMIO windows; written once during boot discovery.
static SLOTS: SyncCell<[(u64, u64, u32); 32]> = SyncCell::new([(0, 0, 0xFFFF_FFFF); 32]);
/// Written once during boot discovery; read-only afterwards.
static NSLOTS: SyncCell<usize> = SyncCell::new(0);

pub fn init(dtb: Option<&[u8]>) -> bool {
    // A DTB was passed: keep its address and enumerate the virtio,mmio slots.
    if let Some(blob) = dtb {
        unsafe { *DTB.get() = blob.as_ptr() as usize; }
        scan_virtio();
        return true;
    }
    false
}
pub fn set_dtb(addr: usize) { unsafe { *DTB.get() = crate::arch::aarch64::paging::pa_to_va(addr as u64) as usize; } scan_virtio(); }
pub fn slot_count() -> usize { unsafe { *NSLOTS.get() } }

/// The harness pins the virt DTB at 0x4800_0000; walk it for virtio,mmio nodes.
pub fn scan_virtio() {
    unsafe {
        let dtb = *DTB.get();
        if dtb == 0 { return; }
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
                    else if n==b"interrupts" && len>=12 {
                        // GIC interrupt specifier: <type num flags>. type 0 = SPI
                        // (INTID = 32 + num), type 1 = PPI (INTID = num).
                        let ty = be32(val); let num = be32(val.add(4));
                        ni = if ty == 0 { 32 + num } else { num };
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
/// GIC INTID of the device on slot `i` (from the DTB `interrupts` property).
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
        let dtb = *DTB.get();
        // DTB is stored as a kernel pointer (pa_to_va); report the physical address.
        let dtb_pa = if (dtb as u64) >= crate::arch::aarch64::paging::PPTR_BASE { crate::arch::aarch64::paging::va_to_pa(dtb as u64) } else { dtb as u64 };
        if dtb == 0 { return None; }
        let be32 = |p: *const u8| u32::from_be_bytes([*p, *p.add(1), *p.add(2), *p.add(3)]);
        if be32(dtb as *const u8) != 0xd00d_feed { return None; }
        let total = be32((dtb as *const u8).add(4)) as u64;
        Some((dtb_pa, total))
    }
}

/// Non-RAM MMIO ranges discovered (DT platforms: the discovered device windows;
/// the GIC/UART/platform windows are additionally carved by the boot loader).
pub fn device_ranges(out: &mut [(u64, u64)]) -> usize {
    // seL4 create_untypeds covers ALL non-RAM platform MMIO, not only the
    // virtio windows: add the qemu-arm-virt GIC distributor/CPU interface/
    // redistributor and PL011 UART windows so ring 3 can obtain Device caps
    // for the interrupt controller and console.
    const PLATFORM_MMIO: [(u64, u64); 4] = [
        (0x0800_0000, 0x0001_0000), // GICD (GICv2 4K / GICv3 64K)
        (0x0801_0000, 0x0001_0000), // GICC (GICv2 CPU interface)
        (0x080a_0000, 0x0020_0000), // GICR (GICv3 redistributors, 2 cores)
        (0x0900_0000, 0x0000_1000), // PL011 UART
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

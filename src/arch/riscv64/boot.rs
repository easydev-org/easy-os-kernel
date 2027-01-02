//! riscv64 boot info from the DTB: RAM ranges + /chosen initrd, same API as the
//! aarch64 boot.rs so shared core code is unchanged. QEMU passes the FDT address
//! in a1 at entry; we stash it and walk it.
#![allow(dead_code)]

#[repr(C)] pub struct HvmStartInfo {
    pub magic: u32, pub version: u32, pub flags: u32, pub nr_modules: u32,
    pub modlist_paddr: u64, pub cmdline_paddr: u64, pub rsdp_paddr: u64,
    pub memmap_paddr: u64, pub memmap_entries: u32, pub reserved: u32,
}

pub const DTB_ADDR: usize = 0x8700_0000;
/// Boot DTB address; written once at boot and read-only afterwards.
static DTB: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(DTB_ADDR);
pub fn set_dtb(a: usize) { DTB.store(a, core::sync::atomic::Ordering::Relaxed) }
fn dtb_ptr() -> usize { DTB.load(core::sync::atomic::Ordering::Relaxed) }
/// Kernel pointer to the boot DTB (via the direct map).
fn dtb_va() -> usize { crate::arch::riscv64::paging::pa_to_va(dtb_ptr() as u64) as usize }

fn be32(p: *const u8) -> u32 { unsafe { u32::from_be_bytes([*p,*p.add(1),*p.add(2),*p.add(3)]) } }

pub fn for_each_ram<F: FnMut(u64, u64)>(_si: u64, mut f: F) -> usize {
    let base = dtb_va() as *const u8;
    unsafe {
        if be32(base) != 0xd00d_feed { return 0; }
        let total = be32(base.add(4)) as usize;
        let off_rsv = be32(base.add(16)) as usize;
        let off_struct = dtb_va() + off_rsv;
        let end = dtb_va() + total;
        let mut p = off_struct as *const u8;
        let mut node_is_mem = false; let mut count = 0usize;
        while (p as usize) < end {
            let tok = be32(p); p = p.add(4);
            match tok {
                1 => { let name = p; let mut l=0; while *p.add(l)!=0 {l+=1;}
                    let nm = core::slice::from_raw_parts(name, l); node_is_mem = nm.starts_with(b"memory");
                    p = p.add((l+1+3)&!3); }
                2 => { node_is_mem = false; }
                3 => { let len=be32(p) as usize; p=p.add(8); let val=p; p=p.add((len+3)&!3);
                    if node_is_mem {
                        let mut off=0;
                        while off+16<=len {
                            let ah=be32(val.add(off)) as u64; let al=be32(val.add(off+4)) as u64;
                            let sh=be32(val.add(off+8)) as u64; let sl=be32(val.add(off+12)) as u64;
                            let a=(ah<<32)|al; let s=(sh<<32)|sl;
                            if s>0 { f(a,s); count+=1; } off+=16;
                        }
                    } }
                4 => {} 9 => break, _ => {}
            }
        }
        count
    }
}


/// Boot cmdline from the DTB `/chosen/bootargs` property (empty if absent).
pub fn cmdline(_si: u64) -> &'static [u8] {
    let dtb = crate::arch::riscv64::paging::pa_to_va(DTB_ADDR as u64) as usize;
    unsafe {
        let base = dtb as *const u8;
        if be32(base) != 0xd00d_feed { return &[]; }
        let total = be32(base.add(4)) as usize;
        let off_rsv = be32(base.add(16)) as usize;
        let off_struct = crate::arch::riscv64::paging::pa_to_va(dtb as u64) as usize + off_rsv;
        let off_strings = crate::arch::riscv64::paging::pa_to_va(dtb as u64) as usize + be32(base.add(12)) as usize;
        let end = crate::arch::riscv64::paging::pa_to_va(dtb as u64) as usize + total;
        let mut p = off_struct as *const u8;
        let mut in_chosen = false;
        while (p as usize) < end {
            let tok = be32(p); p = p.add(4);
            match tok {
                1 => { let name = p; let mut l = 0; while *p.add(l) != 0 { l += 1; }
                    let nm = core::slice::from_raw_parts(name, l);
                    in_chosen = nm == b"chosen"; p = p.add((l + 1 + 3) & !3); }
                2 => { in_chosen = false; }
                3 => { let len = be32(p) as usize; let no = be32(p.add(4)) as usize;
                    p = p.add(8); let val = p; p = p.add((len + 3) & !3);
                    if !in_chosen { continue; }
                    let np = (off_strings + no) as *const u8;
                    let mut nl = 0; while *np.add(nl) != 0 { nl += 1; }
                    let nm = core::slice::from_raw_parts(np, nl);
                    if nm == b"bootargs" {
                        let mut n = len; while n > 0 && *val.add(n - 1) == 0 { n -= 1; }
                        return core::slice::from_raw_parts(val, n);
                    } }
                4 => {} 9 => break, _ => {}
            }
        }
        &[]
    }
}

/// Timer/counter frequency (Hz) from the boot DTB `/cpus/timebase-frequency`
/// (seL4 platform TIMER_FREQUENCY, which comes from the same DTS property).
/// Falls back to the QEMU virt 10 MHz timebase when the DTB/property is absent.
pub fn timebase_hz() -> u64 {
    let base = dtb_va() as *const u8;
    unsafe {
        if be32(base) != 0xd00d_feed { return 10_000_000; }
        let total = be32(base.add(4)) as usize;
        let off_rsv = be32(base.add(16)) as usize;
        let off_struct = dtb_va() + off_rsv;
        let off_strings = dtb_va() + be32(base.add(12)) as usize;
        let end = dtb_va() + total;
        let mut p = off_struct as *const u8;
        let mut found = 0u64;
        while (p as usize) < end {
            let tok = be32(p); p = p.add(4);
            match tok {
                1 => { let mut l = 0; while *p.add(l) != 0 { l += 1; } p = p.add((l + 1 + 3) & !3); }
                2 => {}
                3 => {
                    let len = be32(p) as usize; let no = be32(p.add(4)) as usize; p = p.add(8);
                    let val = p; p = p.add((len + 3) & !3);
                    let np = (off_strings + no) as *const u8; let mut nl = 0; while *np.add(nl) != 0 { nl += 1; }
                    let nm = core::slice::from_raw_parts(np, nl);
                    if nm == b"timebase-frequency" && len >= 4 {
                        found = be32(val) as u64;
                        if found != 0 { break; }
                    }
                }
                4 => {} 9 => break, _ => {}
            }
        }
        if found != 0 { found } else { 10_000_000 }
    }
}

pub fn dtb(_si: u64) -> Option<&'static [u8]> { None }
pub fn module(_si: u64, i: usize) -> Option<(u64, u64)> {
    if i != 0 { return None; }
    chosen_initrd().map(|(a,b)| (a, b-a))
}
pub fn chosen_initrd() -> Option<(u64, u64)> {
    let base = dtb_va() as *const u8;
    unsafe {
        if be32(base) != 0xd00d_feed { return None; }
        let total = be32(base.add(4)) as usize;
        let off_rsv = be32(base.add(16)) as usize;
        let off_struct = dtb_va() + off_rsv;
        let off_strings = dtb_va() + be32(base.add(12)) as usize;
        let end = dtb_va() + total;
        let mut p = off_struct as *const u8;
        let mut in_chosen = false; let mut start=None; let mut stop=None;
        while (p as usize) < end {
            let tok = be32(p); p = p.add(4);
            match tok {
                1 => { let name=p; let mut l=0; while *p.add(l)!=0 {l+=1;}
                    let nm=core::slice::from_raw_parts(name,l); in_chosen = nm==b"chosen";
                    p=p.add((l+1+3)&!3); }
                2 => { in_chosen=false; }
                3 => { let len=be32(p) as usize; let no=be32(p.add(4)) as usize; p=p.add(8);
                    let val=p; p=p.add((len+3)&!3);
                    if !in_chosen { continue; }
                    let np=(off_strings+no) as *const u8; let mut nl=0; while *np.add(nl)!=0 {nl+=1;}
                    let nm=core::slice::from_raw_parts(np,nl);
                    let rd=|l:usize| -> u64 { if l>=8 {((be32(val) as u64)<<32)|be32(val.add(4)) as u64} else if l>=4 {be32(val) as u64} else {0} };
                    if nm==b"linux,initrd-start" || nm==b"initrd-start" { start=Some(rd(len)); }
                    else if nm==b"linux,initrd-end" || nm==b"initrd-end" { stop=Some(rd(len)); } }
                4 => {} 9 => break, _ => {}
            }
        }
        match (start, stop) { (Some(a),Some(b)) if b>a => Some((a,b)), _ => None }
    }
}

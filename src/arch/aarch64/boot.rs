//! aarch64 boot info from the DTB: RAM ranges (memory nodes) and modules.
//! Same API as x86 boot.rs (PVH) so shared core code is unchanged.
#![allow(dead_code)]

#[repr(C)] pub struct HvmStartInfo {
    pub magic: u32, pub version: u32, pub flags: u32, pub nr_modules: u32,
    pub modlist_paddr: u64, pub cmdline_paddr: u64, pub rsdp_paddr: u64,
    pub memmap_paddr: u64, pub memmap_entries: u32, pub reserved: u32,
}

// DTB pinned by the harness.
pub const DTB_ADDR: usize = 0x4800_0000;
#[inline(always)] fn dtb_va() -> usize { crate::arch::aarch64::paging::pa_to_va(DTB_ADDR as u64) as usize }

fn be32(p: *const u8) -> u32 { unsafe { u32::from_be_bytes([*p,*p.add(1),*p.add(2),*p.add(3)]) } }

/// Walk the DTB `/memory` node reg entries calling f(addr,size) for each RAM range.
pub fn for_each_ram<F: FnMut(u64, u64)>(_start_info: u64, mut f: F) -> usize {
    let dtb = dtb_va();
    unsafe {
        let base = dtb as *const u8;
        if be32(base) != 0xd00d_feed { return 0; }
        let total = be32(base.add(4)) as usize;
        let off_rsv = be32(base.add(16)) as usize;
        let off_struct = dtb + off_rsv;
        let end = dtb + total;
        let mut p = off_struct as *const u8;
        let mut node_is_mem = false;
        let mut count = 0usize;
        let mut depth = 0i32;
        while (p as usize) < end {
            let tok = be32(p); p = p.add(4);
            match tok {
                1 => { // BEGIN_NODE: name at p; it's a memory node if name starts "memory"
                    let name = p; let mut l=0; while *p.add(l)!=0 {l+=1;}
                    let nm = core::slice::from_raw_parts(name, l);
                    node_is_mem = nm.starts_with(b"memory");
                    p = p.add((l+1+3)&!3); depth += 1;
                }
                2 => { depth -= 1; node_is_mem = false; }
                3 => { let len=be32(p) as usize; p=p.add(8);
                    let val=p; p=p.add((len+3)&!3);
                    if node_is_mem {
                        // reg: #address-cells=2,#size-cells=2 => (addr_hi,addr_lo,size_hi,size_lo)
                        let mut off = 0;
                        while off + 16 <= len {
                            let ah=be32(val.add(off)) as u64; let al=be32(val.add(off+4)) as u64;
                            let sh=be32(val.add(off+8)) as u64; let sl=be32(val.add(off+12)) as u64;
                            let a=(ah<<32)|al; let s=(sh<<32)|sl;
                            if s>0 { f(a,s); count+=1; }
                            off += 16;
                        }
                    }
                }
                4 => {} 9 => break, _ => {}
            }
        }
        let _ = depth;
        count
    }
}


/// Boot cmdline from the DTB `/chosen/bootargs` property (empty if absent).
pub fn cmdline(_si: u64) -> &'static [u8] {
    let dtb = dtb_va();
    unsafe {
        let base = dtb as *const u8;
        if be32(base) != 0xd00d_feed { return &[]; }
        let total = be32(base.add(4)) as usize;
        let off_rsv = be32(base.add(16)) as usize;
        let off_struct = dtb + off_rsv;
        let off_strings = dtb + be32(base.add(12)) as usize;
        let end = dtb + total;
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

pub fn dtb(_si: u64) -> Option<&'static [u8]> { None }
/// The initrd (qemu -initrd) is exposed at /chosen/linux,initrd-start/end. We
/// present it as module 0: (paddr, size). This is how the root task / initramfs
/// is discovered on aarch64 (no PVH).
pub fn module(_si: u64, i: usize) -> Option<(u64, u64)> {
    if i != 0 { return None; }
    chosen_initrd().map(|(a, b)| (a, b - a))
}
// ---- /chosen initrd discovery (qemu -initrd => chosen/linux,initrd-start/end) ----
/// Walk the DTB and find the /chosen node's linux,initrd-start/end (or
/// linux,initrd-start/end under /chosen). Returns (start, end) physical range.
pub fn chosen_initrd() -> Option<(u64, u64)> {
    let dtb = dtb_va();
    unsafe {
        let base = dtb as *const u8;
        if be32(base) != 0xd00d_feed { return None; }
        let total = be32(base.add(4)) as usize;
        let off_rsv = be32(base.add(16)) as usize;
        let off_struct = dtb + off_rsv;
        let off_strings = dtb + be32(base.add(12)) as usize;
        let end = dtb + total;
        let mut p = off_struct as *const u8;
        let mut in_chosen = false;
        let mut start: Option<u64> = None;
        let mut stop: Option<u64> = None;
        while (p as usize) < end {
            let tok = be32(p); p = p.add(4);
            match tok {
                1 => { // BEGIN_NODE name
                    let name = p; let mut l = 0; while *p.add(l) != 0 { l += 1; }
                    let nm = core::slice::from_raw_parts(name, l);
                    in_chosen = nm == b"chosen";
                    p = p.add((l + 1 + 3) & !3);
                }
                2 => { in_chosen = false; } // END_NODE (best-effort; chosen is top-level)
                3 => { // PROP: len, nameoff, value
                    let len = be32(p) as usize; let no = be32(p.add(4)) as usize;
                    p = p.add(8);
                    let val = p; p = p.add((len + 3) & !3);
                    if !in_chosen { continue; }
                    let np = (off_strings + no) as *const u8;
                    let mut nl = 0; while *np.add(nl) != 0 { nl += 1; }
                    let nm = core::slice::from_raw_parts(np, nl);
                    // Value is big-endian cell(s). 1 cell (4B) or 2 cells (8B).
                    let read_cells = |len: usize| -> u64 {
                        if len >= 8 {
                            ((be32(val) as u64) << 32) | be32(val.add(4)) as u64
                        } else if len >= 4 {
                            be32(val) as u64
                        } else { 0 }
                    };
                    if nm == b"linux,initrd-start" || nm == b"initrd-start" {
                        start = Some(read_cells(len));
                    } else if nm == b"linux,initrd-end" || nm == b"initrd-end" {
                        stop = Some(read_cells(len));
                    }
                }
                4 => {} 9 => break, _ => {}
            }
        }
        match (start, stop) {
            (Some(a), Some(b)) if b > a => Some((a, b)),
            _ => None,
        }
    }
}

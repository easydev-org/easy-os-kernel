//! aarch64 platform device discovery from the DTB (virtio,mmio windows).

pub const MMIO_BASE: u64 = 0x0a00_0000;
pub const MMIO_STRIDE: u64 = 0x200;
pub const MMIO_SLOTS: u64 = 32;

#[derive(Clone, Copy, PartialEq)]
pub enum Source { Fixed, DeviceTree, None }

static mut DTB: usize = 0;
static mut SLOTS: [(u64, u64); 32] = [(0, 0); 32];
static mut NSLOTS: usize = 0;

pub fn init(dtb: Option<&[u8]>) -> bool {
    // A DTB was passed: keep its address and enumerate the virtio,mmio slots.
    if let Some(blob) = dtb {
        unsafe { DTB = blob.as_ptr() as usize; }
        scan_virtio();
        return true;
    }
    false
}
pub fn set_dtb(addr: usize) { unsafe { DTB = addr; } scan_virtio(); }
pub fn source() -> Source { if unsafe { DTB } != 0 { Source::DeviceTree } else { Source::None } }
pub fn slot_count() -> usize { unsafe { NSLOTS } }

/// The harness pins the virt DTB at 0x4800_0000; walk it for virtio,mmio nodes.
pub fn scan_virtio() {
    unsafe {
        let dtb = DTB;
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
        NSLOTS = 0;
        while (p as usize) < end {
            let tok = be32(p); p = p.add(4);
            match tok {
                1 => { let mut l=0; while *p.add(l)!=0 {l+=1;} p=p.add((l+1+3)&!3); nb=None; m=false; }
                2 => { if m { if let Some(r)=nb { if NSLOTS<32 { SLOTS[NSLOTS]=r; NSLOTS+=1; } } } m=false; }
                3 => { let len=be32(p) as usize; let no=be32(p.add(4)) as usize; p=p.add(8);
                    let nm=(off_strings+no) as *const u8; let val=p; p=p.add((len+3)&!3);
                    let mut nl=0; while *nm.add(nl)!=0 {nl+=1;}
                    let n=core::slice::from_raw_parts(nm,nl);
                    if n==b"compatible" { let cs=core::slice::from_raw_parts(val,len);
                        if has(cs,b"virtio,mmio") { m=true; } }
                    else if n==b"reg" && len>=16 {
                        let hi=be32(val) as u64; let lo=be32(val.add(4)) as u64;
                        let shi=be32(val.add(8)) as u64; let slo=be32(val.add(12)) as u64;
                        nb=Some(((hi<<32)|lo, (shi<<32)|slo)); } }
                4 => {} 9 => break, _ => {}
            }
        }
    }
}
fn has(cs:&[u8],w:&[u8])->bool{let mut i=0;while i<cs.len(){let s=i;while i<cs.len()&&cs[i]!=0{i+=1;}if &cs[s..i]==w{return true;}i+=1;}false}

pub fn slot_window(i: u64) -> Option<(u64, u64)> {
    unsafe { if (i as usize) < NSLOTS { Some(SLOTS[i as usize]) } else { None } }
}
pub fn slot_irq(_i: u64) -> Option<u32> { None }
pub fn find_slot(_dev_id: u32) -> Option<u64> { None }
pub fn find_slot_nth(_dev_id: u32, _nth: usize) -> Option<u64> { None }

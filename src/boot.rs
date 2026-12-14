//! PVH boot information: parse the `hvm_start_info` structure QEMU's microvm
//! loader passes in %ebx (forwarded to us as the first kmain argument).
//!
//! Spec: https://xenbits.xen.org/docs/unstable/hypercall/x86_64/include,public,arch-x86,hvm,start_info.h.html

pub const PVH_MAGIC: u32 = 0x336e_c578;

#[repr(C)]
pub struct HvmStartInfo {
    pub magic: u32,
    pub version: u32,
    pub flags: u32,
    pub nr_modules: u32,
    pub modlist_paddr: u64,
    pub cmdline_paddr: u64,
    pub rsdp_paddr: u64,
    // version 1+
    pub memmap_paddr: u64,
    pub memmap_entries: u32,
    pub reserved: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct MemMapEntry {
    pub addr: u64,
    pub size: u64,
    pub ty: u32, // 1 = RAM
    pub reserved: u32,
}

pub const MEM_RAM: u32 = 1;

/// Parse the boot info pointer. Returns the (base, len) of the RAM region with
/// the highest address — on microvm that is the bulk of guest memory, since the
/// low 1 MiB..~16 MiB holds the kernel image and reserved areas.
/// RSDP physical address from PVH start_info (0 if absent).
pub fn rsdp_addr(start_info: u64) -> u64 {
    if start_info == 0 {
        return 0;
    }
    let si = unsafe { &*(start_info as *const HvmStartInfo) };
    if si.magic != PVH_MAGIC {
        return 0;
    }
    si.rsdp_paddr
}

pub fn find_main_ram(start_info: u64) -> Option<(u64, u64, u32)> {
    if start_info == 0 {
        return None;
    }
    let si = unsafe { &*(start_info as *const HvmStartInfo) };
    if si.magic != PVH_MAGIC {
        return None;
    }
    let mut best: Option<(u64, u64)> = None;
    if si.memmap_paddr != 0 {
        let entries = unsafe {
            core::slice::from_raw_parts(
                si.memmap_paddr as *const MemMapEntry,
                si.memmap_entries as usize,
            )
        };
        for e in entries {
            if e.ty == MEM_RAM {
                if best.map_or(true, |(_, bsize)| e.size > bsize) {
                    best = Some((e.addr, e.size));
                }
            }
        }
    }
    best.map(|(a, s)| (a, s, si.memmap_entries))
}

/// Iterate RAM regions, calling `f(addr, size)` for each. Returns the number of
/// RAM entries seen.
pub fn for_each_ram<F: FnMut(u64, u64)>(start_info: u64, mut f: F) -> usize {
    if start_info == 0 {
        return 0;
    }
    let si = unsafe { &*(start_info as *const HvmStartInfo) };
    if si.magic != PVH_MAGIC || si.memmap_paddr == 0 {
        return 0;
    }
    let entries = unsafe {
        core::slice::from_raw_parts(
            si.memmap_paddr as *const MemMapEntry,
            si.memmap_entries as usize,
        )
    };
    let mut n = 0;
    for e in entries {
        if e.ty == MEM_RAM {
            f(e.addr, e.size);
            n += 1;
        }
    }
    n
}

/// The bootloader-supplied flattened device tree, if any. The x86 microvm/PVH
/// boot protocol has no DTB (it uses ACPI + fixed MMIO windows), so this returns
/// None here; on a device-tree platform (ARM/RISC-V) this would return the blob
/// pointer the boot protocol passes in a register. The platform layer then falls
/// back to the fixed window when this is None.
pub fn dtb(_start_info: u64) -> Option<&'static [u8]> {
    // x86 microvm: no device tree.
    None
}

/// Read the boot command line (qemu `-append`) as a byte slice, if present.
pub fn cmdline(start_info: u64) -> Option<&'static [u8]> {
    if start_info == 0 {
        return None;
    }
    let si = unsafe { &*(start_info as *const HvmStartInfo) };
    if si.magic != PVH_MAGIC || si.cmdline_paddr == 0 {
        return None;
    }
    let p = si.cmdline_paddr as *const u8;
    // bounded scan for NUL (identity-mapped low memory)
    let mut n = 0usize;
    while n < 4096 {
        if unsafe { core::ptr::read_volatile(p.add(n)) } == 0 {
            break;
        }
        n += 1;
    }
    Some(unsafe { core::slice::from_raw_parts(p, n) })
}

/// True if the boot command line contains `word` as a space-separated token.
pub fn cmdline_has(start_info: u64, word: &str) -> bool {
    let line = match cmdline(start_info) {
        Some(l) => l,
        None => return false,
    };
    let w = word.as_bytes();
    let mut i = 0usize;
    while i + w.len() <= line.len() {
        if &line[i..i + w.len()] == w {
            let before_ok = i == 0 || line[i - 1] == b' ';
            let after_ok = i + w.len() == line.len() || line[i + w.len()] == b' ';
            if before_ok && after_ok {
                return true;
            }
        }
        i += 1;
    }
    false
}

/// A PVH boot module (e.g. an initrd / bootstrap image loaded by `qemu -initrd`).
/// Per the PVH spec each entry in the module list is `{ paddr: u64, size: u64,
/// reserved: u64 }`. Returns module index `i` as a (paddr, size) pair, or None.
pub fn module(start_info: u64, i: usize) -> Option<(u64, u64)> {
    if start_info == 0 {
        return None;
    }
    let si = unsafe { &*(start_info as *const HvmStartInfo) };
    if si.magic != PVH_MAGIC || si.modlist_paddr == 0 || i >= si.nr_modules as usize {
        return None;
    }
    let e = (si.modlist_paddr as usize + i * 24) as *const u64;
    let paddr = unsafe { core::ptr::read_volatile(e) };
    let size = unsafe { core::ptr::read_volatile(e.add(1)) };
    if paddr == 0 || size == 0 {
        return None;
    }
    Some((paddr, size))
}

/// Number of PVH boot modules.
pub fn module_count(start_info: u64) -> usize {
    if start_info == 0 {
        return 0;
    }
    let si = unsafe { &*(start_info as *const HvmStartInfo) };
    if si.magic != PVH_MAGIC {
        return 0;
    }
    si.nr_modules as usize
}

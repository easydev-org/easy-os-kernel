// NOTE: This in-kernel parser is a BOOT CONVENIENCE, not a hard dependency.
// The design keeps the kernel fs-agnostic: the wire protocol (ep50/51) is what all
// VFS clients use; the on-disk format lives in the userspace fs SERVER. A raw-ELF
// initrd always boots with ZERO fs parsing here, and a future ext4/UFS initrd would
// be handled by shipping that fs server in the module (kernel unchanged). This
// easyfs-only parse exists just so the initramfs and rootfs share one format today.

//! Read-only easyfs parser for the boot module (initramfs) — no_std, no alloc.
//!
//! The kernel's boot module (qemu `-initrd`, or any PVH bootloader module) can be
//! an easyfs v3 image (the SAME format `tools/mkfs.py` produces and the easyfs
//! server serves). This lets the bootstrap carrier be a real filesystem image
//! instead of a cpio archive — one format for initramfs and rootfs.
//!
//! On-disk (see easyfs_rs / mkfs.py): magic "EASYFS03"@0, count@8, then 64-byte
//! entries { name[48], data_sector(u64)@48, length(u64)@56 (bit63 = dir) }.
//! `data_sector` is relative to the start of the image.

pub const MAGIC: &[u8; 8] = b"EASYFS03";
pub const NAME_FIELD: usize = 48;
pub const DSEC_OFF: usize = 48;
pub const LEN_OFF: usize = 56;
pub const ENTRY: usize = 64;
pub const TABLE_OFF: usize = 16;
pub const DIR_BIT: u64 = 1 << 63;
const SECTOR: u64 = 512;

#[inline]
fn rd64(p: *const u8) -> u64 {
    let mut v = 0u64;
    let mut i = 7i32;
    while i >= 0 {
        v = (v << 8) | unsafe { *p.add(i as usize) } as u64;
        i -= 1;
    }
    v
}

/// True if the buffer at (base,len) is an easyfs v3 image.
pub fn is_fs(base: u64, len: usize) -> bool {
    if base == 0 || len < 512 {
        return false;
    }
    let d = unsafe { core::slice::from_raw_parts(base as *const u8, 8) };
    d == MAGIC
}

/// Find a regular file (not a dir) by exact path in the image. Returns
/// (data_ptr, length) where data_ptr points into the image (identity-mapped).
pub fn find(base: u64, len: usize, want: &[u8]) -> Option<(*const u8, usize)> {
    if !is_fs(base, len) {
        return None;
    }
    let img = || unsafe { core::slice::from_raw_parts(base as *const u8, len) };
    let d = img();
    let count = rd64(unsafe { d.as_ptr().add(8) }) as usize;
    let mut i = 0usize;
    while i < count {
        let off = TABLE_OFF + i * ENTRY;
        if off + ENTRY > len {
            break;
        }
        let name = &d[off..off + NAME_FIELD];
        let mut nl = 0usize;
        while nl < NAME_FIELD && name[nl] != 0 {
            nl += 1;
        }
        if nl == want.len() && &name[..nl] == want {
            let dsec = rd64(unsafe { d.as_ptr().add(off + DSEC_OFF) });
            let flen = rd64(unsafe { d.as_ptr().add(off + LEN_OFF) });
            if flen & DIR_BIT != 0 {
                return None; // directory, not a file
            }
            let dlen = (flen & !DIR_BIT) as usize;
            let dptr = (base.wrapping_add(dsec.wrapping_mul(SECTOR))) as *const u8;
            // Bounds: the data must lie inside the image.
            let rel = (dptr as usize).wrapping_sub(base as usize);
            if rel + dlen > len {
                return None;
            }
            return Some((dptr, dlen));
        }
        i += 1;
    }
    None
}

/// Convenience: find "/init" (tries init, /init, bin/init, /bin/init).
pub fn find_init(base: u64, len: usize) -> Option<(*const u8, usize)> {
    find(base, len, b"init")
        .or_else(|| find(base, len, b"/init"))
        .or_else(|| find(base, len, b"bin/init"))
        .or_else(|| find(base, len, b"/bin/init"))
}

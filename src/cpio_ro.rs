// Kernel-side CPIO (newc) record locator for the boot module.
//
// This is NOT a filesystem parser: the boot module (qemu `-initrd` / any PVH
// module) is a standard CPIO "newc" initramfs archive (the same format the Linux
// kernel and seL4's elfloader use). CPIO is a flat, self-describing sequence of
// records — no superblock, no directory tree, no free space, no format of our
// own. We only walk the records to locate the root-task ELF ("/init") so we can
// spawn it; everything else (blk/fs/services) is extracted by bootinit in
// userspace from the same archive it is handed. The kernel keeps zero knowledge
// of any real filesystem (no easyfs, no on-disk tables).
//
// newc record (kernel.org driver-api/early-userspace/buffer-format.html):
//   header (110 bytes, ASCII hex): "070701" + 13 x 8-byte fields:
//     ino, mode, uid, gid, nlink, mtime, filesize, devmaj, devmin, rmaj, rmin,
//     namesize, chksum
//   name (namesize bytes, NUL-terminated), padded so data starts 4-aligned
//   data (filesize bytes), padded to a 4-byte boundary
//   the entry "TRAILER!!!" ends the archive; then zero padding to the end.

const MAGIC_NEWC: &[u8; 6] = b"070701";

#[inline]
fn hex8(d: &[u8], o: usize) -> Option<usize> {
    let mut v = 0usize;
    for i in 0..8 {
        let c = *d.get(o + i)?;
        let n = match c {
            b'0'..=b'9' => (c - b'0') as usize,
            b'a'..=b'f' => (c - b'a' + 10) as usize,
            b'A'..=b'F' => (c - b'A' + 10) as usize,
            _ => return None,
        };
        v = (v << 4) | n;
    }
    Some(v)
}

#[inline]
fn strip_slash(b: &[u8]) -> &[u8] { if !b.is_empty() && b[0] == b'/' { &b[1..] } else { b } }
fn align4(n: usize) -> usize { (n + 3) & !3 }

/// True if the boot module looks like a CPIO newc archive.
pub fn is_fs(base: u64, len: usize) -> bool {
    if base == 0 || len < 110 {
        return false;
    }
    let d = unsafe { core::slice::from_raw_parts(crate::arch::pa_to_va(base) as *const u8, 6) };
    d == MAGIC_NEWC
}

/// Walk the archive and return (data_ptr, filesize) for the entry whose name
/// equals `want` (accepts with/without a leading '/'). None if not found.
pub fn find(base: u64, len: usize, want: &[u8]) -> Option<(*const u8, usize)> {
    if !is_fs(base, len) {
        return None;
    }
    let img = unsafe { core::slice::from_raw_parts(crate::arch::pa_to_va(base) as *const u8, len) };
    let mut off = 0usize;
    loop {
        if off + 110 > len { return None; }
        let h = &img[off..];
        if &h[0..6] != MAGIC_NEWC { return None; }
        // Field byte offsets (after the 6-byte magic): filesize at 6 + 6*8 = 54,
        // namesize at 6 + 11*8 = 94.
        let filesize = hex8(h, 54)?;
        let namesize = hex8(h, 94)?;
        let name_off = off + 110;
        if name_off + namesize > len { return None; }
        let raw = &img[name_off..name_off + namesize];
        let mut nl = raw.len();
        while nl > 0 && raw[nl - 1] == 0 { nl -= 1; }
        let name = &raw[..nl];
        let data_off = align4(name_off + namesize);
        // Match exactly, or ignoring one leading '/' on either side (so "init"
        // matches "/init" — /init entries are stored with a leading slash).
        let eq = name == want || strip_slash(name) == strip_slash(want);
        if eq {
            if data_off + filesize > len { return None; }
            return Some((unsafe { img.as_ptr().add(data_off) }, filesize));
        }
        if name == b"TRAILER!!!" { return None; }
        off = align4(data_off + filesize);
    }
}

/// Locate the root-task ELF ("/init" or "init") in the boot module.
pub fn find_init(base: u64, len: usize) -> Option<(*const u8, usize)> {
    find(base, len, b"init")
}

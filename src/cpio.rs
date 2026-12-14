//! cpio newc (SVR4 "070701") archive parser — the initramfs format.
//!
//! The kernel does NOT embed any user program. A single boot module (qemu
//! `-initrd`, or any PVH bootloader module) carries a cpio archive of user
//! programs; the kernel unpacks it into an in-memory file table and loads
//! programs from it by path. This is the Linux initramfs model: the archive is
//! external data (a boot module), the kernel only parses it. Zero user bytes are
//! compiled into the kernel image.
//!
//! Only the fields we need are read: name, data offset+size. All multi-byte
//! fields in newc are ASCII hex, and records are 4-byte aligned.

/// One file in the unpacked archive: a borrowed (&'static, since it points into the
/// identity-mapped boot module) name + data slice.
#[derive(Clone, Copy)]
pub struct CpioEntry {
    pub name_off: usize, // offset of the NUL-terminated name within the archive
    pub name_len: usize,
    pub data_off: usize, // offset of the file data within the archive
    pub size: usize,
}

pub struct CpioArchive {
    pub base: u64,   // physical base of the archive (identity-mapped)
    pub len: usize,  // archive length
    pub count: usize,
}

#[inline]
fn hex8(d: &[u8], off: usize) -> Option<usize> {
    let mut v: usize = 0;
    for i in 0..8 {
        let c = *d.get(off + i)?;
        let n = match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'f' => c - b'a' + 10,
            b'A'..=b'F' => c - b'A' + 10,
            _ => return None,
        };
        v = (v << 4) | n as usize;
    }
    Some(v)
}

#[inline]
fn align4(n: usize) -> usize {
    (n + 3) & !3
}

/// Parse the archive header at `(base, len)`, validate the magic, and return a
/// summary. Does not walk entries (use `for_each` for that).
pub fn parse(base: u64, len: usize) -> Option<CpioArchive> {
    if base == 0 || len < 110 {
        return None;
    }
    let d = unsafe { core::slice::from_raw_parts(base as *const u8, len) };
    if &d[0..6] != b"070701" && &d[0..6] != b"070702" {
        return None;
    }
    Some(CpioArchive { base, len, count: 0 })
}

/// Walk every regular-file entry, calling `f(name, data_ptr, size)`. `name` is the
/// NUL-terminated path stored in the archive (borrowed from the mapping).
pub fn for_each<F: FnMut(&[u8], *const u8, usize)>(a: &CpioArchive, mut f: F) {
    let d = unsafe { core::slice::from_raw_parts(a.base as *const u8, a.len) };
    let mut off = 0usize;
    loop {
        if off + 110 > a.len {
            break;
        }
        if &d[off..off + 6] != b"070701" && &d[off..off + 6] != b"070702" {
            break;
        }
        let namesize = match hex8(d, off + 94) { Some(v) => v, None => break };
        let filesize = match hex8(d, off + 54) { Some(v) => v, None => break };
        let name_off = off + 110;
        if name_off + namesize > a.len {
            break;
        }
        // "TRAILER!!!" marks the end.
        let name = &d[name_off..name_off + namesize];
        let nm = trim_nul(name);
        if nm == b"TRAILER!!!" {
            break;
        }
        let data_off = align4(name_off + namesize);
        if data_off + filesize > a.len {
            break;
        }
        // file type is at off+14..off+22 (c_mode); 0o100000 = regular file.
        let mode = hex8(d, off + 14).unwrap_or(0);
        if mode & 0o170000 == 0o100000 {
            f(nm, unsafe { d.as_ptr().add(data_off) }, filesize);
        }
        off = align4(data_off + filesize);
    }
}

fn trim_nul(n: &[u8]) -> &[u8] {
    let mut k = n.len();
    while k > 0 && n[k - 1] == 0 {
        k -= 1;
    }
    &n[..k]
}

/// Find a regular-file entry by exact path name. Returns (data_ptr, size).
pub fn find(a: &CpioArchive, want: &[u8]) -> Option<(*const u8, usize)> {
    let mut found: Option<(*const u8, usize)> = None;
    for_each(a, |name, ptr, size| {
        if found.is_none() && name == want {
            found = Some((ptr, size));
        }
    });
    found
}

//! Minimal static ELF64 loader.
//!
//! M2 scope: parse a self-contained (non-PIE, no PT_INTERP, no dynamic
//! segments) ELF, copy its PT_LOAD segments into a heap buffer at the correct
//! virtual offsets, and return the entry point + image base. The caller may
//! then transfer control to `entry`.
//!
//! This is deliberately not an ld.so: we reject anything that needs runtime
//! relocation/dynamic linking, matching the "static-first, no dynamic linking"
//! design.

pub const ET_EXEC: u16 = 2;
pub const EM_X86_64: u16 = 62;
pub const EM_AARCH64: u16 = 183;
pub const EM_RISCV: u16 = 243;
pub const PT_LOAD: u32 = 1;
pub const PT_INTERP: u32 = 3;
pub const PT_DYNAMIC: u32 = 2;

#[repr(C)]
#[derive(Clone, Copy)]
struct ElfHeader {
    e_ident: [u8; 16],
    e_type: u16,
    e_machine: u16,
    e_version: u32,
    e_entry: u64,
    e_phoff: u64,
    e_shoff: u64,
    e_flags: u32,
    e_ehsize: u16,
    e_phentsize: u16,
    e_phnum: u16,
    e_shentsize: u16,
    e_shnum: u16,
    e_shstrndx: u16,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct ProgramHeader {
    p_type: u32,
    p_flags: u32,
    p_offset: u64,
    p_vaddr: u64,
    p_paddr: u64,
    p_filesz: u64,
    p_memsz: u64,
    p_align: u64,
}

#[derive(Debug)]
pub enum ElfError {
    BadMagic,
    Not64,
    NotExec,
    NotX86_64,
    NeedsInterp, // dynamic linking requested -> rejected by design
    HasDynamic,
    BadPhdr,
    BadSegment,
    EntryOutOfRange,
    Empty,
}

/// Parse + validate the ELF header and loadable span without copying.
/// Returns (base, end, entry, segment count).
fn parse_span(bytes: &[u8]) -> Result<(u64, u64, u64, usize), ElfError> {
    if bytes.len() < core::mem::size_of::<ElfHeader>() {
        return Err(ElfError::BadMagic);
    }
    let hdr: ElfHeader = unsafe { core::ptr::read_unaligned(bytes.as_ptr() as *const ElfHeader) };
    if &hdr.e_ident[0..4] != b"\x7fELF" {
        return Err(ElfError::BadMagic);
    }
    if hdr.e_ident[4] != 2 {
        return Err(ElfError::Not64);
    }
    if hdr.e_type != ET_EXEC {
        return Err(ElfError::NotExec);
    }
    #[cfg(target_arch = "aarch64")]
    let want = EM_AARCH64;
    #[cfg(target_arch = "riscv64")]
    let want = EM_RISCV;
    #[cfg(target_arch = "x86_64")]
    let want = EM_X86_64;
    if hdr.e_machine != want {
        return Err(ElfError::NotX86_64);
    }
    if hdr.e_phnum == 0 || hdr.e_phoff == 0 {
        return Err(ElfError::Empty);
    }
    let ph_size = core::mem::size_of::<ProgramHeader>();
    if hdr.e_phentsize as usize != ph_size {
        return Err(ElfError::BadPhdr);
    }
    let ph_end = hdr.e_phoff as usize + hdr.e_phnum as usize * ph_size;
    if ph_end > bytes.len() {
        return Err(ElfError::BadPhdr);
    }

    let mut base = u64::MAX;
    let mut end = 0u64;
    let mut segments = 0;
    for i in 0..hdr.e_phnum as usize {
        let ph: ProgramHeader = unsafe {
            core::ptr::read_unaligned((bytes.as_ptr() as usize + hdr.e_phoff as usize + i * ph_size) as *const ProgramHeader)
        };
        match ph.p_type {
            PT_INTERP => return Err(ElfError::NeedsInterp),
            PT_DYNAMIC => return Err(ElfError::HasDynamic),
            PT_LOAD => {
                if ph.p_memsz < ph.p_filesz {
                    return Err(ElfError::BadSegment);
                }
                let seg_end = ph.p_vaddr.saturating_add(ph.p_memsz);
                base = base.min(ph.p_vaddr);
                end = end.max(seg_end);
                segments += 1;
            }
            _ => {}
        }
    }
    if segments == 0 || base == u64::MAX || end <= base {
        return Err(ElfError::Empty);
    }
    if hdr.e_entry < base || hdr.e_entry >= end {
        return Err(ElfError::EntryOutOfRange);
    }
    Ok((base, end, hdr.e_entry, segments))
}

/// Parse + validate an ELF without loading it. Returns (base, end, entry, segs).
pub fn layout(bytes: &[u8]) -> Result<(u64, u64, u64, usize), ElfError> {
    parse_span(bytes)
}

/// OR of ELF `p_flags` (PF_X=1, PF_W=2, PF_R=4) of every PT_LOAD segment that
/// overlaps the 4 KiB page containing `vaddr`. Page granularity matters: a
/// linker may put the start of .text (or .data) in the same page as the tail of
/// another segment, so a page inherits the OR of all segments touching it.
pub fn flags_at(bytes: &[u8], vaddr: u64) -> u32 {
    if bytes.len() < core::mem::size_of::<ElfHeader>() { return 0; }
    let hdr: ElfHeader = unsafe { core::ptr::read_unaligned(bytes.as_ptr() as *const ElfHeader) };
    let ph_size = core::mem::size_of::<ProgramHeader>();
    let page = vaddr & !0xfff;
    let page_end = page + 0x1000;
    let mut f = 0u32;
    for i in 0..hdr.e_phnum as usize {
        let ph: ProgramHeader = unsafe {
            core::ptr::read_unaligned((bytes.as_ptr() as usize + hdr.e_phoff as usize + i * ph_size) as *const ProgramHeader)
        };
        if ph.p_type != PT_LOAD || ph.p_memsz == 0 { continue; }
        let seg_end = ph.p_vaddr.saturating_add(ph.p_memsz);
        if page < seg_end && page_end > ph.p_vaddr {
            f |= ph.p_flags;
        }
    }
    f
}

/// Copy an ELF's PT_LOAD segments into `phys_dst`, preserving offsets relative
/// to the link-time base. `phys_dst` must hold at least (end - base) bytes of
/// contiguous physical memory. Returns (entry, base, end, segs).
pub fn load_into(bytes: &[u8], phys_dst: u64) -> Result<(u64, u64, u64, usize), ElfError> {
    let (base, end, entry, segments) = parse_span(bytes)?;
    let hdr: ElfHeader = unsafe { core::ptr::read_unaligned(bytes.as_ptr() as *const ElfHeader) };
    let ph_size = core::mem::size_of::<ProgramHeader>();
    let span = (end - base) as usize;
    unsafe { core::ptr::write_bytes(phys_dst as *mut u8, 0, span) };
    let mut done = 0;
    for i in 0..hdr.e_phnum as usize {
        let ph: ProgramHeader = unsafe {
            core::ptr::read_unaligned((bytes.as_ptr() as usize + hdr.e_phoff as usize + i * ph_size) as *const ProgramHeader)
        };
        if ph.p_type != PT_LOAD {
            continue;
        }
        let src_off = ph.p_offset as usize;
        let n = ph.p_filesz as usize;
        if src_off + n > bytes.len() {
            return Err(ElfError::BadSegment);
        }
        let dst = (phys_dst as usize + (ph.p_vaddr - base) as usize) as *mut u8;
        unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr().add(src_off), dst, n) };
        done += 1;
    }
    Ok((entry, base, end, done.max(segments)))
}

/// Load an ELF directly at its link-time virtual addresses. Safe only because
/// the bootstrap identity map makes physical == virtual, and the caller must
/// have reserved [base, end) in the PMM first. Returns (entry, base, end, segs).
///
/// This is the M2 "run a statically linked server" path: non-PIE code executes
/// at exactly the addresses it was linked for.
pub fn load_in_place(bytes: &[u8]) -> Result<(u64, u64, u64, usize), ElfError> {
    let (base, end, entry, segments) = parse_span(bytes)?;
    // Claim the physical span so the frame allocator never hands it out.
    crate::pmm::reserve_range(base, end);
    let hdr: ElfHeader = unsafe { core::ptr::read_unaligned(bytes.as_ptr() as *const ElfHeader) };
    let ph_size = core::mem::size_of::<ProgramHeader>();

    // Zero the whole span first so BSS / gaps are clean.
    let span = (end - base) as usize;
    unsafe {
        core::ptr::write_bytes(base as *mut u8, 0, span);
    }

    let mut done = 0;
    for i in 0..hdr.e_phnum as usize {
        let ph: ProgramHeader = unsafe {
            core::ptr::read_unaligned((bytes.as_ptr() as usize + hdr.e_phoff as usize + i * ph_size) as *const ProgramHeader)
        };
        if ph.p_type != PT_LOAD {
            continue;
        }
        let src_off = ph.p_offset as usize;
        let n = ph.p_filesz as usize;
        if src_off + n > bytes.len() {
            return Err(ElfError::BadSegment);
        }
        unsafe {
            core::ptr::copy_nonoverlapping(
                bytes.as_ptr().add(src_off),
                ph.p_vaddr as *mut u8,
                n,
            );
        }
        done += 1;
    }
    Ok((entry, base, end, done.max(segments)))
}

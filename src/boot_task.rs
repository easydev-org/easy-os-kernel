//! boot_task — architecture-neutral root-task bootstrap.
//!
//! seL4 boot model: the kernel owns no user memory. After pmm::init it hands the
//! remaining RAM to the *root task* as ONE untyped capability (the "boot
//! untyped"), plus a Root capability (kernel-root invocations) and a read-only
//! bootinfo page at `user::STARTUP_VA` describing what was granted. Every later
//! kernel object is retyped (or split) out of that untyped by ring-3.
//!
//! The boot module (`qemu -initrd`) is either a newc cpio initramfs (kernel
//! locates `/init`) or a bare ELF. All other files are extracted by the root
//! task itself from the same archive (copied into a SharedRegion granted to it).

use crate::cap::{ObjKind, Rights};

fn puts(s: &str) { crate::serial::write_str(s); }

/// Bootinfo layout (must match easyrt / bootinit):
/// ```text
///   [0]  magic  = BOOTINFO_MAGIC
///   [1]  version = 1
///   [2]  untyped_phys      (physical base of the boot untyped)
///   [3]  untyped_bytes     (length in bytes, multiple of 4096)
///   [4]  untyped_cap_slot  (slot in the root task's CSpace holding the untyped cap)
///   [5]  root_cap_slot     (slot holding the Root capability)
///   [6]  archive_phys      (physical address of the boot module, 0 if none)
///   [7]  archive_bytes     (size of the boot module)
///   [8]  archive_region_slot (SharedRegion cap slot for the archive, u64::MAX if none)
///   [9]  first_cap_slot    (first free slot above the boot-granted caps)
///   [10] cpu_count
///   [11] kernel_reserved_phys  (kernel's private PMM pool base)
///   [12] kernel_reserved_bytes (kernel's private PMM pool size)
///   [13..15] reserved (0)
/// ```
pub const BOOTINFO_MAGIC: u64 = 0x424f_4f54_494e_464f; // "BOOTINFO"

/// seL4 boot convention: the initial CSpace carries the IRQControl capability
/// (no "Root" cap exists; task/object authority comes from real object caps).
pub const SLOT_IRQCONTROL: usize = 1;
pub const SLOT_ROOT: usize = SLOT_IRQCONTROL;
pub const SLOT_UNTYPED: usize = 2;
pub const SLOT_ARCHIVE: usize = 3;
/// The root task's own TCB / VSpace / CNode-root capabilities.
pub const SLOT_TCB: usize = 4;
pub const SLOT_VSPACE: usize = 5;
pub const SLOT_CNODE: usize = 6;
pub const SLOT_FIRST_FREE: usize = 7;

/// Create the boot untyped over the kernel's remaining free RAM and grant it
/// (+ Root, + archive region) to task `t`, plus the read-only bootinfo page.
/// Shared by every arch's kmain (x86 PVH, aarch64, riscv64).
pub fn grant_root_caps(
    t: usize,
    archive: Option<(u64, usize)>,
    module_paddr: u64,
    module_size: u64,
) -> bool {
    let root_cr3 = crate::sched::task_space_root(t);
    if root_cr3 == 0 { return false; }

    // ---- 0. Per-task CSpace root CNode (seL4: every TCB's CSpace is a CNode) ----
    // The root task gets its own 512-slot CNode object; its CSpace root is that
    // CNode and a capability to it is installed at SLOT_CNODE.
    let root_cnode = match crate::sched::task_cspace_of(t) {
        Some(id) => id,
        None => match crate::object::create_full(crate::object::ObjType::CNode, 0, 0) {
            Some(id) => {
                if let Some(ct) = crate::object::cnode_table(id) { ct.set_bits(12); }
                crate::sched::set_task_cspace_existing(t, id);
                let _ = crate::sched::give_cap_at(t, 0, ObjKind::ClockPage, Rights::READ, 0);
                id
            }
            None => { puts("[mk]   root CNode alloc failed\n"); return false; }
        },
    };
    if crate::sched::give_cap_at(t, SLOT_CNODE, ObjKind::CNode(root_cnode),
        Rights::READ | Rights::WRITE | Rights::GRANT, 0).is_none() {
        puts("[mk]   root CNode cap grant failed\n");
        return false;
    }

    // ---- 1. Boot untyped over the largest free RAM run ----
    // Keep a kernel-private PMM reserve: the kernel still allocates page-table
    // pages, kernel stacks between tasks and its object bookkeeping from PMM;
    // seL4's analogue is the kernel's small static pool.
    // The kernel still loads task ELFs (alloc_contiguous), owns per-task kernel
    // stacks and grows its metadata (object/cap) tables from PMM. A 5-zone
    // desktop test spawns 5 Xorg + 5 linuxserver + helper processes and creates
    // tens of thousands of Frame objects, which needs well over 32 MiB: with a
    // 32 MiB reserve PMM ran dry and the kernel panicked in the allocator.
    const KERNEL_RESERVE_FRAMES: usize = 32768; // 128 MiB
    let mut untyped_base = 0u64;
    let mut untyped_bytes = 0u64;
    let mut untyped_slot = u64::MAX;
    if let Some((base, mut frames)) = crate::pmm::largest_free_run() {
        if frames > KERNEL_RESERVE_FRAMES { frames -= KERNEL_RESERVE_FRAMES; }
        // Align the untyped base up to a 2 MiB boundary and trim the length to
        // a multiple of 2 MiB: a power-of-two-sized untyped must be aligned to
        // its size (seL4) so 2 MiB Frames can be retyped from it.
        let align = 0x20_0000u64;
        let aligned = (base + align - 1) & !(align - 1);
        let skip = ((aligned - base) / crate::pmm::FRAME_SIZE as u64) as usize;
        if frames > skip + 512 {
            let base = aligned;
            let frames = ((frames - skip) / 512) * 512;
            let first = (base / crate::pmm::FRAME_SIZE as u64) as usize;
            if crate::pmm::take_run(first, frames) {
                let bytes = (frames * crate::pmm::FRAME_SIZE) as u64;
                if let Some(uid) = crate::object::create_boot_untyped(base, bytes) {
                    if let Some(s) = crate::sched::give_cap_at(
                        t, SLOT_UNTYPED, ObjKind::Untyped(uid),
                        Rights::READ | Rights::WRITE | Rights::GRANT, 0) {
                        untyped_base = base;
                        untyped_bytes = bytes;
                        untyped_slot = s as u64;
                    }
                }
            }
        }
    }
    if untyped_slot == u64::MAX {
        puts("[mk]   boot untyped: no RAM available\n");
        return false;
    }
    puts("[mk]   root untyped base=");
    crate::serial::write_hex(untyped_base);
    puts(" bytes=");
    crate::serial::write_u64(untyped_bytes);
    puts(" slot=");
    crate::serial::write_u32(SLOT_UNTYPED as u32);
    puts("\n");

    // ---- 2. IRQControl capability (seL4 boot CSpace convention) ----
    if crate::sched::give_cap_at(
        t, SLOT_IRQCONTROL, ObjKind::IrqControl,
        Rights::READ | Rights::WRITE | Rights::GRANT, 0).is_none() {
        puts("[mk]   irqcontrol cap grant failed\n");
        return false;
    }

    // ---- 2b. Self TCB + VSpace capabilities (seL4: a thread's TCB/VSpace are
    // capabilities, not ambient identity) ----
    if let Some(tcb) = crate::object::create_full(crate::object::ObjType::Tcb, 0, 0) {
        crate::object::tcb_set_tid(tcb, t as i16);
        let _ = crate::object::tcb_set_space(tcb, root_cr3, root_cnode);
        let _ = crate::sched::give_cap_at(t, SLOT_TCB, ObjKind::Tcb(tcb),
            Rights::READ | Rights::WRITE | Rights::GRANT, 0);
        let _ = crate::sched::give_cap_at(t, 60, ObjKind::Tcb(tcb),
            Rights::READ | Rights::WRITE | Rights::GRANT, 0);
        let _ = crate::sched::give_cap_at(t, 3800 + t, ObjKind::Tcb(tcb),
            Rights::READ | Rights::WRITE | Rights::GRANT, 0);
        let _ = crate::sched::give_cap_at(t, 61, ObjKind::CNode(root_cnode),
            Rights::READ | Rights::WRITE | Rights::GRANT, 0);
    }
    if let Some(vs) = crate::object::create_vspace_for_root(root_cr3) {
        let _ = crate::sched::give_cap_at(t, SLOT_VSPACE, ObjKind::VSpace(vs),
            Rights::READ | Rights::WRITE | Rights::GRANT, 0);
    }

    // ---- 3. Boot archive SharedRegion (if cpio initramfs) ----
    let mut archive_slot = u64::MAX;
    if let Some((paddr, size)) = archive {
        // Carve the archive region from the boot untyped the root task just got,
        // so the kernel allocates nothing user-visible outside untyped.
        let pages = (size + 8 + 4095) / 4096;
        if let Some(rgn) = crate::object::untyped_retype_region(
            crate::object::boot_untyped_id(), 0, pages) {
            if let Some((phys, _)) = crate::object::region_info(rgn) {
                unsafe {
                    core::ptr::write_unaligned(phys as *mut u64, size as u64);
                    core::ptr::copy_nonoverlapping(paddr as *const u8, (phys + 8) as *mut u8, size);
                }
                if let Some(s) = crate::sched::give_cap_at(
                    t, SLOT_ARCHIVE, ObjKind::SharedRegion(rgn),
                    Rights::READ | Rights::WRITE | Rights::GRANT, 0) {
                    archive_slot = s as u64;
                    puts("[mk]   granted boot archive region to init (size@0)\n");
                }
            }
        }
    }

    // seL4 model: the kernel does not pre-create any service endpoints; the
    // root task retypes its own objects from the boot untyped.

    // ---- 5. Bootinfo page at user::STARTUP_VA (read-only) ----
    if let Some(frame) = crate::pmm::alloc_frame() {
        unsafe {
            core::ptr::write_bytes(frame as *mut u8, 0, crate::pmm::FRAME_SIZE);
            let p = frame as *mut u64;
            *p.add(0) = BOOTINFO_MAGIC;
            *p.add(1) = 1;
            *p.add(2) = untyped_base;
            *p.add(3) = untyped_bytes;
            *p.add(4) = untyped_slot;
            *p.add(5) = SLOT_ROOT as u64;
            *p.add(6) = module_paddr;
            *p.add(7) = module_size;
            *p.add(8) = archive_slot;
            *p.add(9) = SLOT_FIRST_FREE as u64;
            *p.add(10) = crate::smp::online_cores() as u64;
            let (free, total) = crate::pmm::stats();
            *p.add(11) = (total.saturating_sub(free) as u64) * crate::pmm::FRAME_SIZE as u64;
            *p.add(12) = (free as u64) * crate::pmm::FRAME_SIZE as u64;
            *p.add(13) = SLOT_TCB as u64;
            *p.add(14) = SLOT_VSPACE as u64;
            *p.add(15) = SLOT_CNODE as u64;
        }
        let va = crate::user::STARTUP_VA;
        crate::arch::map_page(root_cr3, va, frame,
            crate::arch::map::READ | crate::arch::map::USER);
        puts("[mk]   bootinfo page mapped at STARTUP_VA\n");
    }

    true
}

/// Locate the root ELF inside a boot module (cpio initramfs or bare ELF) and
/// spawn it. Returns (tid, archive_info) or None.
pub fn spawn_root_task(paddr: u64, size: u64) -> Option<(usize, Option<(u64, usize)>)> {
    let size_us = size as usize;
    unsafe {
        let is_fs = crate::cpio_ro::is_fs(paddr, size_us);
        let init_img: Option<(*const u8, usize)> = if is_fs {
            puts("[mk]   cpio initramfs; locating /init\n");
            crate::cpio_ro::find_init(paddr, size_us)
        } else {
            Some((paddr as *const u8, size_us))
        };
        let archive = if is_fs { Some((paddr, size_us)) } else { None };
        let (ptr, len) = init_img?;
        let img = core::slice::from_raw_parts(ptr, len);
        let t = crate::sched::spawn(img)?;
        puts("[mk]   spawned root task init tid=");
        crate::serial::write_u32(t as u32);
        puts("\n");
        Some((t, archive))
    }
}

/// Load and start the root task from a boot module. On success never returns
/// (enters sched::run); returns false if the module has no loadable root task.
#[allow(dead_code)]
pub fn load_and_run(paddr: u64, size: u64) -> bool {
    let (t, archive) = match spawn_root_task(paddr, size) {
        Some(v) => v,
        None => return false,
    };
    if !grant_root_caps(t, archive, paddr, size) {
        return false;
    }
    crate::sched::set_persistent();
    crate::sched::run();
    true
}

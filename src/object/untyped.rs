//! Object subsystem: untyped.
#![allow(dead_code)]

use super::*;
use crate::pmm;
use crate::abi::*;
use core::sync::atomic::Ordering;

#[inline]
pub(crate) fn max_alloc_pages() -> usize {
    (pmm::ram_top() / pmm::FRAME_SIZE as u64) as usize
}

fn init_entry(ty: ObjType, frame: u64, len: u64, _from_untyped: bool) -> Entry {
    let mut e = DEAD;
    e.live = true;
    e.ty = ty;
    e.frame = frame;
    e.mmio_len = len;
    e
}

/// seL4 object size in bits (`getObjectSize`).
pub fn object_size_bits(new_type: u64, user_obj_size: u64) -> Option<u32> {
    let bits = match new_type {
        OT_UNTYPED => user_obj_size as u32,
        OT_TCB => TCB_BITS,
        OT_ENDPOINT => ENDPOINT_BITS,
        OT_NOTIFICATION => NOTIFICATION_BITS,
        OT_CAP_TABLE => SLOT_BITS + user_obj_size as u32,
        OT_SCHED_CONTEXT => user_obj_size as u32,
        OT_REPLY => REPLY_BITS,
        _ => return arch_object_size_bits(new_type, user_obj_size),
    };
    Some(bits)
}

pub fn arch_object_size_bits(new_type: u64, _user_obj_size: u64) -> Option<u32> {
    #[cfg(target_arch = "x86_64")]
    {
        let b = match new_type {
            OT_X86_PDPT => PAGE_TABLE_BITS,
            OT_X64_PML4 => PAGE_TABLE_BITS,
            OT_X64_HUGE_PAGE => HUGE_PAGE_BITS,
            OT_X86_4K => PAGE_BITS,
            OT_X86_LARGE_PAGE => LARGE_PAGE_BITS,
            OT_X86_PAGE_TABLE => PAGE_TABLE_BITS,
            OT_X86_PAGE_DIRECTORY => PAGE_TABLE_BITS,
            OT_X86_IO_PAGE_TABLE => PAGE_TABLE_BITS,
            OT_X86_VCPU => 14,
            OT_X86_EPT_PML4 | OT_X86_EPT_PDPT | OT_X86_EPT_PD | OT_X86_EPT_PT => PAGE_TABLE_BITS,
            _ => return None,
        };
        return Some(b);
    }
    #[cfg(target_arch = "aarch64")]
    {
        let b = match new_type {
            OT_ARM_HUGE_PAGE => HUGE_PAGE_BITS,
            OT_ARM_VSPACE => VSPACE_BITS,
            OT_ARM_SMALL_PAGE => PAGE_BITS,
            OT_ARM_LARGE_PAGE => LARGE_PAGE_BITS,
            OT_ARM_PAGE_TABLE => PAGE_TABLE_BITS,
            OT_ARM_VCPU => 12,
            OT_ARM_STAGE2 => VSPACE_BITS,
            _ => return None,
        };
        return Some(b);
    }
    #[cfg(target_arch = "riscv64")]
    {
        let b = match new_type {
            OT_RISCV_GIGA_PAGE => HUGE_PAGE_BITS,
            OT_RISCV_4K_PAGE => PAGE_BITS,
            OT_RISCV_MEGA_PAGE => LARGE_PAGE_BITS,
            OT_RISCV_PAGE_TABLE => PAGE_TABLE_BITS,
            _ => return None,
        };
        return Some(b);
    }
}

/// Retype one object of `new_type` at physical address `base`, returning its
/// object id. Used by the generic Untyped_Retype implementation.
pub fn retype_one(new_type: u64, base: u64, user_size: u64, device: bool) -> Option<(u64, crate::cap::ObjKind)> {
    use crate::cap::ObjKind;
    let ty = match new_type {
        OT_UNTYPED => ObjType::Untyped,
        OT_TCB => ObjType::Tcb,
        OT_ENDPOINT => ObjType::Endpoint,
        OT_NOTIFICATION => ObjType::Notification,
        OT_CAP_TABLE => ObjType::CNode,
        OT_SCHED_CONTEXT => ObjType::SchedContext,
        OT_REPLY => ObjType::Reply,
        _ => {
            #[cfg(target_arch = "x86_64")]
            match new_type {
                OT_X64_PML4 => {
                    // seL4 VSpace root: the page-table page is the object's own
                    // untyped memory (base is a kernel pptr); the VSpace id is
                    // the root pptr (seL4 vspace_root_t*).
                    let _ = crate::arch::x86_64::paging::init_vspace_root(base);
                    let e = init_entry(ObjType::VSpace, base, 0, true);
                    let ep = base + VSPACE_ENTRY_OFF as u64;
                    if !place_object_entry(0, e, ep) { return None; }
                    let id = ep;
                    return Some((id, ObjKind::VSpace(id)));
                }
                OT_X86_PAGE_TABLE => {
                    if !crate::object::pagetable_register(base, 3, false, false) { return None; }
                    let id = base;
                    return Some((id, ObjKind::PageTable(id)));
                }
                OT_X86_PAGE_DIRECTORY => {
                    if !crate::object::pagetable_register(base, 2, false, false) { return None; }
                    let id = base;
                    return Some((id, ObjKind::PageTable(id)));
                }
                OT_X86_PDPT => {
                    if !crate::object::pagetable_register(base, 1, false, false) { return None; }
                    let id = base;
                    return Some((id, ObjKind::PageTable(id)));
                }
                OT_X64_HUGE_PAGE | OT_X86_LARGE_PAGE | OT_X86_4K => {
                    let sz = if new_type == OT_X64_HUGE_PAGE { FRAME_SIZE_HUGE }
                             else if new_type == OT_X86_LARGE_PAGE { FRAME_SIZE_LARGE }
                             else { FRAME_SIZE_SMALL };
                    // seL4: a Frame object is the physical page itself; no
                    // object state is created and nothing is registered. The
                    // capability carries base/size/isDevice.
                    let _ = sz;
                    return Some((base, ObjKind::Frame(base)));
                }
                OT_X86_VCPU => {
                    // seL4 Arch_createObject(seL4_X86_VCPUObject): the VCPU
                    // object lives in 2^14 bytes carved from the untyped; the
                    // last 64 bytes hold the object's Entry record.
                    let _ = crate::vmm::create(base);
                    let mut e = init_entry(ObjType::Vcpu, base, 0, true);
                    e.frame = base;
                    e.mmio_len = 1 << 14;
                    let ep = base + crate::arch::x86_64::vmm::VCPU_ENTRY_OFF;
                    if !place_object_entry(0, e, ep) { return None; }
                    let id = ep;
                    return Some((id, ObjKind::Vcpu(id)));
                }
                OT_X86_EPT_PML4 => {
                    // seL4 Arch_createObject(seL4_X86_EPTPML4Object): the EPT
                    // PML4 table page is the object's own untyped memory (already
                    // zeroed by Untyped_Retype), not a PMM allocation.
                    if !crate::object::ept_register(base, crate::object::EptKind::Pml4) { return None; }
                    let id = base;
                    return Some((id, ObjKind::EptPml4(id)));
                }
                OT_X86_EPT_PDPT => {
                    if !crate::object::ept_register(base, crate::object::EptKind::Pdpt) { return None; }
                    let id = base;
                    return Some((id, ObjKind::EptPdpt(id)));
                }
                OT_X86_EPT_PD => {
                    if !crate::object::ept_register(base, crate::object::EptKind::Pd) { return None; }
                    let id = base;
                    return Some((id, ObjKind::EptPd(id)));
                }
                OT_X86_EPT_PT => {
                    if !crate::object::ept_register(base, crate::object::EptKind::Pt) { return None; }
                    let id = base;
                    return Some((id, ObjKind::EptPt(id)));
                }
                OT_X86_IO_PAGE_TABLE => {
                    if !crate::object::iopt_register(base) { return None; }
                    let id = base;
                    return Some((id, ObjKind::IoPageTable(id)));
                }
                _ => {}
            }
            #[cfg(target_arch = "aarch64")]
            match new_type {
                OT_ARM_VSPACE => {
                    let _ = crate::arch::aarch64::paging::init_vspace_root(base);
                    let e = init_entry(ObjType::VSpace, base, 0, true);
                    let ep = base + VSPACE_ENTRY_OFF as u64;
                    if !place_object_entry(0, e, ep) { return None; }
                    let id = ep;
                    return Some((id, ObjKind::VSpace(id)));
                }
                OT_ARM_PAGE_TABLE => {
                    if !crate::object::pagetable_register(base, 3, false, false) { return None; }
                    let id = base;
                    return Some((id, ObjKind::PageTable(id)));
                }
                OT_ARM_HUGE_PAGE | OT_ARM_LARGE_PAGE | OT_ARM_SMALL_PAGE => {
                    let sz = if new_type == OT_ARM_HUGE_PAGE { FRAME_SIZE_HUGE }
                             else if new_type == OT_ARM_LARGE_PAGE { FRAME_SIZE_LARGE }
                             else { FRAME_SIZE_SMALL };
                    // seL4: a Frame object is the physical page itself; no
                    // object state is created and nothing is registered.
                    let _ = sz;
                    return Some((base, ObjKind::Frame(base)));
                }
                OT_ARM_STAGE2 => {
                    // easyos aarch64 extension: stage-2 root (x86 EPT PML4
                    // analogue) as a first-class object; seL4 aarch64 has no
                    // such object type (strict mode rejects the retype).
                    if !crate::extension::arm_stage2::object_enabled() { return None; }
                    if !crate::object::ept_register(base, crate::object::EptKind::Pml4) { return None; }
                    let id = base;
                    return Some((id, ObjKind::EptPml4(id)));
                }
                OT_ARM_VCPU => {
                    // seL4 Arch_createObject(seL4_ARM_VCPUObject): the VCPU state
                    // lives in the 4 KiB object's untyped memory at `base`; the
                    // last 64 bytes hold the object's Entry record.
                    let _ = crate::vmm::create(base);
                    let mut e = init_entry(ObjType::Vcpu, base, 0, true);
                    e.frame = base;
                    e.mmio_len = 4096;
                    let ep = base + crate::arch::aarch64::vmm::VCPU_ENTRY_OFF;
                    if !place_object_entry(0, e, ep) { return None; }
                    let id = ep;
                    return Some((id, ObjKind::Vcpu(id)));
                }
                _ => {}
            }
            #[cfg(target_arch = "riscv64")]
            match new_type {
                OT_RISCV_GIGA_PAGE | OT_RISCV_MEGA_PAGE | OT_RISCV_4K_PAGE => {
                    let sz = if new_type == OT_RISCV_GIGA_PAGE { FRAME_SIZE_HUGE }
                             else if new_type == OT_RISCV_MEGA_PAGE { FRAME_SIZE_LARGE }
                             else { FRAME_SIZE_SMALL };
                    // seL4: a Frame object is the physical page itself; no
                    // object state is created and nothing is registered.
                    let _ = sz;
                    return Some((base, ObjKind::Frame(base)));
                }
                OT_RISCV_PAGE_TABLE => {
                    if user_size == 0 {
                        // seL4 VSpace root: the object's own untyped page is
                        // the L2 root table (init_vspace_root builds the kernel
                        // identity map in place, like x86/aarch64).
                        let _ = crate::arch::riscv64::paging::init_vspace_root(base);
                        let mut e = init_entry(ObjType::VSpace, base, 0, true);
                        e.frame = base;
                        let ep = base + VSPACE_ENTRY_OFF as u64;
                        if !place_object_entry(0, e, ep) { return None; }
                        let id = ep;
                        return Some((id, ObjKind::VSpace(id)));
                    }
                    if !crate::object::pagetable_register(base, 3, false, false) { return None; }
                    let id = base;
                    return Some((id, ObjKind::PageTable(id)));
                }
                _ => {}
            }
            return None;
        }
    };
    let (_ty, id, kind) = match ty {
        ObjType::Endpoint => {
            // seL4 createObject(Endpoint): the 16 B endpoint_t lives in the
            // object's own untyped memory (already zeroed by Untyped_Retype =>
            // empty wait queues); the object id is the memory address.
            if !crate::object::endpoint_register(base) { return None; }
            let id = base;
            (ty, id, ObjKind::Endpoint(id))
        }
        ObjType::Notification => {
            let mut e = init_entry(ObjType::Notification, base, 0, true);
            e.mmio_len = 1u64 << NOTIFICATION_BITS;
            crate::object::init_notification_object_memory(base);
            let ep = base + NOTIFICATION_ENTRY_OFF as u64;
            if !place_object_entry(0, e, ep) { return None; }
            let id = ep;
            (ty, id, ObjKind::Notification(id))
        }
        ObjType::Reply => {
            // seL4 createObject(Reply): the 32 B reply_t lives in the object's
            // own untyped memory; the object id is the memory address.
            crate::object::init_reply_object_memory(base);
            if !crate::object::reply_register(base) { return None; }
            let id = base;
            (ty, id, ObjKind::Reply(id))
        }
        ObjType::SchedContext => {
            // seL4 createObject(SchedContext): sched_context_t + refill queue
            // live in the object's own untyped memory at `base`; the last 32
            // bytes of the object page hold its bookkeeping Entry record.
            let bytes = 1u64 << (user_size as u32);
            let mut e = init_entry(ObjType::SchedContext, base, 0, true);
            e.mmio_len = bytes;
            crate::object::init_sched_context_memory(base, user_size as u32);
            let ep = base + bytes - ENTRY_BYTES as u64;
            if !place_object_entry(0, e, ep) { return None; }
            let id = ep;
            (ty, id, ObjKind::SchedContext(id, user_size as u32))
        }
        ObjType::CNode => {
            // seL4 createObject(CNode): the cte_t array is the object's own
            // untyped memory (base .. base + 2^(user_size + SlotBits)); the
            // object id is that base address (no Entry-pool record).
            let mut t = crate::cap::CapTable::new();
            if !t.init_in_place(base, user_size as u8) { return None; }
            if !crate::object::cnode_register(base, t) { return None; }
            let id = base;
            (ty, id, ObjKind::CNode(id))
        }
        ObjType::Tcb => {
            // seL4 createObject(TCB): the object's own untyped memory holds the
            // embedded CNode cte array at offset 0 (TCB_CNODE_RADIX = 4 -> 16
            // slots), the TCB kernel state right after it, and the TCB's own
            // bookkeeping `Entry` record (the object pointer) at the top of
            // the object page.
            let bytes = 1u64 << TCB_BITS;
            if base == 0 || (base as usize) & 7 != 0 { return None; }
            let e = init_entry(ObjType::Tcb, base, bytes, true);
            let ep = base + crate::cap::tcb_entry_offset() as u64;
            if !place_object_entry(0, e, ep) { return None; }
            crate::object::init_tcb_object_memory(base);
            // seL4 TCB_PTR_CTE_PTR: the embedded cte_t[16] array is part of the
            // global MDB; register it as a CTE table keyed by the TCB base.
            crate::object::tcb_cte_register(base);
            let id = ep;
            (ty, id, ObjKind::Tcb(id))
        }
        ObjType::Untyped => {
            // seL4 createObject(seL4_UntypedObject): an untyped is only a
            // capability (capPtr = region base, capBlockSize, capIsDevice);
            // there is no kernel-global untyped table.
            if base == 0 || (user_size as u32) >= 64 { return None; }
            let id = base;
            (ty, id, ObjKind::Untyped(id))
        }
        ObjType::IrqControl | ObjType::IrqHandler | ObjType::IoPort | ObjType::VSpace
        | ObjType::PageTable | ObjType::Frame | ObjType::Vcpu
        | ObjType::EptPml4 | ObjType::EptPdpt | ObjType::EptPd | ObjType::EptPt => {
            return None;
        }
        _ => return None,
    };
    let _ = device;
    let _ = id;
    Some((id, kind))
}

/// Fast zero for untyped memory (object zeroing on retype and
/// `resetUntypedCap`). `core::ptr::write_bytes` lowers to `memset` whose
/// `rep stos` is slow under KVM, and LLVM folds plain zero loops back into
/// memset. seL4's `memzero` stays a vectorised store loop (`-ffreestanding`);
/// emit the same with SSE2 16-byte stores (x86_64) / volatile word stores.
#[inline]
pub fn fast_zero(s: u64, n: usize) {
    if n == 0 { return; }
    #[cfg(target_arch = "x86_64")]
    unsafe {
        let mut p = s as *mut u8;
        let mut rem = n;
        core::arch::asm!(
            "pxor xmm0, xmm0",
            "2:",
            "cmp rdx, 64",
            "jb 3f",
            "movdqu [rdi], xmm0",
            "movdqu [rdi+16], xmm0",
            "movdqu [rdi+32], xmm0",
            "movdqu [rdi+48], xmm0",
            "add rdi, 64",
            "sub rdx, 64",
            "jmp 2b",
            "3:",
            "cmp rdx, 16",
            "jb 4f",
            "movdqu [rdi], xmm0",
            "add rdi, 16",
            "sub rdx, 16",
            "jmp 3b",
            "4:",
            "test rdx, rdx",
            "jz 5f",
            "xor eax, eax",
            "6:",
            "mov byte ptr [rdi], al",
            "inc rdi",
            "dec rdx",
            "jnz 6b",
            "5:",
            inout("rdi") p,
            inout("rdx") rem,
            out("rax") _,
            out("xmm0") _,
            options(nostack),
        );
        let _ = (p, rem);
    }
    #[cfg(not(target_arch = "x86_64"))]
    unsafe {
        let p = s as *mut u64;
        let words = n / 8;
        for i in 0..words { core::ptr::write_volatile(p.add(i), 0); }
        let rem = n % 8;
        let tail = (s + (n - rem) as u64) as *mut u8;
        for i in 0..rem { core::ptr::write_volatile(tail.add(i), 0); }
    }
}

pub fn create_boot_untyped(base: u64, bytes: u64) -> Option<u64> {
    if base == 0 || bytes == 0 || bytes % pmm::FRAME_SIZE as u64 != 0 { return None; }
    crate::pmm::set_boot_untyped_range(crate::arch::va_to_pa(base), bytes);
    let id = base;
    BOOT_UNTYPED_ID.store(id, Ordering::Relaxed);
    Some(id)
}

/// Create a device untyped covering a platform MMIO window (seL4 device untyped:
/// the range is NOT RAM, never zeroed, never returned to the PMM; only Frames may
/// be retyped from it).
pub fn create_device_untyped(base: u64, bytes: u64) -> Option<u64> {
    let pa = crate::arch::va_to_pa(base);
    if base == 0 || bytes == 0 || !bytes.is_power_of_two() || pa & (bytes - 1) != 0 { return None; }
    if bytes < pmm::FRAME_SIZE as u64 { return None; }
    Some(base)
}

pub fn boot_untyped_id() -> u64 { BOOT_UNTYPED_ID.load(Ordering::Relaxed) }

pub const FRAME_SIZE_SMALL: u64 = 4096;
pub const FRAME_SIZE_LARGE: u64 = 0x20_0000;
pub const FRAME_SIZE_HUGE: u64 = 0x4000_0000;

/// seL4 frame capability size field (0=4K, 1=large, 2=huge) for a retype type.
pub fn frame_cap_size_index(new_type: u64) -> u8 {
    #[cfg(target_arch = "x86_64")]
    { if new_type == OT_X64_HUGE_PAGE { return 2; } if new_type == OT_X86_LARGE_PAGE { return 1; } }
    #[cfg(target_arch = "aarch64")]
    { if new_type == OT_ARM_HUGE_PAGE { return 2; } if new_type == OT_ARM_LARGE_PAGE { return 1; } }
    #[cfg(target_arch = "riscv64")]
    { if new_type == OT_RISCV_GIGA_PAGE { return 2; } if new_type == OT_RISCV_MEGA_PAGE { return 1; } }
    let _ = new_type;
    0
}

#[allow(dead_code)]
pub fn init_boot_untyped(pages: usize) {
    if pages == 0 || pages > max_alloc_pages() { return; }
    if let Some(base) = pmm::alloc_contiguous(pages) {
        BOOT_UNTYPED_BASE.store(base, Ordering::Relaxed);
        BOOT_UNTYPED_LEN.store((pages * pmm::FRAME_SIZE) as u64, Ordering::Relaxed);
        unsafe { *BOOT_UNTYPED_OFF.get() = 0; }
    }
}


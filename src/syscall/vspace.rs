//! seL4 invocation decoder (split from syscall.rs; mirrors src/object/*.c).
#![allow(dead_code)]

use super::*;


// ---------------------------------------------------------------------------
// Frame / PageTable / VSpace
// ---------------------------------------------------------------------------

#[cfg(target_arch = "x86_64")]
pub(super) fn page_map_label() -> u32 { crate::abi::arch_labels::INV_X86PAGEMAP }
#[cfg(target_arch = "aarch64")]
pub(super) fn page_map_label() -> u32 { crate::abi::arch_labels::INV_ARMPAGEMAP }
#[cfg(target_arch = "riscv64")]
pub(super) fn page_map_label() -> u32 { crate::abi::arch_labels::INV_RISCVPAGEMAP }

#[cfg(target_arch = "x86_64")]
pub(super) fn page_unmap_label() -> u32 { crate::abi::arch_labels::INV_X86PAGEUNMAP }
#[cfg(target_arch = "aarch64")]
pub(super) fn page_unmap_label() -> u32 { crate::abi::arch_labels::INV_ARMPAGEUNMAP }
#[cfg(target_arch = "riscv64")]
pub(super) fn page_unmap_label() -> u32 { crate::abi::arch_labels::INV_RISCVPAGEUNMAP }

#[cfg(target_arch = "x86_64")]
pub(super) fn page_getaddr_label() -> u32 { crate::abi::arch_labels::INV_X86PAGEGETADDRESS }
#[cfg(target_arch = "aarch64")]
pub(super) fn page_getaddr_label() -> u32 { crate::abi::arch_labels::INV_ARMPAGEGETADDRESS }
#[cfg(target_arch = "riscv64")]
pub(super) fn page_getaddr_label() -> u32 { crate::abi::arch_labels::INV_RISCVPAGEGETADDRESS }

/// seL4 `ensureNoChildren(slot)` / RevokeFirst check on the invoking slot.
pub(super) fn cap_has_children(tid: usize, slot: cspace::SlotRef) -> bool {
    cspace::cte_has_children(tid, slot)
}

pub(super) fn mapped_vs_id(cap: Cap) -> u64 { object::mapped_vs_id(&cap) }

pub(super) fn decode_frame_invocation(
    a: &Args, cap: Cap, slot: cspace::SlotRef, length: u64, is_call: bool,
) -> Result<(), u64> {
    let extra = a.extra;
    let tid = a.tid;
    let label = a.label as u32;
    // seL4: a Frame capability carries its base pointer, size and device flag
    // (capFBasePtr / capFSize / capFIsDevice); every frame invocation reads
    // them from the cap — there is no kernel-global frame registry.
    let frame_id = cap.frame_base();
    let frame_sz = 1u64 << crate::cap::frame_size_bits(cap.frame_size() as u8);
    let frame_dev = cap.frame_is_device();
    if label == page_map_label() {
        if length < 3 || extra.n == 0 { return Err(SE_TRUNCATED_MESSAGE); }
        let vaddr = get_arg(tid, 0);
        let rights = Rights::from_word(get_arg(tid, 1));
        let attr = get_arg(tid, 2);
        let vspace_cap = extra.caps[0];
        // aarch64 stage-2 guest mapping: an EPT PML4 cap (OT_ARM_STAGE2, the
        // stage-2 root object) maps a Frame at a guest-physical address IPA.
        #[cfg(target_arch = "aarch64")]
        if crate::extension::arm_stage2::object_enabled() {
        if let ObjKind::EptPml4(s2_id) = vspace_cap.kind() {
            if !vspace_cap.mapped() || vspace_cap.map_type() != crate::cap::MAP_EPT {
                error::set_invalid_capability(1);
                return Err(SE_INVALID_CAPABILITY);
            }
            let gpa = vaddr;
            let size = frame_sz;
            let phys = crate::arch::va_to_pa(frame_id);
            let mut cur = cap;
            if cur.mapped() { error::set_invalid_capability(0); return Err(SE_INVALID_CAPABILITY); }
            if gpa & (size - 1) != 0 { return Err(SE_ALIGNMENT_ERROR); }
            let root = object::ept_pml4_pa(s2_id).ok_or(SE_INVALID_CAPABILITY)?;
            let cap_rights = cur.rights();
            // seL4 vm rights bits: READ=1, WRITE=2, EXEC=4.
            let mut perms = 0u64;
            if rights.contains(Rights::WRITE) && cap_rights.contains(Rights::WRITE) { perms |= 2; }
            if rights.contains(Rights::READ) && cap_rights.contains(Rights::READ) { perms |= 1; }
            if !crate::arch::stage2_map_attr(root, gpa, phys, size, perms, attr) {
                return Err(SE_DELETE_FIRST);
            }
            let s2_asid = vspace_cap.mapped_asid();
            cur = cur.set_mapped(true, crate::cap::MAP_EPT, s2_asid, gpa);
            slot.set(tid, cur);
            sched::task_mut(tid).state = sched::ST_RUNNABLE;
            complete_invocation_success(tid, is_call);
            return Ok(());
        }
        }
        // seL4 decodeX86FrameInvocation / decodeARMFrameInvocation:
        // isValidNativeRoot(vspaceCap) — the VSpace root must have an ASID
        // (mapped) before a frame can be mapped into it.
        if !cspace::is_valid_vspace(&vspace_cap) {
            error::set_invalid_capability(1);
            return Err(SE_INVALID_CAPABILITY);
        }
        let vs_id = match vspace_cap.kind() { ObjKind::VSpace(id) => id, _ => { error::set_invalid_capability(1); return Err(SE_INVALID_CAPABILITY); } };
        let size = frame_sz;
        let phys = crate::arch::va_to_pa(frame_id);
        let cap_rights = cap.rights();
        let cur = cap;
        // seL4 X86Frame/X86Page_Map: a mapped frame cap can only be remapped
        // into the same VSpace (else InvalidCapability(1)) at the same VA
        // (else InvalidArgument(0)).
        if cur.mapped() {
            let vs_asid = object::vspace_get_asid(vs_id).unwrap_or(0);
            if cur.map_type() != crate::cap::MAP_VSPACE || cur.mapped_asid() != vs_asid {
                error::set_invalid_capability(1);
                return Err(SE_INVALID_CAPABILITY);
            }
            if cur.mapped_vaddr() != vaddr {
                error::set_invalid_argument(0);
                return Err(SE_INVALID_ARGUMENT);
            }
        }
        // seL4 `vaddr > USER_TOP || vtop > USER_TOP`.
        let top = vaddr.checked_add(size);
        if vaddr > crate::arch::user_top() || top.is_none() || top.unwrap() > crate::arch::user_top() {
            error::set_invalid_argument(0);
            return Err(SE_INVALID_ARGUMENT);
        }
        // Restrict mapping rights by both the frame cap rights and the request.
        let mut vm = Rights::NONE;
        if rights.contains(Rights::READ) && cap_rights.contains(Rights::READ) { vm = vm | Rights::READ; }
        if rights.contains(Rights::WRITE) && cap_rights.contains(Rights::WRITE) { vm = vm | Rights::WRITE; }
        let mut perms = crate::arch::map::USER;
        if vm.contains(Rights::READ) { perms |= crate::arch::map::READ; }
        if vm.contains(Rights::WRITE) { perms |= crate::arch::map::WRITE; }
        // seL4 makeUserPTE: nonexecutable = ExecuteNever attr || !cap_read.
        let exec_never = {
            #[cfg(target_arch = "x86_64")]
            { false } // x86 user PTEs have no execute-never attribute (xd=0)
            #[cfg(not(target_arch = "x86_64"))]
            { (attr & VM_ATTR_EXECUTE_NEVER) != 0 }
        };
        if vm.contains(Rights::READ) && !exec_never { perms |= crate::arch::map::EXEC; }
        if vaddr & (size - 1) != 0 { return Err(SE_ALIGNMENT_ERROR); }
        let root = object::vspace_root(vs_id).ok_or(SE_INVALID_CAPABILITY)?;
        // seL4 decodeX86FrameInvocation / decodeARMFrameInvocation /
        // decodeRISCVFrameInvocation: lookupPTSlot must reach a leaf slot at
        // the frame's own page size. Missing intermediate page tables are a
        // FailedLookup (ring 3 creates PageTable objects and maps them); the
        // kernel never allocates page tables implicitly on Page_Map.
        if let Some(bits) = crate::arch::missing_leaf_bits(root, vaddr, size) {
            error::set_failed_lookup(false, error::LookupFault::missing_capability(bits));
            return Err(SE_FAILED_LOOKUP);
        }
        let device_frame = frame_dev;
        if cur.mapped() {
            // Remap: regenerate the leaf with the new rights/attributes; the
            // existing leaf must have been mapped with the same frame size.
            if crate::arch::probe_mapped_size(root, vaddr) != size {
                error::set_invalid_argument(0);
                return Err(SE_INVALID_ARGUMENT);
            }
            let ok = if device_frame {
                crate::arch::protect_va(root, vaddr, perms, 0)
            } else {
                crate::arch::protect_va(root, vaddr, perms, attr)
            };
            if !ok { return Err(SE_ALIGNMENT_ERROR); }
            object::note_vspace_mutation(root);
            let vs_asid = object::vspace_get_asid(vs_id).unwrap_or(0);
            let nc = cur.set_mapped(true, crate::cap::MAP_VSPACE, vs_asid, vaddr);
            slot.set(tid, nc);
            sched::task_mut(tid).state = sched::ST_RUNNABLE;
            complete_invocation_success(tid, is_call);
            return Ok(());
        }
        // seL4 Page_Map overwrite semantics: x86/ARM overwrite an existing
        // leaf at the same VA (flush old mapping, then install); riscv returns
        // DeleteFirst when the VA is already mapped (RISCVPageMap).
        let prev_sz = crate::arch::probe_mapped_size(root, vaddr);
        #[cfg(target_arch = "riscv64")]
        { if prev_sz != 0 { return Err(SE_DELETE_FIRST); } }
        #[cfg(not(target_arch = "riscv64"))]
        {
            if prev_sz != 0 {
                if prev_sz != size { return Err(SE_DELETE_FIRST); }
                // seL4 frame caps carry no mapping refcount: replacing a leaf
                // just overwrites the PTE (the old frame cap keeps its own
                // mapping fields; finaliseCap(frame) unmaps by its own VA).
                if !crate::arch::unmap_va(root, vaddr) { return Err(SE_DELETE_FIRST); }
            }
        }
        // seL4 Page_Map: a Frame retyped from a device untyped is mapped with
        // device memory attributes (uncached, device-ordered) and is never
        // treated as normal RAM.
        if device_frame {
            if size != crate::arch::page_size() { return Err(SE_INVALID_ARGUMENT); }
            if !crate::arch::map_device_page(root, vaddr, phys, perms, attr) { return Err(SE_ALIGNMENT_ERROR); }
        } else if !crate::arch::map_page_size(root, vaddr, phys, perms, attr, size) {
            return Err(SE_ALIGNMENT_ERROR);
        }
        if prev_sz != 0 { object::note_vspace_mutation(root); } else { object::note_vspace_fresh_map(root); }
        // Record mapping on the frame cap.
        let mut nc = cap;
        let vs_asid = object::vspace_get_asid(vs_id).unwrap_or(0);
        nc = nc.set_mapped(true, crate::cap::MAP_VSPACE, vs_asid, vaddr);
        slot.set(tid, nc);
        sched::task_mut(tid).state = sched::ST_RUNNABLE;
        complete_invocation_success(tid, is_call);
        Ok(())
    } else if {
        #[cfg(target_arch = "x86_64")]
        { label == crate::abi::arch_labels::INV_X86PAGEMAPIO }
        #[cfg(not(target_arch = "x86_64"))]
        { false }
    } {
        // seL4 decodeX86IOMapInvocation (X86PageMapIO): map a 4 KiB Frame into
        // an IOSpace's I/O page table at `ioaddr` with DMA rights.
        #[cfg(target_arch = "x86_64")]
        {
            if length < 2 || extra.n == 0 { return Err(SE_TRUNCATED_MESSAGE); }
            let ioaddr = get_arg(tid, 1);
            let io_cap = extra.caps[0];
            let size = frame_sz;
            // seL4: X86PageMapIO: Invalid page size (SmallPage only).
            if size != crate::arch::page_size() {
                error::set_invalid_capability(0);
                return Err(SE_INVALID_CAPABILITY);
            }
            let mut cur = cap;
            if cur.mapped() { error::set_invalid_capability(0); return Err(SE_INVALID_CAPABILITY); }
            // seL4 decodeX86IOMapInvocation: the extra cap must be a
            // cap_io_space_cap (InvalidCapability(0)), and its CapData
            // pci_request_id must not be asidInvalid (0).
            match io_cap.kind() {
                ObjKind::IOSpace(_) => {
                    if io_cap.io_space_pci_device() == 0 {
                        error::set_invalid_capability(0);
                        return Err(SE_INVALID_CAPABILITY);
                    }
                }
                _ => { error::set_invalid_capability(0); return Err(SE_INVALID_CAPABILITY); }
            }
            let rid = io_cap.io_space_pci_device() as u16;
            // seL4: ioaddr is masked to the page size (no AlignmentError).
            let ioaddr = ioaddr & !0xfff;
            let phys = crate::arch::va_to_pa(frame_id);
            // seL4: write = dmaAllowWrite && vmRights == VMReadWrite;
            // read = dmaAllowRead && vmRights != VMKernelOnly.
            let dma_rights = Rights::from_word(get_arg(tid, 0));
            let vm = cur.frame_vm_rights();
            let write = dma_rights.contains(Rights::WRITE) && vm == crate::cap::VM_RIGHTS_RW;
            let read = dma_rights.contains(Rights::READ) && vm != crate::cap::VM_RIGHTS_NONE;
            if !(write || read) {
                error::set_invalid_argument(0);
                return Err(SE_INVALID_ARGUMENT);
            }
            // seL4: context entry must be present (set by IOPageTable_Map),
            // the walk must reach an empty leaf slot; else FailedLookup /
            // DeleteFirst.
            if let Err(e) = crate::vmm::iommu_map_iopage(rid, ioaddr, phys, write, read) {
                match e {
                    SE_FAILED_LOOKUP => error::set_failed_lookup(false,
                        error::LookupFault::missing_capability(0)),
                    _ => {}
                }
                return Err(e);
            }
            cur = cur.set_mapped(true, crate::cap::MAP_IOSPACE, rid as u64, ioaddr);
            slot.set(tid, cur);
            sched::task_mut(tid).state = sched::ST_RUNNABLE;
            complete_invocation_success(tid, is_call);
            return Ok(());
        }
        #[cfg(not(target_arch = "x86_64"))]
        { return Err(SE_ILLEGAL_OPERATION); }
    } else if label == page_unmap_label() {
        // seL4 Page_Unmap (performX86FrameInvocationUnmap -> unmapPage): remove
        // only this cap's mapping (mapped VSpace + VA), sized to the frame.
        let mut cap = cap;
        let size = frame_sz;
        let phys = Some(crate::arch::va_to_pa(frame_id));
        if cap.mapped() {
            let mut done = false;
            #[cfg(target_arch = "x86_64")]
            match cap.map_type() {
                crate::cap::MAP_IOSPACE => {
                    // seL4 unmapIOPage(cap): clear the leaf at the cap's
                    // mapped ASID (PCI rid) / mapped address when it still
                    // points at capFBasePtr.
                    crate::vmm::iommu_unmap_iopage(cap.mapped_asid() as u16,
                        cap.mapped_vaddr(), frame_id);
                    done = true;
                }
                crate::cap::MAP_EPT => {
                    let root = object::ept_pml4_by_ref(cap.mapped_asid());
                    if root != 0 {
                        if crate::arch::ept_unmap(root, cap.mapped_vaddr()) { done = true; }
                    }
                }
                _ => {}
            }
            #[cfg(target_arch = "aarch64")]
            if cap.map_type() == crate::cap::MAP_EPT {
                if let Some(root) = object::ept_pml4_pa(object::ept_pml4_by_ref(cap.mapped_asid())) {
                    if crate::arch::stage2_unmap(root, cap.mapped_vaddr()) { done = true; }
                }
            }
            #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
            let _ = &mut done;
            if !done && cap.map_type() == crate::cap::MAP_VSPACE {
                if let Some(root) = object::vspace_root(mapped_vs_id(cap)) {
                    let va = cap.mapped_vaddr();
                    // Only clear the leaf when it really maps this frame at the
                    // frame's own size (a huge/small mix must not drop a leaf
                    // belonging to another cap).
                    let leaf_sz = crate::arch::probe_mapped_size(root, va);
                    let pa = crate::arch::probe_paddr(root, va).map(|p| p & !(size - 1));
                    if leaf_sz == size && (phys.is_none() || pa == phys) {
                        let _ = crate::arch::unmap_va(root, va);
                    }
                    object::note_vspace_mutation(root);
                }
            }
            cap = cap.set_mapped(false, crate::cap::MAP_NONE, 0, 0);
            slot.set(tid, cap);
        }
        sched::task_mut(tid).state = sched::ST_RUNNABLE;
        complete_invocation_success(tid, is_call);
        Ok(())
    } else if {
        #[cfg(target_arch = "x86_64")]
        { label == crate::abi::arch_labels::INV_X86PAGEMAPEPT }
        #[cfg(not(target_arch = "x86_64"))]
        { false }
    } {
        // seL4 decodeX86EPTPageMap: map a Frame into an EPT PML4 at guest
        // physical address `vaddr` with EPT R/W/X permissions (attr 6 =
        // Uncached, 0 = Uncacheable per seL4_X86_EPT_VMAttributes).
        #[cfg(target_arch = "x86_64")]
        {
            if length < 3 || extra.n == 0 { return Err(SE_TRUNCATED_MESSAGE); }
            let gpa = get_arg(tid, 0);
            let rights = Rights::from_word(get_arg(tid, 1));
            let attr = get_arg(tid, 2);
            let ept_id = match extra.caps[0].kind() {
                ObjKind::EptPml4(id) => id,
                _ => { error::set_invalid_capability(1); return Err(SE_INVALID_CAPABILITY); }
            };
            // seL4 decodeX86EPTPageMap: the EPT PML4 cap must be mapped (ASID
            // assigned) and findEPTForASID(asid) must resolve to this root.
            if !extra.caps[0].mapped() || extra.caps[0].map_type() != crate::cap::MAP_EPT {
                error::set_invalid_capability(1); return Err(SE_INVALID_CAPABILITY);
            }
            let ept_asid = extra.caps[0].ept_mapped_asid();
            if ept_asid == 0 || object::ept_pml4_by_asid(ept_asid) != ept_id {
                error::set_invalid_capability(1); return Err(SE_INVALID_CAPABILITY);
            }
            let root = ept_id;
            let size = frame_sz;
            let phys = crate::arch::va_to_pa(frame_id);
            let mut cur = cap;
            if cur.mapped() { error::set_invalid_capability(0); return Err(SE_INVALID_CAPABILITY); }
            // seL4 ept.c: gpa is masked down to the EPT page size (no AlignmentError).
            let gpa = gpa & !(size - 1);
            let cap_rights = cur.rights();
            // seL4 makeEPTPTE/makeEPTPDELargePage: VMKernelOnly (no read with
            // rights mask/intersection) yields an invalid PTE, i.e. no guest
            // access; otherwise read=1, write per WritableFromVMRights,
            // execute=1 independent of the read right.
            let can_read = (rights.contains(Rights::READ) || rights.contains(Rights::WRITE))
                && (cap_rights.contains(Rights::READ) || cap_rights.contains(Rights::WRITE));
            if !can_read { return Err(SE_INVALID_CAPABILITY); }
            // seL4 VM rights bits: READ=1, WRITE=2, EXEC=4.
            let mut perms = 1u64 | 4u64;
            if rights.contains(Rights::WRITE) && cap_rights.contains(Rights::WRITE) {
                perms |= 2u64;
            }
            if !crate::arch::ept_map_attr(root, gpa, phys, size, perms, attr) { return Err(SE_DELETE_FIRST); }
            cur = cur.set_mapped(true, crate::cap::MAP_EPT, ept_asid, gpa);
            slot.set(tid, cur);
            sched::task_mut(tid).state = sched::ST_RUNNABLE;
            complete_invocation_success(tid, is_call);
            return Ok(());
        }
        #[cfg(not(target_arch = "x86_64"))]
        { return Err(SE_ILLEGAL_OPERATION); }
    } else if {
        #[cfg(target_arch = "aarch64")]
        { matches!(label, crate::abi::arch_labels::INV_ARMPAGECLEAN_DATA
            | crate::abi::arch_labels::INV_ARMPAGEINVALIDATE_DATA
            | crate::abi::arch_labels::INV_ARMPAGECLEANINVALIDATE_DATA
            | crate::abi::arch_labels::INV_ARMPAGEUNIFY_INSTRUCTION) }
        #[cfg(not(target_arch = "aarch64"))]
        { false }
    } {
        #[cfg(target_arch = "aarch64")]
        {
            #[allow(unused_imports)]
            use crate::abi::arch_labels::*;
            if length < 2 { return Err(SE_TRUNCATED_MESSAGE); }
            let cap = slot.cap(tid);
            if !cap.mapped() || cap.map_type() != crate::cap::MAP_VSPACE {
                return Err(SE_ILLEGAL_OPERATION);
            }
            let root = object::vspace_root(mapped_vs_id(cap)).ok_or_else(|| {
                error::set_failed_lookup(false, error::LookupFault::invalid_root());
                SE_FAILED_LOOKUP
            })?;
            let start = get_arg(tid, 0);
            let end = get_arg(tid, 1);
            if end <= start {
                error::set_invalid_argument(1);
                return Err(SE_INVALID_ARGUMENT);
            }
            let page_size = frame_sz;
            if start >= page_size || end > page_size {
                error::set_range_error(0, page_size - 1);
                return Err(SE_RANGE_ERROR);
            }
            let phys = crate::arch::va_to_pa(frame_id);
            let pstart = phys + start;
            let base = cap.mapped_vaddr();
            let _ = arm_cache_flush(label, root, base + start, base + end, pstart);
            sched::task_mut(tid).state = sched::ST_RUNNABLE;
            complete_invocation_success(tid, is_call);
            return Ok(());
        }
        #[cfg(not(target_arch = "aarch64"))]
        { return Err(SE_ILLEGAL_OPERATION); }
    } else if label == page_getaddr_label() {
        let phys = crate::arch::va_to_pa(frame_id);
        if is_call {
            let t = sched::task_mut(tid);
            regs::set_mr(&mut t.regs, 0, phys);
            regs::set(&mut t.regs, regs::MSGINFO_REG, mi_new(0, 0, 0, 1));
            regs::set(&mut t.regs, regs::BADGE_REG, 0);
            t.state = sched::ST_RUNNABLE;
        }
        Ok(())
    } else {
        Err(SE_ILLEGAL_OPERATION)
    }
}

#[cfg(target_arch = "x86_64")]
pub(super) fn pt_map_label() -> u32 { crate::abi::arch_labels::INV_X86PAGETABLEMAP }
#[cfg(target_arch = "x86_64")]
pub(super) fn pt_unmap_label() -> u32 { crate::abi::arch_labels::INV_X86PAGETABLEUNMAP }
#[cfg(target_arch = "aarch64")]
pub(super) fn pt_map_label() -> u32 { crate::abi::arch_labels::INV_ARMPAGETABLEMAP }
#[cfg(target_arch = "aarch64")]
pub(super) fn pt_unmap_label() -> u32 { crate::abi::arch_labels::INV_ARMPAGETABLEUNMAP }
#[cfg(target_arch = "riscv64")]
pub(super) fn pt_map_label() -> u32 { crate::abi::arch_labels::INV_RISCVPAGETABLEMAP }
#[cfg(target_arch = "riscv64")]
pub(super) fn pt_unmap_label() -> u32 { crate::abi::arch_labels::INV_RISCVPAGETABLEUNMAP }

/// seL4 x86_64 X86PDPTMap/Unmap (level 1) and X86PageDirectoryMap/Unmap
/// (level 2); `decode_pagetable_invocation` handles PageTable (level 3).
/// Map checks: cap unmapped, vspace valid, vaddr aligned to the level's table
/// size and <= USER_TOP, parent table present, target entry empty; the cap is
/// written back mapped with the VSpace id + vaddr. Unmap requires a final cap
/// (RevokeFirst otherwise), detaches from the parent and zeroes the table page.
#[cfg(target_arch = "x86_64")]
fn x86_table_invoke(
    a: &Args, pt_id: u64, slot: cspace::SlotRef, length: u64, level: u64, map: bool,
) -> Result<(), u64> {
    let extra = a.extra;
    let tid = a.tid;
    if map {
        if length < 2 || extra.n == 0 { return Err(SE_TRUNCATED_MESSAGE); }
        let cap = slot.cap(tid);
        if cap.mapped() { error::set_invalid_capability(0); return Err(SE_INVALID_CAPABILITY); }
        // seL4 decodeX86PageDirectoryInvocation / decodeX64PDPTInvocation:
        // vaddr is masked down to the table's own span (no AlignmentError).
        let align = 1u64 << (12 + 9 * (4 - level));
        let vaddr = get_arg(tid, 0) & !(align - 1);
        let vs_cap = extra.caps[0];
        if !cspace::is_valid_vspace(&vs_cap) {
            error::set_invalid_capability(1);
            return Err(SE_INVALID_CAPABILITY);
        }
        let vs_id = match vs_cap.kind() { ObjKind::VSpace(id) => id, _ => { error::set_invalid_capability(1); return Err(SE_INVALID_CAPABILITY); } };
        if vaddr > crate::arch::user_top() {
            error::set_invalid_argument(0);
            return Err(SE_INVALID_ARGUMENT);
        }
        let root = object::vspace_root(vs_id).ok_or(SE_INVALID_CAPABILITY)?;
        let table_pa = object::pagetable_pa(pt_id).ok_or(SE_INVALID_CAPABILITY)?;
        if let Some(bits) = crate::arch::table_parent_missing_bits(root, level, vaddr) {
            error::set_failed_lookup(false, error::LookupFault::missing_capability(bits));
            return Err(SE_FAILED_LOOKUP);
        }
        // seL4 lookupPDPTSlot/lookupPDSlot: only the parent slot at this
        // level must be free; a leaf mapping at a different lower index does
        // not conflict.
        if crate::arch::slot_present_at(root, level, vaddr) { return Err(SE_DELETE_FIRST); }
        if !crate::arch::attach_table(root, level, vaddr, table_pa) { return Err(SE_DELETE_FIRST); }
        let mut nc = cap;
        let vs_asid = object::vspace_get_asid(vs_id).unwrap_or(0);
        nc = nc.set_mapped(true, crate::cap::MAP_VSPACE, vs_asid, vaddr);
        slot.set(tid, nc);
        object::note_vspace_mutation(root);
        sched::task_mut(tid).state = sched::ST_RUNNABLE;
        complete_invocation_success(tid, a.is_call);
        Ok(())
    } else {
        let cap = slot.cap(tid);
        if cap_has_children(tid, slot) {
            error::set_revoke_first(0);
            return Err(SE_REVOKE_FIRST);
        }
        if cap.mapped() && cap.map_type() == crate::cap::MAP_VSPACE {
            if let Some(table_pa) = object::pagetable_pa(pt_id) {
                let vaddr = cap.mapped_vaddr();
                let _ = object::vspace_detach_table(mapped_vs_id(cap), level, vaddr, table_pa);
                // seL4 clearMemory: zero the detached table page.
                unsafe { core::ptr::write_bytes(crate::arch::pa_to_va(table_pa) as *mut u8, 0, crate::arch::page_size() as usize) };
                if let Some(root) = object::vspace_root(mapped_vs_id(cap)) { object::note_vspace_mutation(root); }
            }
            let mut nc = cap;
            nc = nc.set_mapped(false, crate::cap::MAP_NONE, 0, 0);
            slot.set(tid, nc);
        }
        sched::task_mut(tid).state = sched::ST_RUNNABLE;
        complete_invocation_success(tid, a.is_call);
        Ok(())
    }
}

pub(super) fn decode_pagetable_invocation(
    a: &Args, pt_id: u64, slot: cspace::SlotRef, length: u64,
) -> Result<(), u64> {
    let extra = a.extra;
    let tid = a.tid;
    let label = a.label as u32;
    // x86_64 seL4 decodeX86MMUInvocation: PDPT (39/40), PageDirectory (41/42)
    // and PageTable (43/44) each have their own Map/Unmap labels; a cap of
    // the wrong level rejects the invocation as IllegalOperation.
    #[cfg(target_arch = "x86_64")]
    {
        use crate::abi::arch_labels::*;
        // seL4 decodeX86MMUInvocation: the capability type selects the level
        // (page_table_cap=PT=3, page_directory_cap=PD=2, pdpt_cap=1); a cap
        // invoked with another level's label is IllegalOperation.
        let cap = slot.cap(tid);
        let cap_level = object::pagetable_level_from_cap(&cap);
        if label == INV_X86PDPTMAP || label == INV_X86PDPTUNMAP {
            if cap_level != Some(1) { return Err(SE_ILLEGAL_OPERATION); }
            return x86_table_invoke(a, pt_id, slot, length, 1, label == INV_X86PDPTMAP);
        }
        if label == INV_X86PAGEDIRECTORYMAP || label == INV_X86PAGEDIRECTORYUNMAP {
            if cap_level != Some(2) { return Err(SE_ILLEGAL_OPERATION); }
            return x86_table_invoke(a, pt_id, slot, length, 2, label == INV_X86PAGEDIRECTORYMAP);
        }
        if label == INV_X86PAGETABLEMAP || label == INV_X86PAGETABLEUNMAP {
            // X86PageTableMap/Unmap are only valid on a level-3 PageTable cap;
            // a PDPT/PD cap invoked with these labels is IllegalOperation.
            if cap_level != Some(3) { return Err(SE_ILLEGAL_OPERATION); }
        }
    }
    #[cfg(target_arch = "aarch64")]
    if label == pt_map_label() || label == pt_unmap_label() {
        // seL4 decodeARMPageTableInvocation: lookupPTSlot auto-level — the
        // table is installed at the first free level along the walk (L1 in the
        // root, L2 in an L1, L3 in an L2); no intermediate allocation.
        if label == pt_map_label() {
            if length < 2 || extra.n == 0 { return Err(SE_TRUNCATED_MESSAGE); }
            let cap = slot.cap(tid);
            if cap.mapped() { error::set_invalid_capability(0); return Err(SE_INVALID_CAPABILITY); }
            let vaddr = get_arg(tid, 0);
            if vaddr > crate::arch::user_top() {
                error::set_invalid_argument(0);
                return Err(SE_INVALID_ARGUMENT);
            }
            let vs_cap = extra.caps[0];
            if !cspace::is_valid_vspace(&vs_cap) {
                error::set_invalid_capability(1);
                return Err(SE_INVALID_CAPABILITY);
            }
            let vs_id = match vs_cap.kind() { ObjKind::VSpace(id) => id, _ => { error::set_invalid_capability(1); return Err(SE_INVALID_CAPABILITY); } };
            let root = object::vspace_root(vs_id).ok_or(SE_INVALID_CAPABILITY)?;
            let table_pa = object::pagetable_pa(pt_id).ok_or(SE_INVALID_CAPABILITY)?;
            let level = match crate::arch::attach_table_auto(root, vaddr, table_pa) {
                Some(l) => l,
                None => return Err(SE_DELETE_FIRST),
            };
            let bits = match level { 1 => 39u32, 2 => 30, _ => 21 };
            let mapped_vaddr = vaddr & !((1u64 << bits) - 1);
            let mut nc = cap;
            let vs_asid = object::vspace_get_asid(vs_id).unwrap_or(0);
            nc = nc.set_mapped(true, crate::cap::MAP_VSPACE, vs_asid, mapped_vaddr);
            slot.set(tid, nc);
                object::note_vspace_mutation(root);
            sched::task_mut(tid).state = sched::ST_RUNNABLE;
            complete_invocation_success(tid, a.is_call);
            return Ok(());
        } else {
            let cap = slot.cap(tid);
            if cap_has_children(tid, slot) {
                error::set_revoke_first(0);
                return Err(SE_REVOKE_FIRST);
            }
            let mut cap = cap;
            if cap.mapped() && cap.map_type() == crate::cap::MAP_VSPACE {
                if let Some(table_pa) = object::pagetable_pa(pt_id) {
                    let vaddr = cap.mapped_vaddr();
                    if let Some(root) = object::vspace_root(mapped_vs_id(cap)) {
                        let _ = crate::arch::detach_table_auto(root, vaddr, table_pa);
                        unsafe { core::ptr::write_bytes(crate::arch::pa_to_va(table_pa) as *mut u8, 0, crate::arch::page_size() as usize) };
                        object::note_vspace_mutation(root);
                    }
                    }
                cap = cap.set_mapped(false, crate::cap::MAP_NONE, 0, 0);
                slot.set(tid, cap);
            }
            sched::task_mut(tid).state = sched::ST_RUNNABLE;
            complete_invocation_success(tid, a.is_call);
            return Ok(());
        }
    }
    #[cfg(target_arch = "riscv64")]
    if label == pt_map_label() || label == pt_unmap_label() {
        // seL4 decodeRISCVPageTableInvocation: lookupPTSlot decides the level
        // (L1 table in the root or L0 table in an existing L1); no fixed
        // level is carried by the capability.
        if label == pt_map_label() {
            if length < 2 || extra.n == 0 { return Err(SE_TRUNCATED_MESSAGE); }
            let mut cap = slot.cap(tid);
            if cap.mapped() { error::set_invalid_capability(0); return Err(SE_INVALID_CAPABILITY); }
            let vaddr = get_arg(tid, 0);
            if vaddr >= crate::arch::user_top() {
                error::set_invalid_argument(0);
                return Err(SE_INVALID_ARGUMENT);
            }
            let vs_cap = extra.caps[0];
            if !cspace::is_valid_vspace(&vs_cap) {
                error::set_invalid_capability(1);
                return Err(SE_INVALID_CAPABILITY);
            }
            let vs_id = match vs_cap.kind() { ObjKind::VSpace(id) => id, _ => { error::set_invalid_capability(1); return Err(SE_INVALID_CAPABILITY); } };
            let root = object::vspace_root(vs_id).ok_or(SE_INVALID_CAPABILITY)?;
            let table_pa = object::pagetable_pa(pt_id).ok_or(SE_INVALID_CAPABILITY)?;
            let level = match crate::arch::attach_table_auto(root, vaddr, table_pa) {
                Some(l) => l,
                None => return Err(SE_DELETE_FIRST),
            };
            let mapped_vaddr = vaddr & !((1u64 << (12 + 9 * (2 - level + 1) as u32)) - 1);
            let vs_asid = object::vspace_get_asid(vs_id).unwrap_or(0);
            cap = cap.set_mapped(true, crate::cap::MAP_VSPACE, vs_asid, mapped_vaddr);
            slot.set(tid, cap);
                object::note_vspace_mutation(root);
            sched::task_mut(tid).state = sched::ST_RUNNABLE;
            complete_invocation_success(tid, a.is_call);
            return Ok(());
        } else {
            let cap = slot.cap(tid);
            if cap_has_children(tid, slot) {
                error::set_revoke_first(0);
                return Err(SE_REVOKE_FIRST);
            }
            let mut cap = cap;
            if cap.mapped() && cap.map_type() == crate::cap::MAP_VSPACE {
                if let Some(table_pa) = object::pagetable_pa(pt_id) {
                    let vaddr = cap.mapped_vaddr();
                    if let Some(root) = object::vspace_root(mapped_vs_id(cap)) {
                        let _ = crate::arch::detach_table_auto(root, vaddr, table_pa);
                        unsafe { core::ptr::write_bytes(crate::arch::pa_to_va(table_pa) as *mut u8, 0, crate::arch::page_size() as usize) };
                        object::note_vspace_mutation(root);
                    }
                    }
                cap = cap.set_mapped(false, crate::cap::MAP_NONE, 0, 0);
                slot.set(tid, cap);
            }
            sched::task_mut(tid).state = sched::ST_RUNNABLE;
            complete_invocation_success(tid, a.is_call);
            return Ok(());
        }
    }
    if label == pt_map_label() {
        if length < 2 || extra.n == 0 { return Err(SE_TRUNCATED_MESSAGE); }
        let mut cap = slot.cap(tid);
        if cap.mapped() { error::set_invalid_capability(0); return Err(SE_INVALID_CAPABILITY); }
        // seL4 decodeX86PageTableInvocation / decodeARMPageTableInvocation:
        // vaddr is masked down to the PT span (no AlignmentError); USER_TOP
        // is checked below.
        let vaddr = get_arg(tid, 0) & !0xfff;
        if vaddr > crate::arch::user_top() {
            error::set_invalid_argument(0);
            return Err(SE_INVALID_ARGUMENT);
        }
        let vs_cap = extra.caps[0];
        if !cspace::is_valid_vspace(&vs_cap) {
            error::set_invalid_capability(1);
            return Err(SE_INVALID_CAPABILITY);
        }
        let vs_id = match vs_cap.kind() { ObjKind::VSpace(id) => id, _ => { error::set_invalid_capability(1); return Err(SE_INVALID_CAPABILITY); } };
        let root = object::vspace_root(vs_id).ok_or(SE_INVALID_CAPABILITY)?;
        let table_pa = object::pagetable_pa(pt_id).ok_or(SE_INVALID_CAPABILITY)?;
        let level = object::pagetable_level_from_cap(&cap).unwrap_or(3);
        // seL4 lookupPDSlot/lookupPDPTSlot: the parent table must exist; a
        // missing parent is FailedLookup with the missing bits left.
        if let Some(bits) = crate::arch::table_parent_missing_bits(root, level, vaddr) {
            error::set_failed_lookup(false, error::LookupFault::missing_capability(bits));
            return Err(SE_FAILED_LOOKUP);
        }
        // seL4 DeleteFirst when the target slot is occupied (leaf or table).
        if crate::arch::probe_mapped_size(root, vaddr) != 0 { return Err(SE_DELETE_FIRST); }
        if crate::arch::pt_table_at(root, level, vaddr).is_some() { return Err(SE_DELETE_FIRST); }
        if !crate::arch::attach_table(root, level, vaddr, table_pa) { return Err(SE_DELETE_FIRST); }
        let vs_asid = object::vspace_get_asid(vs_id).unwrap_or(0);
        cap = cap.set_mapped(true, crate::cap::MAP_VSPACE, vs_asid, vaddr);
        slot.set(tid, cap);
        object::note_vspace_mutation(root);
        sched::task_mut(tid).state = sched::ST_RUNNABLE;
        complete_invocation_success(tid, a.is_call);
        Ok(())
    } else if label == pt_unmap_label() {
        // seL4 decodeX86PageTableInvocation(Unmap): the cap must be the final
        // capability and mapped; then unmapPageTable + clearMemory.
        let cap = slot.cap(tid);
        if cap_has_children(tid, slot) {
            error::set_revoke_first(0);
            return Err(SE_REVOKE_FIRST);
        }
        let mut cap = cap;
        if cap.mapped() && cap.map_type() == crate::cap::MAP_VSPACE {
            if let Some(table_pa) = object::pagetable_pa(pt_id) {
                let vaddr = cap.mapped_vaddr();
                let level = object::pagetable_level_from_cap(&cap).unwrap_or(3);
                let _ = object::vspace_detach_table(mapped_vs_id(cap), level, vaddr, table_pa);
                // seL4 clearMemory: zero the detached table page so stale
                // entries cannot resurface.
                unsafe { core::ptr::write_bytes(crate::arch::pa_to_va(table_pa) as *mut u8, 0, crate::arch::page_size() as usize) };
                if let Some(root) = object::vspace_root(mapped_vs_id(cap)) { object::note_vspace_mutation(root); }
            }
            cap = cap.set_mapped(false, crate::cap::MAP_NONE, 0, 0);
            slot.set(tid, cap);
        }
        sched::task_mut(tid).state = sched::ST_RUNNABLE;
        complete_invocation_success(tid, a.is_call);
        Ok(())
    } else {
        Err(SE_ILLEGAL_OPERATION)
    }
}

#[cfg(target_arch = "aarch64")]
fn vspace_clean_label() -> u32 { crate::abi::arch_labels::INV_ARMVSPACECLEAN_DATA }

#[cfg(target_arch = "aarch64")]
fn arm_cache_flush(label: u32, root: u64, start: u64, end: u64, pstart: u64) -> bool {
    // seL4 doFlush: clean/invalidate by PA over the exact [pstart, pstart+(end-start))
    // range; Unify = clean PoU + invalidate I by VA over [start, end).
    use crate::abi::arch_labels::*;
    let pa_start = pstart & !63;
    let pa_end = pstart + (end - start);
    unsafe {
        match label {
            INV_ARMVSPACECLEAN_DATA => {
                let mut p = pa_start;
                while p < pa_end { core::arch::asm!("dc cvau, {}", in(reg) p, options(nostack)); p += 64; }
                core::arch::asm!("dsb sy", options(nostack));
            }
            INV_ARMVSPACEINVALIDATE_DATA => {
                let mut p = pa_start;
                while p < pa_end { core::arch::asm!("dc ivac, {}", in(reg) p, options(nostack)); p += 64; }
                core::arch::asm!("dsb sy", options(nostack));
            }
            INV_ARMVSPACECLEANINVALIDATE_DATA => {
                let mut p = pa_start;
                while p < pa_end { core::arch::asm!("dc civac, {}", in(reg) p, options(nostack)); p += 64; }
                core::arch::asm!("dsb sy", options(nostack));
            }
            INV_ARMVSPACEUNIFY_INSTRUCTION => {
                let mut p = pa_start;
                while p < pa_end { core::arch::asm!("dc cvau, {}", in(reg) p, options(nostack)); p += 64; }
                core::arch::asm!("dsb ish", options(nostack));
                let mut va = start & !63;
                while va < end { core::arch::asm!("ic ivau, {}", in(reg) va, options(nostack)); va += 64; }
                core::arch::asm!("dsb ish", "isb", options(nostack));
            }
            _ => { let _ = (root, pa_start); return false; }
        }
    }
    true
}

#[cfg(not(target_arch = "aarch64"))]
fn arm_cache_flush(_label: u32, _root: u64, _start: u64, _end: u64, _pstart: u64) -> bool { false }

pub(super) fn decode_vspace_invocation(a: &Args, vs_id: u64, length: u64, slot: cspace::SlotRef) -> Result<(), u64> {
    let _ = a;
    #[cfg(target_arch = "aarch64")]
    let tid = a.tid;
    #[cfg(target_arch = "aarch64")]
    {
        use crate::abi::arch_labels::*;
        let label = a.label as u32;
        if label == INV_ARMVSPACECLEAN_DATA
            || label == INV_ARMVSPACEINVALIDATE_DATA
            || label == INV_ARMVSPACECLEANINVALIDATE_DATA
            || label == INV_ARMVSPACEUNIFY_INSTRUCTION
        {
            if length < 2 { return Err(SE_TRUNCATED_MESSAGE); }
            let start = get_arg(tid, 0);
            let end = get_arg(tid, 1);
            // seL4 decodeARMVSpaceRootInvocation: sanity check the range first.
            if end <= start {
                error::set_invalid_argument(1);
                return Err(SE_INVALID_ARGUMENT);
            }
            if end > crate::arch::user_top() {
                return Err(SE_ILLEGAL_OPERATION);
            }
            // seL4 decodeARMVSpaceRootInvocation: isValidNativeRoot(cap)
            // (VSpace cap mapped) is checked before findVSpaceForASID, so an
            // unmapped VSpace cap is InvalidCapability(0) (not FailedLookup).
            if !slot.cap(tid).vspace_is_mapped() {
                error::set_invalid_capability(0);
                return Err(SE_INVALID_CAPABILITY);
            }
            let root = match object::vspace_root(vs_id) {
                Some(r) => r,
                None => { error::set_invalid_capability(0); return Err(SE_INVALID_CAPABILITY); }
            };
            let asid = match object::vspace_get_asid(vs_id) {
                Some(a) if a != 0 && object::asid_map_type(a) == object::ASID_MAP_VSPACE => a,
                _ => {
                    error::set_failed_lookup(false, error::LookupFault::invalid_root());
                    return Err(SE_FAILED_LOOKUP);
                }
            };
            let _ = asid;
            // lookupPTSlot(vspaceRoot, start): resolve the leaf page containing
            // start. If it is not mapped, succeed silently (no stale data).
            let (pa, leaf_size, writable) = match crate::arch::resolve_leaf(root, start) {
                Some(v) => v,
                None => {
                    sched::task_mut(tid).state = sched::ST_RUNNABLE;
                    complete_invocation_success(tid, a.is_call);
                    return Ok(());
                }
            };
            // Refuse to cross a page boundary (the resolved leaf's size, so a
            // 2 MiB/1 GiB huge page allows the whole frame range).
            let leaf_base = start & !(leaf_size - 1);
            if leaf_base != ((end - 1) & !(leaf_size - 1)) {
                error::set_range_error(start, leaf_base + leaf_size - 1);
                return Err(SE_RANGE_ERROR);
            }
            // Invalidate_Data on a read-only mapping requires write rights.
            if label == INV_ARMVSPACEINVALIDATE_DATA && !writable {
                return Err(SE_ILLEGAL_OPERATION);
            }
            let pstart = (pa & !(leaf_size - 1)) + (start & (leaf_size - 1));
            let _ = arm_cache_flush(label, root, start, end, pstart);
            sched::task_mut(tid).state = sched::ST_RUNNABLE;
            complete_invocation_success(tid, a.is_call);
            return Ok(());
        }
    }
    let _ = (vs_id, length, slot);
    Err(SE_ILLEGAL_OPERATION)
}

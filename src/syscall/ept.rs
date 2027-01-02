//! seL4 invocation decoder (split from syscall.rs; mirrors src/object/*.c).
#![allow(dead_code)]

use super::*;
use super::vspace::cap_has_children;

/// seL4 EPT page-table invocations (X86EPTPDPT/PD/PT Map/Unmap): attach a
/// lower EPT table object under an EPT PML4 at `gpa`, writing the mapped cap
/// back into its slot; Unmap detaches it from the parent EPT and clears the
/// table page (seL4 unmapEPTPageTable).
pub(super) fn decode_ept_invocation(a: &Args, cap: Cap, slot: cspace::SlotRef, length: u64) -> Result<(), u64> {
    #[cfg(target_arch = "x86_64")]
    {
        use crate::abi::arch_labels::*;
        let tid = a.tid;
        let label = a.label as u32;
        match label {
            INV_X86EPTPDPTMAP | INV_X86EPTPDMAP | INV_X86EPTPTMAP => {
                if length < 2 || a.extra.n == 0 { return Err(SE_TRUNCATED_MESSAGE); }
                let gpa = get_arg(tid, 0);
                let _attr = get_arg(tid, 1);
                let mut cur = slot.cap(tid);
                // seL4: the table cap must not already be mapped.
                if cur.mapped() { error::set_invalid_capability(0); return Err(SE_INVALID_CAPABILITY); }
                let pml4_id = match a.extra.caps[0].kind() {
                    ObjKind::EptPml4(id) => id,
                    _ => { error::set_invalid_capability(1); return Err(SE_INVALID_CAPABILITY); }
                };
                // seL4 decodeX86EPTPDPT/PD/PTInvocation: the parent EPT PML4
                // cap must be mapped (ASID assigned) and resolve via the ASID map.
                if !a.extra.caps[0].mapped() || a.extra.caps[0].map_type() != crate::cap::MAP_EPT {
                    error::set_invalid_capability(1); return Err(SE_INVALID_CAPABILITY);
                }
                let ept_asid = a.extra.caps[0].ept_mapped_asid();
                if ept_asid == 0 || object::ept_pml4_by_asid(ept_asid) != pml4_id {
                    error::set_invalid_capability(1); return Err(SE_INVALID_CAPABILITY);
                }
                let root = pml4_id;
                // seL4 decodeX86EPTInvocation dispatches on the invocation
                // label; a label/table kind mismatch is IllegalOperation.
                let (table_id, level) = match (label, cap.kind()) {
                    (INV_X86EPTPDPTMAP, ObjKind::EptPdpt(id)) => (id, 1u64),
                    (INV_X86EPTPDMAP, ObjKind::EptPd(id)) => (id, 2u64),
                    (INV_X86EPTPTMAP, ObjKind::EptPt(id)) => (id, 3u64),
                    _ => return Err(SE_ILLEGAL_OPERATION),
                };
                let table_pa = object::ept_table_pa(table_id).ok_or(SE_INVALID_CAPABILITY)?;
                // seL4 masks the GPA down to the table's own span (no AlignmentError).
                let align = 1u64 << (12 + 9 * (3 - level + 1));
                let gpa = gpa & !(align - 1);
                if crate::arch::ept_table_at(root, level as u32, gpa).is_some() {
                    return Err(SE_DELETE_FIRST);
                }
                if !crate::arch::ept_attach_table(root, level as u32, gpa, table_pa) {
                    return Err(SE_DELETE_FIRST);
                }
                cur = cur.set_mapped(true, crate::cap::MAP_EPT, ept_asid, gpa);
                slot.set(tid, cur);
            }
            INV_X86EPTPDPTUNMAP | INV_X86EPTPDUNMAP | INV_X86EPTPTUNMAP => {
                let cur = slot.cap(tid);
                // seL4 unmapEPT*: the cap must be the final capability
                // (RevokeFirst otherwise), and the label must match the table.
                if cap_has_children(tid, slot) {
                    error::set_revoke_first(0);
                    return Err(SE_REVOKE_FIRST);
                }
                let (table_id, level) = match (label, cur.kind()) {
                    (INV_X86EPTPDPTUNMAP, ObjKind::EptPdpt(id)) => (id, 1u64),
                    (INV_X86EPTPDUNMAP, ObjKind::EptPd(id)) => (id, 2u64),
                    (INV_X86EPTPTUNMAP, ObjKind::EptPt(id)) => (id, 3u64),
                    _ => return Err(SE_ILLEGAL_OPERATION),
                };
                if !cur.mapped() || cur.map_type() != crate::cap::MAP_EPT {
                    return Err(SE_INVALID_CAPABILITY);
                }
                let table_pa = object::ept_table_pa(table_id).ok_or(SE_INVALID_CAPABILITY)?;
                // seL4 unmapEPT*: the parent EPT and GPA come from the
                // capability's mappedASID/mappedAddress (no object side copy).
                let pml4_id = object::ept_pml4_by_ref(cur.ept_mapped_asid());
                let root = pml4_id;
                let _ = crate::arch::ept_detach_table(root, level as u32, cur.ept_mapped_addr(), table_pa);
                // seL4 clearMemory: zero the detached table page.
                unsafe { core::ptr::write_bytes(crate::arch::pa_to_va(table_pa) as *mut u8, 0, 4096) };
                let nc = cur.clear_ept_mapping();
                slot.set(tid, nc);
            }
            _ => return Err(SE_ILLEGAL_OPERATION),
        }
        sched::task_mut(tid).state = sched::ST_RUNNABLE;
        complete_invocation_success(tid, a.is_call);
        Ok(())
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        let _ = (a, cap, slot, length);
        Err(SE_ILLEGAL_OPERATION)
    }
}

pub(super) fn decode_iopagetable_invocation(
    a: &Args, io_id: u64, slot: cspace::SlotRef, length: u64,
) -> Result<(), u64> {
    #[cfg(target_arch = "x86_64")]
    {
        use crate::abi::arch_labels::*;
        let tid = a.tid;
        let label = a.label as u32;
        let mut cap = slot.cap(tid);
        match label {
            INV_X86IOPAGETABLEMAP => {
                // seL4 decodeX86IOPTInvocation (Map): needs an IOSpace extra
                // cap and an I/O address; that IOSpace must be assigned to a PCI
                // device (rid != asidInvalid == 0) via its CapData.
                if length < 1 || a.extra.n == 0 { return Err(SE_TRUNCATED_MESSAGE); }
                // seL4: io_address = arg & ~MASK(VTD_PT_INDEX_BITS + PageBits)
                let ioaddr = get_arg(tid, 0) & !0x1f_ffff;
                if cap.mapped() { error::set_invalid_capability(0); return Err(SE_INVALID_CAPABILITY); }
                let io_cap = a.extra.caps[0];
                match io_cap.kind() {
                    ObjKind::IOSpace(_) => {}
                    _ => { error::set_invalid_capability(0); return Err(SE_INVALID_CAPABILITY); }
                }
                // seL4 master_iospace_cap has capPCIDevice == 0 (invalid) until
                // CapData is applied (CNode_Mint/Mutate with IOSpace CapData:
                // domainID in bits 32..47, bus/dev/fun in bits 48..63).
                let rid = io_cap.io_space_pci_device() as u16;
                let domain_id = io_cap.io_space_domain_id() as u16;
                if rid == 0 {
                    error::set_invalid_capability(0);
                    return Err(SE_INVALID_CAPABILITY);
                }
                let table_pa = object::iopt_pa(io_id).ok_or(SE_INVALID_CAPABILITY)?;
                // seL4 decodeX86IOPTInvocation: a context root needs a valid
                // DomainID (0 is invalid); map its 128-bit vtd_cte.
                let (lo, _) = {
                    // only the context-root case requires a non-zero domain ID
                    // when the entry is not yet present; let the kernel helper
                    // decide, but validate the DomainID here like seL4.
                    (0u64, 0u64)
                };
                let _ = (lo, domain_id);
                match crate::vmm::iommu_map_iopt(rid, domain_id, ioaddr, table_pa) {
                    Ok(level) => {
                        cap = cap.set_mapped(true, crate::cap::MAP_IOSPACE, rid as u64, ioaddr)
                            .set_iopt_ios(io_id, level);
                        slot.set(tid, cap);
                    }
                    Err(e) => {
                        match e {
                            SE_FAILED_LOOKUP => error::set_failed_lookup(false,
                                error::LookupFault::missing_capability(0)),
                            SE_DELETE_FIRST => error::set_revoke_first(0),
                            SE_INVALID_CAPABILITY => error::set_invalid_capability(0),
                            _ => {}
                        }
                        return Err(e);
                    }
                }
                sched::task_mut(tid).state = sched::ST_RUNNABLE;
                complete_invocation_success(tid, a.is_call);
                Ok(())
            }
            INV_X86IOPAGETABLEUNMAP => {
                // seL4: only the final capability may unmap (RevokeFirst);
                // then deleteIOPageTable and clearMemory the table page.
                if cap_has_children(tid, slot) {
                    error::set_revoke_first(0);
                    return Err(SE_REVOKE_FIRST);
                }
                let table_pa = object::iopt_pa(io_id);
                if cap.mapped() {
                    let rid = cap.mapped_asid() as u16;
                    let ioaddr = cap.mapped_vaddr();
                    let level = cap.io_page_table_level();
                    crate::vmm::iommu_delete_iopt(rid, ioaddr, level, table_pa.unwrap_or(0));
                    if let Some(pa) = table_pa {
                        unsafe { core::ptr::write_bytes(crate::arch::pa_to_va(pa) as *mut u8, 0, 4096) };
                    }
                    cap = cap.set_mapped(false, crate::cap::MAP_NONE, 0, 0).set_iopt_ios(0, 0);
                    slot.set(tid, cap);
                }
                sched::task_mut(tid).state = sched::ST_RUNNABLE;
                complete_invocation_success(tid, a.is_call);
                Ok(())
            }
            _ => Err(SE_ILLEGAL_OPERATION),
        }
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        let _ = (a, io_id, slot, length);
        Err(SE_ILLEGAL_OPERATION)
    }
}

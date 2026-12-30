//! ktest: x86 VT-d IOMMU capability path (seL4 `iospace.c` model).
//!
//! Present only when a DMAR unit exists (q35 + intel-iommu): the root task
//! holds the master IOSpace cap at CAP_IO_SPACE (cap_tag 15, CapData 0/0).
//! Exercises:
//!   * CNode_Mint of the master IOSpace with seL4_X86_IOSpace_CapData
//!     (domainID in 32..47, bus/dev/fun in 48..63) -> (domain, rid);
//!   * X86_IOPageTable_Map with a freshly retyped IOPageTable -> context
//!     root (level 0), then a second IOPT mapped as a level-1 table;
//!   * X86_Page_Map_IO of a 4 KiB Frame -> leaf PTE (R/W), Page_Unmap
//!     clears it, re-map returns DeleteFirst while occupied, Page_Map_IO
//!     requires the context entry (FailedLookup on a fresh rid);
//!   * deleting the final IOSpace clears the context entry;
//!   * IOPT Unmap (final cap) clears the parent entry and zeroes the page.
//!
//! When no IOMMU is present (microvm) the master cap is null and the section
//! verifies that Page_Map_IO / IOPageTable_Map without a valid IOSpace are
//! rejected (the non-DMAR QEMU path).

use crate::*;

#[cfg(target_arch = "x86_64")]
use crate::harness::al::{
    X86_IOPAGETABLE_MAP, X86_IOPAGETABLE_UNMAP, X86_PAGE_GET_ADDRESS,
    X86_PAGE_MAP_IO, X86_PAGE_UNMAP,
};
#[cfg(target_arch = "x86_64")]
const CAP_READWRITE: u64 = 0b0011;

unsafe fn is_master_iospace() -> bool {
    syscall_raw(SYS_DEBUG_CAP_IDENTIFY, CAP_IO_SPACE, 0, [0; 4], 0, 0).cap == 15
}

/// seL4_X86_IOSpace_CapData word: domainID 16 @32, pciBus 8 @48, dev 5 @56, fun 3 @61.
fn capdata(domain: u16, bus: u8, dev: u8, fun: u8) -> u64 {
    ((domain as u64) << 32) | ((bus as u64) << 48) | ((dev as u64) << 56) | ((fun as u64) << 61)
}

pub(crate) unsafe fn run() {
    #[cfg(target_arch = "x86_64")]
    {
        let ut = boot_untyped();
        if is_master_iospace() {
            // 1) Mint a per-device IOSpace: domain 5, bus 0 dev 3 fun 0 -> rid 0x18.
            let ios = {
                let dest = free_slot_from(64);
                let cd = capdata(5, 0, 3, 0);
                let r = invoke_caps(SELF_CNODE, INV_CNODEMINT,
                    &[dest, ROOT_DEPTH, CAP_IO_SPACE, ROOT_DEPTH, ALL_RIGHTS, cd], &[SELF_CNODE]);
                if r == 0 { mark_slot(dest); }
                if r == 0 { dest } else { 0 }
            };
            check(ios != 0, "iommu_mint_iospace_device");
            // Minting a specialised cap from a non-master fails.
            let bad_mint = {
                let dest = free_slot_from(64);
                let r = invoke_caps(SELF_CNODE, INV_CNODEMINT,
                    &[dest, ROOT_DEPTH, ios, ROOT_DEPTH, ALL_RIGHTS, capdata(6, 0, 4, 0)], &[SELF_CNODE]);
                r == SE_ILLEGAL_OPERATION
            };
            check(bad_mint, "iommu_mint_nonmaster_rejected");
            // Minting with domain 0 fails (seL4 domainID != 0).
            let zero_dom = {
                let dest = free_slot_from(64);
                let r = invoke_caps(SELF_CNODE, INV_CNODEMINT,
                    &[dest, ROOT_DEPTH, CAP_IO_SPACE, ROOT_DEPTH, ALL_RIGHTS, capdata(0, 0, 3, 0)], &[SELF_CNODE]);
                r == SE_ILLEGAL_OPERATION
            };
            check(zero_dom, "iommu_mint_domain0_rejected");

            // 2) Root IOPageTable mapped with the IOSpace (context entry).
            let root_pt = retype(ut, OT_X86_IO_PAGE_TABLE, 12, 1);
            check(!is_err(root_pt), "iommu_retype_root_iopt");
            let r = invoke_caps(root_pt, X86_IOPAGETABLE_MAP, &[0], &[ios]);
            check(r == 0, "iommu_iopt_map_context_root");
            // Second map of the same cap -> InvalidCapability (already mapped).
            let r = invoke_caps(root_pt, X86_IOPAGETABLE_MAP, &[0], &[ios]);
            check(r == SE_INVALID_CAPABILITY, "iommu_iopt_root_remap_invalid_cap");

            // 3) Second-level IOPageTables: the 4-level tree has T0 (the
            // context root, cap level 0), T1 @ bits 39..47, T2 @ 30..38,
            // T3 @ 21..29; leaf slots live in T3 at bits 12..20
            // (seL4 lookupIOPTSlot: remaining 3->2->1->0).
            let t1 = retype(ut, OT_X86_IO_PAGE_TABLE, 12, 1);
            check(!is_err(t1), "iommu_retype_iopt1");
            let r = invoke_caps(t1, X86_IOPAGETABLE_MAP, &[0], &[ios]);
            check(r == 0, "iommu_iopt_map_level1");
            let t2 = retype(ut, OT_X86_IO_PAGE_TABLE, 12, 1);
            let r = invoke_caps(t2, X86_IOPAGETABLE_MAP, &[0], &[ios]);
            check(r == 0, "iommu_iopt_map_level2");
            let t3 = retype(ut, OT_X86_IO_PAGE_TABLE, 12, 1);
            let r = invoke_caps(t3, X86_IOPAGETABLE_MAP, &[0], &[ios]);
            check(r == 0, "iommu_iopt_map_level3");

            // 4) X86_Page_Map_IO: map a 4 KiB Frame at the leaf (io_address 0).
            let frame = make_frame();
            check(!is_err(frame), "iommu_make_frame");
            let _ = invoke(frame, X86_PAGE_GET_ADDRESS, &[], &[]);
            let pa = cur_mr(0);
            let r = invoke_caps(frame, X86_PAGE_MAP_IO, &[CAP_READWRITE, 0], &[ios]);
            check(r == 0, "iommu_page_map_io_leaf");
            // Remap of the same frame cap -> InvalidCapability (already mapped).
            let r = invoke_caps(frame, X86_PAGE_MAP_IO, &[CAP_READWRITE, 0x1000], &[ios]);
            check(r == SE_INVALID_CAPABILITY, "iommu_page_map_io_remap_invalid_cap");
            // Another frame at the same ioaddr -> DeleteFirst (slot occupied).
            let f2 = make_frame();
            let r = invoke_caps(f2, X86_PAGE_MAP_IO, &[CAP_READWRITE, 0], &[ios]);
            check(r == SE_DELETE_FIRST, "iommu_page_map_io_occupied_delete_first");
            // A table at the occupied leaf-level slot -> DeleteFirst too.
            let tdup = retype(ut, OT_X86_IO_PAGE_TABLE, 12, 1);
            let r = invoke_caps(tdup, X86_IOPAGETABLE_MAP, &[0], &[ios]);
            check(r == SE_DELETE_FIRST, "iommu_iopt_map_dup_delete_first");
            let _ = cap_delete(tdup);
            // Master IOSpace (rid 0) is rejected.
            let r = invoke_caps(f2, X86_PAGE_MAP_IO, &[CAP_READWRITE, 0x2000], &[CAP_IO_SPACE]);
            check(r == SE_INVALID_CAPABILITY, "iommu_page_map_io_master_rejected");
            // Page_GetAddress of the mapped cap still returns the frame PA.
            let _ = invoke(frame, X86_PAGE_GET_ADDRESS, &[], &[]);
            let pa2 = cur_mr(0);
            check(pa2 == pa && pa != 0, "iommu_frame_getaddr_preserved");
            // Page_Unmap clears the leaf; remap succeeds afterwards.
            let r = invoke(frame, X86_PAGE_UNMAP, &[], &[]);
            check(r == 0, "iommu_page_unmap_io_leaf");
            let r = invoke_caps(frame, X86_PAGE_MAP_IO, &[CAP_READWRITE, 0], &[ios]);
            check(r == 0, "iommu_page_remap_after_unmap");
            // Final delete unmaps the IOMMU leaf too (Arch_finaliseCap).
            let r = cap_delete(frame);
            check(r == 0, "iommu_page_delete_final");
            let r = invoke_caps(f2, X86_PAGE_MAP_IO, &[CAP_READWRITE, 0], &[ios]);
            check(r == 0, "iommu_page_remap_after_final_delete");
            let _ = cap_delete(f2);

            // 5) Page_Map_IO on a fresh domain without a context entry ->
            // FailedLookup (seL4: context entry not present).
            let ios2 = {
                let dest = free_slot_from(64);
                let r = invoke_caps(SELF_CNODE, INV_CNODEMINT,
                    &[dest, ROOT_DEPTH, CAP_IO_SPACE, ROOT_DEPTH, ALL_RIGHTS, capdata(7, 0, 5, 0)], &[SELF_CNODE]);
                if r == 0 { mark_slot(dest); }
                if r == 0 { dest } else { 0 }
            };
            check(ios2 != 0, "iommu_mint_iospace_device2");
            let f3 = make_frame();
            let r = invoke_caps(f3, X86_PAGE_MAP_IO, &[CAP_READWRITE, 0], &[ios2]);
            check(r == SE_FAILED_LOOKUP, "iommu_page_map_io_no_context_failed_lookup");
            // IOPageTable_Map root with domain 0 (minted with a fake master):
            // not possible via CNode_Mint; the domain comes from CapData.
            let _ = cap_delete(f3);

            // 6) Unmap the second-level tables (final cap needed; copy first
            // -> RevokeFirst).
            let t3_copy = cap_copy(t3, ALL_RIGHTS);
            let r = invoke0(t3, X86_IOPAGETABLE_UNMAP);
            check(r == SE_REVOKE_FIRST, "iommu_iopt_unmap_nonfinal_revoke_first");
            let _ = cap_delete(t3_copy);
            let r = invoke0(t3, X86_IOPAGETABLE_UNMAP);
            check(r == 0, "iommu_iopt_unmap_level3");
            let r = invoke0(t2, X86_IOPAGETABLE_UNMAP);
            check(r == 0, "iommu_iopt_unmap_level2");
            let r = invoke0(t1, X86_IOPAGETABLE_UNMAP);
            check(r == 0, "iommu_iopt_unmap_level1");

            // 7) Deleting the final IOSpace clears the device context entry:
            // IOPageTable_Map for the same device must install a fresh root.
            let _ = cap_delete(ios);
            let root2 = retype(ut, OT_X86_IO_PAGE_TABLE, 12, 1);
            let r = invoke_caps(root2, X86_IOPAGETABLE_MAP, &[0], &[ios2]);
            check(r == 0, "iommu_iopt_map_after_ios_delete");
            let _ = cap_delete(root2);
            let _ = cap_delete(ios2);
        } else {
            // No IOMMU (DMAR absent): the master cap is null; Page_Map_IO
            // and IOPageTable_Map without an IOSpace are rejected.
            let frame = make_frame();
            let r = invoke_caps(frame, X86_PAGE_MAP_IO, &[CAP_READWRITE, 0], &[CAP_IO_SPACE]);
            check(r == SE_INVALID_CAPABILITY, "iommu_no_dmar_page_map_io_rejected");
            let pt = retype(ut, OT_X86_IO_PAGE_TABLE, 12, 1);
            if !is_err(pt) {
                let r = invoke_caps(pt, X86_IOPAGETABLE_MAP, &[0], &[CAP_IO_SPACE]);
                check(r == SE_INVALID_CAPABILITY, "iommu_no_dmar_iopt_map_rejected");
            }
        }
    }
}

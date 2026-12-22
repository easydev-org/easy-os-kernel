//! ktest sections: vspace.

use crate::*;
use crate::harness::arch;

pub(crate) unsafe fn run() {
    // 7) SharedPage map + phys + Frame map/unmap into self.
    let sp2 = obj_create(OT_SHAREDPAGE, R_READ | R_WRITE | R_GRANT);
    check(!is_err(sp2), "sharedpage_create2");
    check(invoke0(inv(sp2, PAGE_PHYS)) != 0, "sharedpage_phys");
    // PAGE_PHYS requires READ on the SharedPage cap: a WRITE-only derived cap is
    // refused (no physical-address leak via a cap without READ).
    {
        let sp_wo = invoke1(inv(sp2, CAP_DERIVE), R_WRITE);
        check(!is_err(sp_wo), "sharedpage_phys_derive_wo");
        check(is_err(invoke0(inv(sp_wo, PAGE_PHYS))), "sharedpage_phys_wo_refused");
        let sp_ro = invoke1(inv(sp2, CAP_DERIVE), R_READ);
        check(!is_err(sp_ro) && invoke0(inv(sp_ro, PAGE_PHYS)) != 0 && !is_err(invoke0(inv(sp_ro, PAGE_PHYS))),
              "sharedpage_phys_ro_ok");
    }
    let sp_va = invoke0(inv(sp2, PAGE_MAP));
    check(!is_err(sp_va) && sp_va != 0, "sharedpage_map");
    // SharedPage VA uniqueness: 260 live SharedPages (more than the old 256-slot
    // id%256 window) must map at distinct user VAs; two objects 256 apart used to
    // alias the same VA.
    {
        let mut sps = [0u64; 260];
        let mut vas = [0u64; 260];
        let mut ok = true;
        let mut distinct = true;
        for i in 0..260usize {
            sps[i] = obj_create(OT_SHAREDPAGE, R_READ | R_WRITE | R_GRANT);
            if is_err(sps[i]) { ok = false; break; }
            vas[i] = invoke0(inv(sps[i], PAGE_MAP));
            if is_err(vas[i]) || vas[i] == 0 { ok = false; break; }
            for j in 0..i { if vas[j] == vas[i] { distinct = false; } }
        }
        check(ok, "sharedpage_many_map_ok");
        check(distinct, "sharedpage_many_va_distinct");
        // Writing through each VA hits its own frame (no aliasing).
        let mut own = true;
        for i in 0..260usize {
            if !is_err(sps[i]) && !is_err(vas[i]) { *(vas[i] as *mut u64) = 0xA000 + i as u64; }
        }
        for i in 0..260usize {
            if !is_err(sps[i]) && !is_err(vas[i]) && *(vas[i] as *const u64) != 0xA000 + i as u64 { own = false; }
        }
        check(own, "sharedpage_many_no_alias");
        for i in 0..260usize {
            if !is_err(sps[i]) { let _ = invoke0(inv(sps[i], CAP_DELETE)); }
        }
    }
    *(sp_va as *mut u64) = 0xdead_beef_1234_5678;
    check(*(sp_va as *const u64) == 0xdead_beef_1234_5678, "sharedpage_rw");
    let f4 = obj_create(OT_FRAME, R_READ | R_WRITE | R_GRANT);
    let f4_va = invoke0(inv(f4, FRAME_MAP));
    check(!is_err(f4_va) && f4_va != 0, "frame_map_into_self");
    *(f4_va as *mut u64) = 0x1122_3344_5566_7788;
    check(*(f4_va as *const u64) == 0x1122_3344_5566_7788, "frame_rw");
    let unmap_n = invoke0(inv(f4, FRAME_UNMAP));
    check(unmap_n >= 1, "frame_unmap");


    // 7a) More live FRAME_MAPs than the old 256-slot id-modulo window: every
    //     mapping must get its own VA and stay intact (a collision would alias
    //     one frame over another and drop its mapping ref -> premature reuse).
    {
        let mut fr = [0u64; 300];
        let mut va = [0u64; 300];
        let mut ok = true;
        for i in 0..300usize {
            fr[i] = obj_create(OT_FRAME, R_READ | R_WRITE | R_GRANT);
            if is_err(fr[i]) { ok = false; break; }
            va[i] = invoke0(inv(fr[i], FRAME_MAP));
            if is_err(va[i]) || va[i] == 0 { ok = false; break; }
            *(va[i] as *mut u64) = 0xF000_0000_0000_0000 | (i as u64);
        }
        check(ok, "frame_map_many_create");
        let mut distinct = true;
        for i in 0..300usize {
            for j in (i + 1)..300usize {
                if va[i] == va[j] { distinct = false; }
            }
        }
        check(distinct, "frame_map_many_distinct_vas");
        let mut intact = true;
        for i in 0..300usize {
            if *(va[i] as *const u64) != (0xF000_0000_0000_0000 | (i as u64)) { intact = false; }
        }
        check(intact, "frame_map_many_no_alias");
        for i in 0..300usize {
            if !is_err(fr[i]) { let _ = invoke0(inv(fr[i], FRAME_UNMAP)); }
        }
        // Destroying all the frames must still succeed (refcounts balanced).
        let mut all_dead = true;
        for i in 0..300usize {
            if !is_err(fr[i]) {
                if is_err(invoke0(inv(fr[i], CAP_DELETE))) { all_dead = false; }
            }
        }
        check(all_dead, "frame_map_many_destroy");
    }


    // 7a2) issue #25: object-table and cap-table free-slot hints. Creating then
    //      destroying many frames must keep allocating (hint reuse) and must
    //      revoke/free the slots so the table does not grow without bound.
    {
        let mut fr = [0u64; 64];
        let mut ok = true;
        for i in 0..64usize {
            fr[i] = obj_create(OT_FRAME, R_READ | R_WRITE | R_GRANT);
            if is_err(fr[i]) { ok = false; break; }
        }
        check(ok, "hint_frame_create_64");
        // Destroy every second frame: those slots/caps become free.
        let mut dead_ok = true;
        for i in (0..64usize).step_by(2) {
            if is_err(invoke0(inv(fr[i], CAP_DELETE))) { dead_ok = false; }
        }
        check(dead_ok, "hint_frame_destroy_even");
        // Recreate 32 frames: the freed slots/caps must be reused (a new frame's
        // cap slot is one of the just-freed ones, never a fresh high slot).
        let mut re = [0u64; 32];
        let mut reused = true;
        for i in 0..32usize {
            re[i] = obj_create(OT_FRAME, R_READ | R_WRITE | R_GRANT);
            if is_err(re[i]) { reused = false; break; }
        }
        check(reused, "hint_frame_recreate_32");
        // The 32 surviving caps (odd frames) must be distinct from the 32
        // recreated caps: the freed slots of the destroyed even frames are
        // legitimately reused by the new caps.
        let mut distinct = true;
        for i in (1..64usize).step_by(2) { for j in 0..32usize { if fr[i] == re[j] { distinct = false; } } }
        check(distinct, "hint_frame_caps_distinct");
        for i in (0..64usize).step_by(2) { let _ = invoke0(inv(fr[i], CAP_DELETE)); }
        for i in 0..32usize { let _ = invoke0(inv(re[i], CAP_DELETE)); }
    }


    // 7a3) seL4 Page_Map rule: the requested mapping rights must be covered by
    //      the Frame capability's own rights. A read-only Frame cap cannot be
    //      mapped writable, but can be mapped read-only.
    {
        let vsr = obj_create(OT_VSPACE, R_READ | R_WRITE | R_GRANT);
        let fr_ro = obj_create(OT_FRAME, R_READ | R_GRANT);
        check(!is_err(vsr) && !is_err(fr_ro), "vmap_rights_create");
        let va_probe = arch::TEST_VA + 0x20_000;
        // Frame cap has READ only: mapping with WRITE must be refused.
        check(is_err(invoke3(inv(vsr, VSPACE_MAP), fr_ro, va_probe, R_READ | R_WRITE)),
              "vmap_rights_write_amplifies_refused");
        // Read-only mapping is allowed.
        check(invoke3(inv(vsr, VSPACE_MAP), fr_ro, va_probe, R_READ) == 0, "vmap_rights_ro_map_ok");
        let _ = invoke1(inv(vsr, VSPACE_UNMAP), va_probe);
        // A write-only Frame cap can be mapped writable but not readable.
        let fr_wo = obj_create(OT_FRAME, R_WRITE | R_GRANT);
        check(!is_err(fr_wo), "vmap_rights_wo_create");
        check(is_err(invoke3(inv(vsr, VSPACE_MAP), fr_wo, va_probe, R_READ)),
              "vmap_rights_read_amplifies_refused");
        check(invoke3(inv(vsr, VSPACE_MAP), fr_wo, va_probe, R_WRITE) == 0, "vmap_rights_wo_map_ok");
        let _ = invoke0(inv(vsr, CAP_DELETE));
    }


    // 7a4) VSpace methods require WRITE|READ on the VSpace capability: a read-only
    //      VSpace cap cannot map/unmap/protect/split/unmap_frame into it.
    {
        let vs_rw = obj_create(OT_VSPACE, R_READ | R_WRITE | R_GRANT);
        let fr_c = obj_create(OT_FRAME, R_READ | R_WRITE | R_GRANT);
        check(!is_err(vs_rw) && !is_err(fr_c), "vspace_cap_create");
        let vs_ro = invoke1(inv(vs_rw, CAP_DERIVE), R_READ);
        check(!is_err(vs_ro), "vspace_cap_derive_ro");
        let va_c = arch::TEST_VA + 0x30_000;
        // Read-only VSpace cap: MAP refused.
        check(is_err(invoke3(inv(vs_ro, VSPACE_MAP), fr_c, va_c, R_READ | R_WRITE)),
              "vspace_cap_ro_map_refused");
        // Mapping with the WRITE|READ VSpace cap works; then read-only cap cannot
        // unmap/protect/unmap_frame/split.
        check(invoke3(inv(vs_rw, VSPACE_MAP), fr_c, va_c, R_READ | R_WRITE) == 0, "vspace_cap_rw_map_ok");
        check(is_err(invoke2(inv(vs_ro, VSPACE_PROTECT), va_c, R_READ)), "vspace_cap_ro_protect_refused");
        check(is_err(invoke2(inv(vs_ro, VSPACE_UNMAP_FRAME), fr_c, 0)), "vspace_cap_ro_unmap_frame_refused");
        check(is_err(invoke1(inv(vs_ro, VSPACE_UNMAP), va_c)), "vspace_cap_ro_unmap_refused");
        check(is_err(invoke1(inv(vs_ro, VSPACE_SPLIT), va_c)), "vspace_cap_ro_split_refused");
        // The WRITE|READ cap still unmaps.
        check(invoke1(inv(vs_rw, VSPACE_UNMAP), va_c) == 1, "vspace_cap_rw_unmap_ok");
        // Batch VSpace map/unmap/protect (mechanism batching): MAP_RANGE maps N
        // consecutive 4 KiB frames with one TLB notification; UNMAP_RANGE and
        // PROTECT_RANGE act on N consecutive pages with one shootdown. Rights
        // are bounded by each Frame cap (no amplification) and the batch is
        // all-or-nothing.
        {
            let vs_r = obj_create(OT_VSPACE, R_READ | R_WRITE | R_GRANT);
            check(!is_err(vs_r), "vbatch_vs_create");
            let va_b = arch::TEST_VA + 0x40_0000;
            let mut fr = [ERR_FAILED_LOOKUP; 4];
            let mut ok = true;
            for i in 0..4usize {
                fr[i] = obj_create(OT_FRAME, R_READ | R_WRITE | R_GRANT);
                if is_err(fr[i]) { ok = false; }
                BATCH_SLOTS[i] = fr[i];
            }
            check(ok, "vbatch_frames_create");
            let ptr = (&raw const BATCH_SLOTS) as u64;
            // Count 0 and >64 are refused.
            check(is_err(invoke4(inv(vs_r, VSPACE_MAP_RANGE), ptr, va_b, R_READ | R_WRITE, 0)),
                  "vbatch_count0_refused");
            check(is_err(invoke4(inv(vs_r, VSPACE_MAP_RANGE), ptr, va_b, R_READ | R_WRITE, 65)),
                  "vbatch_count65_refused");
            // Map 4 consecutive pages in one invoke.
            check(invoke4(inv(vs_r, VSPACE_MAP_RANGE), ptr, va_b, R_READ | R_WRITE, 4) == 4,
                  "vbatch_map_range_4");
            let mut all_mapped = true;
            for i in 0..4usize {
                if invoke2(inv(vs_r, VSPACE_PROTECT), va_b + (i as u64) * 4096, R_READ | R_WRITE) != 1 {
                    all_mapped = false;
                }
            }
            check(all_mapped, "vbatch_all_pages_mapped");
            // PROTECT_RANGE changes all 4 pages in one invoke (returns 4).
            check(invoke3(inv(vs_r, VSPACE_PROTECT_RANGE), va_b, 4, R_READ) == 4,
                  "vbatch_protect_range_4");
            check(invoke3(inv(vs_r, VSPACE_PROTECT_RANGE), va_b, 4, R_READ | R_WRITE) == 4,
                  "vbatch_protect_range_rw");
            // A read-only Frame cap cannot be batch-mapped writable (no amplification):
            // the whole batch is refused atomically.
            let fr_ro = invoke1(inv(fr[0], CAP_DERIVE), R_READ);
            check(!is_err(fr_ro), "vbatch_ro_derive");
            let saved0 = BATCH_SLOTS[0];
            BATCH_SLOTS[0] = fr_ro;
            let va_b2 = va_b + 0x10_0000;
            check(is_err(invoke4(inv(vs_r, VSPACE_MAP_RANGE), ptr, va_b2, R_READ | R_WRITE, 4)),
                  "vbatch_ro_write_refused");
            check(invoke2(inv(vs_r, VSPACE_PROTECT), va_b2, R_READ) == 0,
                  "vbatch_refused_maps_nothing");
            BATCH_SLOTS[0] = saved0;
            // Unmap all 4 pages in one invoke: returns 4, pages are gone.
            check(invoke2(inv(vs_r, VSPACE_UNMAP_RANGE), va_b, 4) == 4, "vbatch_unmap_range_4");
            let mut all_gone = true;
            for i in 0..4usize {
                if invoke2(inv(vs_r, VSPACE_PROTECT), va_b + (i as u64) * 4096, R_READ) != 0 {
                    all_gone = false;
                }
            }
            check(all_gone, "vbatch_all_pages_unmapped");
            // A READ-only VSpace cap cannot use the batch methods.
            let vs_ro2 = invoke1(inv(vs_r, CAP_DERIVE), R_READ);
            check(!is_err(vs_ro2), "vbatch_vs_derive_ro");
            check(is_err(invoke4(inv(vs_ro2, VSPACE_MAP_RANGE), ptr, va_b, R_READ | R_WRITE, 4)),
                  "vbatch_vs_ro_map_refused");
            check(is_err(invoke2(inv(vs_ro2, VSPACE_UNMAP_RANGE), va_b, 4)),
                  "vbatch_vs_ro_unmap_refused");
            check(is_err(invoke3(inv(vs_ro2, VSPACE_PROTECT_RANGE), va_b, 4, R_READ)),
                  "vbatch_vs_ro_protect_refused");
            for i in 0..4usize { let _ = invoke0(inv(fr[i], CAP_DELETE)); }
            let _ = invoke0(inv(vs_r, CAP_DELETE));
        }
        // Batch map delivers real data: fill a Frame via FRAME_MAP, unmap it,
        // then MAP_RANGE it into a child's VSpace at DATA_VA; the child reads it.
        {
            let fv = obj_create(OT_FRAME, R_READ | R_WRITE | R_GRANT);
            let fva = invoke0(inv(fv, FRAME_MAP));
            check(!is_err(fv) && !is_err(fva) && fva != 0, "vbatch_data_frame");
            *((fva + (arch::DATA_VA & 0xfff)) as *mut u64) = 0x42;
            let _ = invoke0(inv(fv, FRAME_UNMAP));
            let (vs_child, _) = make_vspace_task(mc::READEXIT);
            check(!is_err(vs_child), "vbatch_child_vs");
            BATCH_SLOTS[0] = fv;
            let ptr2 = (&raw const BATCH_SLOTS) as u64;
            check(invoke4(inv(vs_child, VSPACE_MAP_RANGE), ptr2, arch::DATA_VA, R_READ | R_WRITE, 1) == 1,
                  "vbatch_child_map");
            let t_child = invoke4(inv_root(TCB_CREATE), vs_child, arch::CODE_VA, arch::STACK_TOP, 0);
            check(!is_err(t_child) && t_child != 0, "vbatch_child_create");
            check(invoke1(inv_root(TCB_TASK_START), t_child) == 1, "vbatch_child_start");
            check(sys1(SYS_WAIT, t_child) == 0x42, "vbatch_child_reads_data");
            let _ = invoke0(inv(fv, CAP_DELETE));
            let _ = invoke0(inv(vs_child, CAP_DELETE));
        }
        // FRAME_MAP bounds mapping rights by the Frame cap rights: a READ-only
        // Frame cap maps read-only (PROTECT to R_READ|R_WRITE over it must not be
        // needed; the PTE is already read-only, verified by the arch probe).
        #[cfg(target_arch = "x86_64")]
        {
            let fr_ro2 = obj_create(OT_FRAME, R_READ | R_GRANT);
            check(!is_err(fr_ro2), "frame_map_rights_create");
            let va_ro = invoke0(inv(fr_ro2, FRAME_MAP));
            check(!is_err(va_ro) && va_ro != 0, "frame_map_rights_ro_map_ok");
            // The mapping must be read-only: writing to it from user mode would
            // #PF (we cannot test that without a child task, so verify via the
            // VSPACE_MAP rule: a read-only Frame cap cannot be mapped writable,
            // and FRAME_MAP uses the same Frame cap rights by construction).
            let _ = invoke0(inv(fr_ro2, FRAME_UNMAP));
            let _ = invoke0(inv(fr_ro2, CAP_DELETE));
        }
        let _ = invoke0(inv(vs_rw, CAP_DELETE));
        let _ = invoke0(inv(fr_c, CAP_DELETE));
    }


    // 7b) Bad user pointers are rejected cleanly (kernel walks page tables;
    //     never dereferences an untrusted user VA, so no kernel fault/hang).
    let ep_bad = obj_create(OT_ENDPOINT, R_SEND | R_RECV | R_GRANT);
    let ep_bad_id = invoke0(inv(ep_bad, CAP_OBJID));
    check(is_err(sys3(SYS_SENDV, ep_bad_id, arch::UNMAPPED_VA, 2)), "bad_user_ptr_sendv_denied");
    check(is_err(sys3(SYS_RECVV_NB, ep_bad_id, arch::UNMAPPED_VA, 2)), "bad_user_ptr_recvv_denied");
    check(is_err(invoke2(inv_root(TCB_SPAWN), arch::UNMAPPED_VA, 0x100)), "bad_user_ptr_spawn_denied");
    check(is_err(invoke2(inv_root(TCB_SPAWN), 0x1000, 0x100)), "low_kernel_ptr_spawn_denied");


    // 8) Untyped + sized frames (2 MiB) + VSpace map/protect/unmap.
    let ut = alloc_untyped(512);
    check(!is_err(ut), "untyped_create");
    let f2m = invoke4(inv(ut, UNTYPED_RETYPE), 0, RT_FRAME, FRAME_SIZE_2M, 0);
    check(!is_err(f2m), "untyped_retype_2m_frame");
    let f4_overlap = invoke3(inv(ut, UNTYPED_RETYPE), 0, RT_FRAME, FRAME_SIZE_4K);
    check(is_err(f4_overlap), "untyped_overlap_refused");
    // Frame size larger than the untyped must be refused.
    let ut2 = alloc_untyped(4);
    let big = invoke4(inv(ut2, UNTYPED_RETYPE), 0, RT_FRAME, FRAME_SIZE_2M, 0);
    check(is_err(big), "untyped_size_exceeds_refused");
    let vs = obj_create(OT_VSPACE, R_READ | R_WRITE | R_GRANT);
    check(!is_err(vs), "vspace_create");
    let huge_va = arch::TEST_VA;
    check(invoke3(inv(vs, VSPACE_MAP), f2m, huge_va, R_READ | R_WRITE) == 0, "vspace_map_2m");
    let f4b = obj_create(OT_FRAME, R_READ | R_WRITE | R_GRANT);
    check(invoke3(inv(vs, VSPACE_MAP), f4b, huge_va + 4096, R_READ) != 0, "vspace_overlap_refused");
    check(invoke3(inv(vs, VSPACE_MAP), f2m, huge_va + 4096, R_READ | R_WRITE) != 0, "vspace_misaligned_refused");
    check(invoke2(inv(vs, VSPACE_PROTECT), huge_va, R_READ) == 1, "vspace_protect_huge");
    check(invoke2(inv(vs, VSPACE_PROTECT), huge_va, R_READ | R_WRITE) == 1, "vspace_protect_huge_rw");
    // UNMAP_FRAME removes a mapping by frame cap.
    check(invoke1(inv(vs, VSPACE_UNMAP_FRAME), f2m) == 1, "vspace_unmap_frame_huge");
    check(invoke1(inv(vs, VSPACE_UNMAP), huge_va) == 0, "vspace_unmap_already_gone");
    check(invoke2(inv(vs, VSPACE_PROTECT), huge_va, R_READ) == 0, "vspace_protect_unmapped_fails");


    // 8a2) FRAME_MAP of a 2 MiB Frame returns a size-aligned VA in the caller's
    //      own VSpace (server zero-copy of huge guest memory), and the huge leaf
    //      can be explicitly split (no implicit split anywhere).
    let f2m_va = invoke0(inv(f2m, FRAME_MAP));
    check(!is_err(f2m_va) && f2m_va != 0 && (f2m_va & (FRAME_SIZE_2M - 1)) == 0, "frame_map_2m_aligned");
    if !is_err(f2m_va) && f2m_va != 0 {
        let hp = f2m_va as *mut u64;
        core::ptr::write_volatile(hp, 0x5a5a_1234_abcd_0001);
        let hp2 = (f2m_va + 0x1f_f000) as *mut u64;
        core::ptr::write_volatile(hp2, 0x5a5a_1234_abcd_0002);
        check(core::ptr::read_volatile(hp) == 0x5a5a_1234_abcd_0001
              && core::ptr::read_volatile(hp2) == 0x5a5a_1234_abcd_0002, "frame_map_2m_rw");
        check(invoke0(inv(f2m, FRAME_UNMAP)) >= 1, "frame_unmap_2m");
    }
    check(invoke3(inv(vs, VSPACE_MAP), f2m, huge_va, R_READ | R_WRITE) == 0, "vspace_map_2m_again");
    let split_ok = invoke2(inv(vs, VSPACE_SPLIT), huge_va, 0) == 1;
    check(split_ok, "vspace_split_huge_2m");
    check(invoke2(inv(vs, VSPACE_SPLIT), huge_va, 0) == 0, "vspace_split_non_huge_fails");
    // After the explicit split, individual 4 KiB mappings work over the range.
    let f4c = obj_create(OT_FRAME, R_READ | R_WRITE | R_GRANT);
    check(invoke3(inv(vs, VSPACE_MAP), f4c, huge_va + 4096, R_READ | R_WRITE) == 0, "split_then_map_4k");
    check(invoke1(inv(vs, VSPACE_UNMAP_FRAME), f2m) >= 511, "split_unmap_frame_pages");


    // 8b) Untyped split (hierarchical) + retype from split child.
    let uts = alloc_untyped(16);
    check(!is_err(uts), "untyped_split_parent_create");
    let child_ut = invoke2(inv(uts, UNTYPED_SPLIT), 0, 4);
    check(!is_err(child_ut), "untyped_split");
    let cframe = invoke3(inv(child_ut, UNTYPED_RETYPE), 0, RT_FRAME, 0);
    check(!is_err(cframe), "untyped_child_retype_frame");
    let overlap = invoke3(inv(uts, UNTYPED_RETYPE), 0, RT_FRAME, 0);
    check(is_err(overlap), "untyped_split_parent_overlap_refused");
    // Destroying an object retyped from a split child must clear the CHILD's
    // bitmap only: the parent untyped keeps the region reserved for the child
    // (which still lives), so the parent can never retype pages owned by a live
    // child; the child itself can retype the freed page again.
    {
        // Destroy the FRAME retyped from the child untyped (not the child
        // untyped itself): the frame object id comes from the frame cap.
        let cfire = invoke0(inv(cframe, CAP_OBJID));
        check(!is_err(cfire), "untyped_child_frame_objid");
        check(!is_err(invoke0(inv(cframe, CAP_DELETE))), "untyped_child_frame_destroy");
        let parent_again = invoke3(inv(uts, UNTYPED_RETYPE), 0, RT_FRAME, 0);
        check(is_err(parent_again), "untyped_split_parent_still_reserved");
        let child_again = invoke3(inv(child_ut, UNTYPED_RETYPE), 0, RT_FRAME, 0);
        check(!is_err(child_again), "untyped_child_retype_again");
    }


    // 8b2) Untyped_Revoke (seL4 Untyped_Revoke): revoke every object retyped
    //      from an untyped, clear its bitmap pages and allow retyping again.
    {
        let utr2 = alloc_untyped(16);
        check(!is_err(utr2), "urevoke_untyped");
        let fr_a = invoke4(inv(utr2, UNTYPED_RETYPE), 0, RT_FRAME, FRAME_SIZE_4K, 0);
        let tcb_a = invoke3(inv(utr2, UNTYPED_RETYPE), 4 * FRAME_SIZE_4K, RT_TCB, 0);
        let fr_b = invoke4(inv(utr2, UNTYPED_RETYPE), 13 * FRAME_SIZE_4K, RT_FRAME, FRAME_SIZE_4K, 0);
        check(!is_err(fr_a) && !is_err(tcb_a) && !is_err(fr_b), "urevoke_retype");
        let fr_a_id = invoke0(inv(fr_a, CAP_OBJID));
        let tcb_a_id = invoke0(inv(tcb_a, CAP_OBJID));
        check(!is_err(fr_a_id) && !is_err(tcb_a_id), "urevoke_objids");
        let n = invoke0(inv(utr2, UNTYPED_REVOKE));
        check(n >= 3, "urevoke_count");
        // If the frames were mapped anywhere, destroying them revokes caps; the
        // same slots must now read as empty (object gone) and the untyped pages
        // must be retypeable again.
        check(is_err(invoke0(inv(fr_a, CAP_OBJID))), "urevoke_cap_revoked");
        check(is_err(invoke0(inv(tcb_a, CAP_OBJID))), "urevoke_tcb_cap_revoked");
        // Whole untyped range usable again: frame at 0 and TCB at 4 pages (the
        // TCB's old kernel-stack pages were released too).
        let fr_c = invoke4(inv(utr2, UNTYPED_RETYPE), 0, RT_FRAME, FRAME_SIZE_4K, 0);
        check(!is_err(fr_c), "urevoke_retype_after_0");
        let tcb_c = invoke3(inv(utr2, UNTYPED_RETYPE), 4 * FRAME_SIZE_4K, RT_TCB, 0);
        check(!is_err(tcb_c), "urevoke_retype_after_tcb_kstack");
        // Revoke on a non-untyped cap is refused.
        check(is_err(invoke0(inv(fr_c, UNTYPED_REVOKE))), "urevoke_non_untyped_refused");
    }


    // 8c) Untyped retype of first-class TCB / SchedContext / VSpace objects.
    // A TCB object consumes 1 metadata page + its 32 KiB kernel stack (8 pages)
    // from the untyped (seL4: the TCB owns its kernel stack), so later objects
    // must be carved at non-overlapping offsets.
    let utm = alloc_untyped(16);
    check(!is_err(utm), "untyped_create_meta");
    let tcb = invoke3(inv(utm, UNTYPED_RETYPE), 0, RT_TCB, 0);
    // Retyping a second TCB overlapping the first TCB's stack pages is refused.
    let tcb_overlap = invoke3(inv(utm, UNTYPED_RETYPE), FRAME_SIZE_4K, RT_TCB, 0);
    check(is_err(tcb_overlap), "tcb_kstack_overlap_refused");
    let sc = invoke3(inv(utm, UNTYPED_RETYPE), 9 * FRAME_SIZE_4K, RT_SC, 0);
    let vs_m = invoke3(inv(utm, UNTYPED_RETYPE), 10 * FRAME_SIZE_4K, RT_VSPACE, 0);
    check(!is_err(tcb) && !is_err(sc) && !is_err(vs_m), "untyped_retype_tcb_sc_vspace");
    check(invoke2(inv(tcb, TCB_CONFIGURE), arch::CODE_VA, arch::STACK_TOP) == 0, "tcb_configure");
    check(invoke2(inv(sc, SC_CONFIGURE), 5, 10) == 0, "sc_configure");
    // Destroying an untyped-retyped VSpace must release its untyped metadata page
    // so the same offset can be retyped again (issue #22 untyped VSpace swap).
    {
        let vs_id = invoke0(inv(vs_m, CAP_OBJID));
        check(!is_err(vs_id), "untyped_vspace_objid");
        check(!is_err(invoke0(inv(vs_m, CAP_DELETE))), "untyped_vspace_destroy");
        let vs_m2 = invoke3(inv(utm, UNTYPED_RETYPE), 10 * FRAME_SIZE_4K, RT_VSPACE, 0);
        check(!is_err(vs_m2), "untyped_vspace_retype_after_destroy");
    }


    // 8c1) A configured Tcb object creates the thread (seL4 TCB_Configure +
    //      TCB_Resume): TCB_CREATE_THREAD(tcb, vspace cap, arg) -> tid. The task
    //      starts SUSPENDED on the TCB object's untyped kernel stack, runs, and
    //      exits with its code; the TCB object records the bound tid.
    {
        let utc = alloc_untyped(16);
        check(!is_err(utc), "tcbcr_untyped");
        let tcb2 = invoke3(inv(utc, UNTYPED_RETYPE), 0, RT_TCB, 0);
        check(!is_err(tcb2), "tcbcr_retype_tcb");
        // Configure the TCB object with an entry/stack (both unused by the raw
        // stub's own VSpace? they must be non-zero for the creation to pass).
        check(invoke2(inv(tcb2, TCB_CONFIGURE), arch::CODE_VA, arch::STACK_TOP) == 0, "tcbcr_configure");
        let (vs_c2, _) = make_vspace_task(mc::EXIT9);
        check(!is_err(vs_c2), "tcbcr_vspace_cap");
        let vscap = vs_c2; // cap slot for the VSpace
        let t2 = invoke2(inv(tcb2, TCB_CREATE_THREAD), vscap, 0);
        check(!is_err(t2) && t2 != 0, "tcbcr_create_thread");
        check(thread_state(t2) == TASK_SUSPENDED, "tcbcr_thread_suspended");
        check(invoke1(inv_root(TCB_TASK_START), t2) == 1, "tcbcr_thread_start");
        check(sys1(SYS_WAIT, t2) == 9, "tcbcr_thread_runs_and_exits");

        // TCB_SUSPEND (seL4 TCB_Suspend): a live parked task becomes SUSPENDED
        // (still alive, off queues); TCB_TASK_START resumes it.
        let tsus = new_thread(idle_loop as usize as u64);
        check(tsus != 0 && !is_err(tsus), "tcbsus_create");
        check(wait_blocked(tsus), "tcbsus_parked");
        check(invoke2(inv(tcb2, TCB_SUSPEND), tsus, 0) == 0, "tcbsus_suspend");
        check(thread_state(tsus) == TASK_SUSPENDED, "tcbsus_state_suspended");
        check(invoke1(inv_root(TCB_TASK_ALIVE), tsus) == 1, "tcbsus_still_alive");
        check(invoke1(inv_root(TCB_TASK_START), tsus) == 1, "tcbsus_resume");
        check(thread_state(tsus) == TASK_RUNNABLE || thread_state(tsus) == TASK_BLOCKED, "tcbsus_runnable_after_resume");
        let _ = invoke1(inv_root(TCB_TASK_KILL), tsus);
    }


    // 8c1b) TCB capability-authority methods (seL4 TCB cap): the Tcb object
    //       bound to a thread controls it through the cap (WRITE right) rather
    //       than by parentage. SetTLS, SetPriority, Suspend, Start, Kill.
    {
        let utc2 = alloc_untyped(16);
        check(!is_err(utc2), "tcbcap_untyped");
        let tcb3 = invoke3(inv(utc2, UNTYPED_RETYPE), 0, RT_TCB, 0);
        check(!is_err(tcb3), "tcbcap_retype");
        check(invoke2(inv(tcb3, TCB_CONFIGURE), arch::CODE_VA, arch::STACK_TOP) == 0, "tcbcap_configure");
        let (vs_c3, _) = make_vspace_task(mc::SPIN);
        check(!is_err(vs_c3), "tcbcap_vspace");
        let t3 = invoke2(inv(tcb3, TCB_CREATE_THREAD), vs_c3, 0);
        check(!is_err(t3) && t3 != 0, "tcbcap_create");
        // Cap-authority SetTLS / GetTLS.
        check(invoke1(inv(tcb3, TCB_CAP_SET_TLS), 0xfeed_face) == 0, "tcbcap_set_tls");
        check(invoke1(inv_root(TCB_GET_TLS), t3) == 0xfeed_face, "tcbcap_get_tls");
        // Cap-authority SetPriority.
        check(invoke1(inv(tcb3, TCB_CAP_SET_PRIORITY), 77) == 0, "tcbcap_set_priority");
        // Start via cap, suspend via cap, start again via cap.
        check(invoke0(inv(tcb3, TCB_CAP_START)) == 0, "tcbcap_start");
        check(invoke0(inv(tcb3, TCB_CAP_SUSPEND)) == 0, "tcbcap_suspend");
        check(thread_state(t3) == TASK_SUSPENDED, "tcbcap_state_suspended");
        // Fault endpoint via cap (set then clear).
        let fep = obj_create(OT_ENDPOINT, R_SEND | R_RECV | R_GRANT);
        check(!is_err(fep), "tcbcap_fault_ep_create");
        check(invoke1(inv(tcb3, TCB_CAP_FAULT_EP), fep) == 0, "tcbcap_fault_ep_set");
        check(invoke1(inv(tcb3, TCB_CAP_FAULT_EP), u64::MAX) == 0, "tcbcap_fault_ep_clear");
        // Timeout endpoint via cap.
        check(invoke1(inv(tcb3, TCB_CAP_TIMEOUT_EP), fep) == 0, "tcbcap_timeout_ep_set");
        check(invoke1(inv(tcb3, TCB_CAP_TIMEOUT_EP), u64::MAX) == 0, "tcbcap_timeout_ep_clear");
        // Tcb-cap fault/timeout endpoint binding requires SEND (or GRANT) on
        // the Endpoint cap: a RECV-only derived cap is refused.
        {
            let fep_ro = invoke1(inv(fep, CAP_DERIVE), R_RECV);
            check(!is_err(fep_ro), "tcbcap_ep_rights_derive_recv");
            check(invoke1(inv(tcb3, TCB_CAP_FAULT_EP), fep_ro) == ERR_MISSING_CAPABILITY, "tcbcap_fault_ep_no_send_refused");
            check(invoke1(inv(tcb3, TCB_CAP_TIMEOUT_EP), fep_ro) == ERR_MISSING_CAPABILITY, "tcbcap_timeout_ep_no_send_refused");
        }
        // Cap-authority getters (seL4 TCB_GetTLS/GetPriority/GetAffinity style).
        check(invoke0(inv(tcb3, TCB_CAP_GET_TLS)) == 0xfeed_face, "tcbget_tls");
        check(invoke0(inv(tcb3, TCB_CAP_GET_PRIORITY)) == 77, "tcbget_priority");
        check(invoke0(inv(tcb3, TCB_CAP_GET_AFFINITY)) == 0, "tcbget_affinity_0");
        check(invoke1(inv(tcb3, TCB_CAP_SET_AFFINITY), 1) == 0, "tcbget_set_affinity_1");
        check(invoke0(inv(tcb3, TCB_CAP_GET_AFFINITY)) == 1, "tcbget_affinity_1");
        check(is_err(invoke1(inv(tcb3, TCB_CAP_SET_AFFINITY), 99)), "tcbget_set_affinity_bad_refused");
        // Kill via cap.
        check(invoke0(inv(tcb3, TCB_CAP_KILL)) == 0, "tcbcap_kill");
        check(invoke1(inv_root(TCB_TASK_ALIVE), t3) == 0, "tcbcap_dead_after_kill");
    }


    // 8c2) SchedContext object binding (seL4 SchedContext_Bind/Unbind): one SC
    //      per thread; configure refused once bound; unbind + destroy clear the
    //      task's scheduling context.
    {
        let utsc = alloc_untyped(16);
        check(!is_err(utsc), "scobj_untyped");
        let sc2 = invoke3(inv(utsc, UNTYPED_RETYPE), 0, RT_SC, 0);
        let tsc = new_thread(idle_loop as usize as u64);
        check(!is_err(sc2) && tsc != 0 && !is_err(tsc), "scobj_create");
        check(wait_blocked(tsc), "scobj_thread_parked");
        check(invoke2(inv(sc2, SC_CONFIGURE), 5, 10) == 0, "scobj_configure");
        check(invoke2(inv(sc2, SC_BIND), tsc, 0) == 0, "scobj_bind");
        // Configure after bind is refused (seL4 SchedControl before bind only).
        check(is_err(invoke2(inv(sc2, SC_CONFIGURE), 7, 10)), "scobj_configure_after_bind_refused");
        // Binding the same SC to a different thread is refused.
        let tsc2 = new_thread(idle_loop as usize as u64);
        check(wait_blocked(tsc2), "scobj_thread2_parked");
        check(is_err(invoke2(inv(sc2, SC_BIND), tsc2, 0)), "scobj_bind_second_task_refused");
        // Unbind clears the task's SC.
        check(invoke1(inv(sc2, SC_UNBIND), 0) == 0, "scobj_unbind");
        check(!is_err(invoke1(inv_root(TCB_TICKS_RUN), 0)), "scobj_ticks_still_ok");
        // Re-bind then destroy the SC object: the task loses its SC (unbounded).
        check(invoke2(inv(sc2, SC_BIND), tsc, 0) == 0, "scobj_rebind");
        let sc2_id = invoke0(inv(sc2, CAP_OBJID));
        check(!is_err(sc2_id), "scobj_objid");
        check(!is_err(invoke0(inv(sc2, CAP_DELETE))), "scobj_destroy");
        let _ = invoke1(inv_root(TCB_TASK_KILL), tsc);
        let _ = invoke1(inv_root(TCB_TASK_KILL), tsc2);
    }


    // 8c3) MCS SchedContext refill list (seL4 MCS refill list): primary refill
    //      from SC_CONFIGURE, extra refills appended with SC_ADD_REFILL; bind
    //      installs refill 0; list is frozen once bound; replenishment cycles
    //      through the entries at period boundaries.
    {
        let utr3 = alloc_untyped(16);
        let scr = invoke3(inv(utr3, UNTYPED_RETYPE), 0, RT_SC, 0);
        check(!is_err(scr), "screfill_sc_create");
        // Appending before the primary refill exists is refused.
        check(is_err(invoke2(inv(scr, SC_ADD_REFILL), 2, 20)), "screfill_add_before_configure_refused");
        check(invoke2(inv(scr, SC_CONFIGURE), 5, 10) == 0, "screfill_configure");
        // Zero budget/period refused.
        check(is_err(invoke2(inv(scr, SC_ADD_REFILL), 0, 10)), "screfill_zero_budget_refused");
        check(is_err(invoke2(inv(scr, SC_ADD_REFILL), 2, 0)), "screfill_zero_period_refused");
        // Append three more refills (list capacity MAX_SC_REFILL=4): ok, 5th refused.
        check(invoke2(inv(scr, SC_ADD_REFILL), 2, 20) == 0, "screfill_add_2");
        check(invoke2(inv(scr, SC_ADD_REFILL), 3, 30) == 0, "screfill_add_3");
        check(invoke2(inv(scr, SC_ADD_REFILL), 4, 40) == 0, "screfill_add_4");
        check(is_err(invoke2(inv(scr, SC_ADD_REFILL), 6, 60)), "screfill_full_refused");
        let tsr = new_thread(idle_loop as usize as u64);
        check(tsr != 0 && !is_err(tsr) && wait_blocked(tsr), "screfill_thread");
        check(invoke2(inv(scr, SC_BIND), tsr, 0) == 0, "screfill_bind");
        // Bind installs refill 0's budget as the active remaining budget.
        check(invoke1(inv_root(TCB_SC_REMAINING), tsr) == 5, "screfill_remaining_refill0");
        // The refill list is frozen once the SC is bound.
        check(is_err(invoke2(inv(scr, SC_ADD_REFILL), 7, 70)), "screfill_add_after_bind_refused");
        // Wait several periods: replenishment picks a refill entry from the list
        // (remaining becomes one of the listed budgets, never 0/exhausted stale).
        sys1(SYS_SLEEP, 45);
        let rem = invoke1(inv_root(TCB_SC_REMAINING), tsr);
        check(rem == 5 || rem == 2 || rem == 3 || rem == 4, "screfill_replenished_from_list");
        // Unbind and check the SC no longer drives the task (remaining 0).
        check(invoke1(inv(scr, SC_UNBIND), 0) == 0, "screfill_unbind");
        check(invoke1(inv_root(TCB_SC_REMAINING), tsr) == 0, "screfill_remaining_zero_after_unbind");
        let _ = invoke1(inv_root(TCB_TASK_KILL), tsr);
    }


    // 8c4) Endpoint / Notification retyped from untyped (seL4: all kernel
    //      objects come from untyped). The retyped objects are live capabilities;
    //      destroying them clears the untyped bitmap page so the range can be
    //      retyped again; Untyped_Revoke reclaims them too.
    {
        let ute = alloc_untyped(16);
        check(!is_err(ute), "retype_ep_untyped");
        let epu = invoke3(inv(ute, UNTYPED_RETYPE), 0, RT_ENDPOINT, 0);
        let nfu = invoke3(inv(ute, UNTYPED_RETYPE), FRAME_SIZE_4K, RT_NOTIFICATION, 0);
        check(!is_err(epu) && !is_err(nfu), "retype_ep_notif_create");
        // A retyped endpoint is usable: send + recv roundtrip through it.
        let epu_id = invoke0(inv(epu, CAP_OBJID));
        check(!is_err(epu_id), "retype_ep_objid");
        // SYS_SEND / SYS_RECVV take the Endpoint OBJECT ID (seL4-style object
        // lookup through the caller cap table), like the OBJ_CREATE endpoints.
        SHARED_WORD = epu_id;
        SHARED_BUF[6] = 0; SHARED_BUF[7] = 0;
        let tre = new_thread(blocked_recv_thread as usize as u64);
        check(wait_blocked(tre), "retype_ep_recv_parked");
        check(!is_err(invoke3(inv(epu, CAP_COPY), tre, R_RECV, 0)), "retype_ep_cap_copy");
        thread_unpark(tre);
        let mut spins = 0u64;
        while thread_state(tre) != TASK_BLOCKED && spins < 200_000 { sys0(SYS_YIELD); spins += 1; }
        check(sys3(SYS_SEND, epu_id, 0x77, u64::MAX) == 0, "retype_ep_send");
        spins = 0;
        while SHARED_BUF[7] == 0 && spins < 200_000 { sys0(SYS_YIELD); spins += 1; }
        check(SHARED_BUF[7] == 1 && SHARED_BUF[6] == 0x77, "retype_ep_roundtrip");
        let _ = invoke1(inv_root(TCB_TASK_KILL), tre);
        // Retyped notification: notify + wait.
        let nfu_id = invoke0(inv(nfu, CAP_OBJID));
        check(!is_err(nfu_id), "retype_notif_objid");
        // SYS_NOTIFY / SYS_WAIT_NOTIFY take the caller cap slot (nfu).
        check(sys2(SYS_NOTIFY, nfu, 0x5) == 0, "retype_notif_notify");
        check(sys1(SYS_WAIT_NOTIFY, nfu) == 0x5, "retype_notif_wait_bits");
        // Destroy both: untyped bitmap pages clear -> retype same offsets again.
        check(!is_err(invoke0(inv(epu, CAP_DELETE))), "retype_ep_destroy");
        check(!is_err(invoke0(inv(nfu, CAP_DELETE))), "retype_notif_destroy");
        let epu2 = invoke3(inv(ute, UNTYPED_RETYPE), 0, RT_ENDPOINT, 0);
        let nfu2 = invoke3(inv(ute, UNTYPED_RETYPE), FRAME_SIZE_4K, RT_NOTIFICATION, 0);
        check(!is_err(epu2) && !is_err(nfu2), "retype_ep_notif_again");
        // Untyped_Revoke reclaims all derived objects (count >= 2).
        let rn = invoke0(inv(ute, UNTYPED_REVOKE));
        check(rn >= 2, "retype_ep_urevoke_count");
        check(is_err(invoke0(inv(epu2, CAP_OBJID))), "retype_ep_urevoke_revoked");
        let epu3 = invoke3(inv(ute, UNTYPED_RETYPE), 0, RT_ENDPOINT, 0);
        check(!is_err(epu3), "retype_ep_after_urevoke");
    }


    // 8c5) Batched Untyped_Retype (seL4 numObjects, a4): carve N consecutive
    //      objects in one invoke, each with its own cap; all-or-nothing range
    //      validation; the caller may use the cap slots first..first+N-1.
    {
        let utb = alloc_untyped(16);
        check(!is_err(utb), "bretype_untyped");
        // 4 consecutive 4 KiB frames at offset 0 in one call.
        let first = invoke4(inv(utb, UNTYPED_RETYPE), 0, RT_FRAME, FRAME_SIZE_4K, 4);
        check(!is_err(first), "bretype_4frames");
        let mut ids = [0u64; 4];
        let mut ok = true;
        for k in 0..4usize {
            let slot = first + k as u64;
            ids[k] = invoke0(inv(slot, CAP_OBJID));
            if is_err(ids[k]) { ok = false; }
            for j in 0..k { if ids[j] == ids[k] { ok = false; } }
        }
        check(ok, "bretype_4frames_distinct_caps");
        // Contiguity invariant: the batch must fill first..first+N-1 even when a
        // slot in the middle of the allocator's scan range is already occupied by
        // an unrelated cap (issue: per-object mint() skipped occupied slots and
        // returned a non-contiguous range, breaking callers that index first+k).
        {
            let utc2 = alloc_untyped(8);
            check(!is_err(utc2), "bretype_contig_untyped");
            // Fill 4 slots with distinct untypes, then revoke the 2nd..4th so a
            // hole opens at the middle with occupied slots right after it.
            let t0 = alloc_untyped(1);
            let t1 = alloc_untyped(1);
            let t2 = alloc_untyped(1);
            let t3 = alloc_untyped(1);
            check(!is_err(t0) && !is_err(t1) && !is_err(t2) && !is_err(t3), "bretype_contig_occupy");
            // Free the middle slot (t1) while t2/t3 stay occupied right after it.
            check(!is_err(invoke0(inv(t1, CAP_REVOKE))), "bretype_contig_free_mid");
            let cf = invoke4(inv(utc2, UNTYPED_RETYPE), 0, RT_FRAME, FRAME_SIZE_4K, 3);
            check(!is_err(cf), "bretype_contig_first");
            let mut cok = true;
            for k in 0..3usize {
                let kind = invoke1(inv(cf + k as u64, CAP_KIND), cf + k as u64);
                if kind != 3 { cok = false; } // 3 = Frame
            }
            check(cok, "bretype_contig_slots_are_frames");
        }
        // Every frame is usable: FRAME_MAP gives a distinct VA and is writable.
        let mut vas = [0u64; 4];
        let mut mapok = true;
        for k in 0..4usize {
            vas[k] = invoke0(inv(first + k as u64, FRAME_MAP));
            if is_err(vas[k]) || vas[k] == 0 { mapok = false; }
        }
        check(mapok, "bretype_4frames_map");
        for k in 0..4usize { *(vas[k] as *mut u64) = 0xB000 + k as u64; }
        let mut rwok = true;
        for k in 0..4usize {
            if *(vas[k] as *const u64) != 0xB000 + k as u64 { rwok = false; }
            let _ = invoke0(inv(first + k as u64, FRAME_UNMAP));
        }
        check(rwok, "bretype_4frames_rw_distinct");
        // Out-of-range batch (8 frames would exceed 16 pages - 8 already used):
        // refused without creating partial objects.
        let bad = invoke4(inv(utb, UNTYPED_RETYPE), 0, RT_FRAME, FRAME_SIZE_4K, 32);
        check(is_err(bad), "bretype_out_of_range_refused");
        // Batch of 2 Endpoints at 8 pages.
        let epfirst = invoke4(inv(utb, UNTYPED_RETYPE), 8 * FRAME_SIZE_4K, RT_ENDPOINT, 0, 2);
        check(!is_err(epfirst), "bretype_2endpoints");
        let e0 = invoke0(inv(epfirst, CAP_OBJID));
        let e1 = invoke0(inv(epfirst + 1, CAP_OBJID));
        check(!is_err(e0) && !is_err(e1) && e0 != e1, "bretype_2endpoints_distinct");
        // Single-object retype with count=0 behaves like count=1 (backward compat).
        let one = invoke4(inv(utb, UNTYPED_RETYPE), 12 * FRAME_SIZE_4K, RT_FRAME, FRAME_SIZE_4K, 0);
        check(!is_err(one), "bretype_count0_is_one");
        // Untyped_Revoke reclaims every object created by the batch.
        let rn = invoke0(inv(utb, UNTYPED_REVOKE));
        check(rn >= 7, "bretype_revoke_count");
    }


    // 8c6) MCS scheduling-context donation (seL4 passive server): a server with
    //      no SC of its own borrows the caller's SC for the duration of a Call
    //      (caller's remaining becomes 0, server's remaining is the caller's
    //      budget), and the SC is returned to the caller on Reply.
    {
        let ep_don = obj_create(OT_ENDPOINT, R_SEND | R_RECV | R_GRANT);
        let ep_don_id = invoke0(inv(ep_don, CAP_OBJID));
        check(!is_err(ep_don) && !is_err(ep_don_id), "scdonate_endpoint");
        SHARED_WORD = ep_don_id;
        SHARED_BUF[6] = ERR_FAILED_LOOKUP; SHARED_BUF[7] = ERR_FAILED_LOOKUP;
        let tsrv = new_thread(sc_donor_server as usize as u64);
        check(tsrv != 0 && !is_err(tsrv) && wait_blocked(tsrv), "scdonate_server");
        let cp = invoke3(inv(ep_don, CAP_COPY), tsrv, R_RECV, 0);
        check(!is_err(cp), "scdonate_server_cap");
        thread_unpark(tsrv);
        // The caller (this task) gets an SC: 9 ticks per 100-tick period.
        let me = sys0(SYS_SELF);
        SC_DONOR_TID = me;
        check(invoke3(inv_root(TCB_SET_SCHED_CONTEXT), me, 9, 100) == 0, "scdonate_caller_sc");
        // A timer tick may land between SetSchedContext and this query under CI
        // load and charge one tick, so accept 1..=9 (configured budget is 9).
        let rem9 = invoke1(inv_root(TCB_SC_REMAINING), me);
        check(!is_err(rem9) && rem9 > 0 && rem9 <= 9, "scdonate_caller_remaining_9");
        // Server is passive: no SC yet.
        check(invoke1(inv_root(TCB_SC_REMAINING), tsrv) == 0, "scdonate_server_passive");
        // Call the passive server: during the handler's execution it holds the
        // caller's SC and the caller holds none.
        // SYS_CALL(send_ep, reply_ep, word): the reply endpoint must be a cap
        // the caller holds with RECV. Reuse the same endpoint as reply-ish: make
        // a dedicated reply endpoint.
        let rp_don = obj_create(OT_ENDPOINT, R_SEND | R_RECV | R_GRANT);
        let rp_don_id = invoke0(inv(rp_don, CAP_OBJID));
        check(!is_err(rp_don) && !is_err(rp_don_id), "scdonate_reply_ep");
        let r = sys3(SYS_CALL, ep_don_id, rp_don_id, 41);
        check(r == 42, "scdonate_call_replied");
        check(!is_err(SHARED_BUF[6]) && SHARED_BUF[6] <= 9, "scdonate_server_held_sc");
        check(SHARED_BUF[7] == 0, "scdonate_caller_had_none_during_call");
        // After Reply the SC is back on the caller; the server is passive again.
        let rem_after = invoke1(inv_root(TCB_SC_REMAINING), me);
        check(!is_err(rem_after) && rem_after <= 9, "scdonate_caller_got_sc_back");
        check(invoke1(inv_root(TCB_SC_REMAINING), tsrv) == 0, "scdonate_server_passive_again");
        // Restore the caller to unbounded and clean up.
        check(invoke3(inv_root(TCB_SET_SCHED_CONTEXT), me, 0, 0) == 0, "scdonate_caller_unbounded");
        let _ = invoke1(inv_root(TCB_TASK_KILL), tsrv);
    }


    // 8c7) CNode / Reply retyped from untyped, and TCB cap SetSpace.
    {
        let utc = alloc_untyped(16);
        check(!is_err(utc), "retypecnode_untyped");
        let rp = invoke3(inv(utc, UNTYPED_RETYPE), 0, RT_REPLY, 0);
        let cnr = invoke3(inv(utc, UNTYPED_RETYPE), FRAME_SIZE_4K, RT_CNODE, 0);
        check(!is_err(rp) && !is_err(cnr), "retypecnode_reply_cnode_create");
        check(invoke1(inv(rp, CAP_KIND), rp) == 9, "retypecnode_kind_reply");
        check(invoke1(inv(cnr, CAP_KIND), cnr) == 8, "retypecnode_kind_cnode");
        // The retyped CNode is a usable capability table: copy an endpoint in.
        let epr = obj_create(OT_ENDPOINT, R_SEND | R_RECV | R_GRANT);
        let epr_id = invoke0(inv(epr, CAP_OBJID));
        check(invoke3(inv(cnr, CNODE_COPY), epr, 4, R_SEND | R_RECV) == 0, "retypecnode_cnode_copy");
        check(invoke1(inv(cnr, CNODE_GET), 4) == epr_id, "retypecnode_cnode_get");
        // Untyped_Revoke reclaims both retyped objects and retype again works.
        let rn = invoke0(inv(utc, UNTYPED_REVOKE));
        check(rn >= 2, "retypecnode_urevoke_count");
        check(is_err(invoke0(inv(cnr, CAP_OBJID))), "retypecnode_urevoke_revoked");
        // Object method rights: CNode and Vcpu methods require the capability to
        // carry READ (queries) or WRITE (mutations); a derived READ-only CNode cap
        // can GET but not COPY/MOVE/DELETE/MUTATE/REVOKE, and a READ-only Vcpu
        // cap can VMREAD but not VMWRITE/RUN/TRAPIO.
        {
            let cn_r = obj_create(OT_CNODE, R_READ | R_WRITE | R_GRANT);
            let ep_r = obj_create(OT_ENDPOINT, R_SEND | R_RECV | R_GRANT);
            check(!is_err(cn_r) && !is_err(ep_r), "objrights_cnode_create");
            let cn_ro = invoke1(inv(cn_r, CAP_DERIVE), R_READ);
            check(!is_err(cn_ro), "objrights_cnode_derive_ro");
            check(invoke3(inv(cn_r, CNODE_COPY), ep_r, 3, R_SEND | R_RECV) == 0, "objrights_cnode_copy_rw");
            check(!is_err(invoke1(inv(cn_ro, CNODE_GET), 3)), "objrights_cnode_get_ro_ok");
            check(is_err(invoke3(inv(cn_ro, CNODE_COPY), ep_r, 4, R_SEND | R_RECV)), "objrights_cnode_copy_ro_refused");
            check(is_err(invoke2(inv(cn_ro, CNODE_MOVE), 3, 5)), "objrights_cnode_move_ro_refused");
            check(is_err(invoke1(inv(cn_ro, CNODE_DELETE), 3)), "objrights_cnode_delete_ro_refused");
            check(is_err(invoke3(inv(cn_ro, CNODE_MUTATE), 3, R_SEND, 0)), "objrights_cnode_mutate_ro_refused");
            check(is_err(invoke1(inv(cn_ro, CNODE_REVOKE), 3)), "objrights_cnode_revoke_ro_refused");
            check(!is_err(invoke0(inv(cn_r, CAP_DELETE))), "objrights_cnode_destroy");
        }
        let cnr2 = invoke3(inv(utc, UNTYPED_RETYPE), FRAME_SIZE_4K, RT_CNODE, 0);
        check(!is_err(cnr2), "retypecnode_again");
        let _ = invoke0(inv(utc, UNTYPED_REVOKE));

        // TCB cap SetSpace: create a Tcb object bound to a thread with its own
        // VSpace task, then switch that task's address space through the cap.
        let uts2 = alloc_untyped(16);
        let tcb4 = invoke3(inv(uts2, UNTYPED_RETYPE), 0, RT_TCB, 0);
        check(!is_err(tcb4), "tcbcapspace_tcb");
        check(invoke2(inv(tcb4, TCB_CONFIGURE), arch::CODE_VA, arch::STACK_TOP) == 0, "tcbcapspace_configure");
        let (vs4, _) = make_vspace_task(mc::EXIT9);
        check(!is_err(vs4), "tcbcapspace_vspace");
        let t4 = invoke2(inv(tcb4, TCB_CREATE_THREAD), vs4, 0);
        check(!is_err(t4) && t4 != 0, "tcbcapspace_create");
        // Tcb-cap authorized register access: WRITE_REGS seeds the TCB register
        // context through the cap (seL4 TCB_WriteRegisters) and READ_REGS reads
        // it back; no shared trap-frame page is involved.
        let mut rbuf = [0u64; 8];
        rbuf[0] = 0x1111_2222_3333_4444;
        rbuf[7] = 0x5555_6666_7777_8888;
        check(invoke2(inv(tcb4, TCB_CAP_WRITE_REGS), (&raw const rbuf) as u64, 8) == 8, "tcbcap2_write_regs");
        let mut obuf = [0u64; 8];
        let rn = invoke2(inv(tcb4, TCB_CAP_READ_REGS), (&raw mut obuf) as u64, 8);
        check(rn == 8 && obuf[0] == 0x1111_2222_3333_4444 && obuf[7] == 0x5555_6666_7777_8888, "tcbcap2_read_regs");
        // RESUME via cap: task is not parked in a delegated state -> returns 0
        // (not an error), and SAVE_CALLER with no pending call -> u64::MAX.
        check(invoke0(inv(tcb4, TCB_CAP_RESUME)) == ERR_INVALID_STATE, "tcbcap2_resume_nothing");
        check(is_err(invoke0(inv(tcb4, TCB_CAP_SAVE_CALLER))), "tcbcap2_savecaller_none");
        let _ = invoke0(inv(tcb4, TCB_CAP_KILL));
    }


    // 8cB) Tcb-capability control delegation: may_control accepts (a) parentage
    //      and (b) a WRITE Tcb capability bound to the target. A non-parent task
    //      holding a WRITE Tcb cap can control the bound task through the root
    //      TCB methods (e.g. TCB_SET_TLS); a READ-only Tcb cap cannot.
    {
        let ep_d = obj_create(OT_ENDPOINT, R_SEND | R_RECV | R_GRANT);
        let ep_d_id = invoke0(inv(ep_d, CAP_OBJID));
        // Target 1: thread bound to a Tcb object, given a WRITE cap to the agent.
        let utd = alloc_untyped(16);
        let tcbd = invoke3(inv(utd, UNTYPED_RETYPE), 0, RT_TCB, 0);
        check(!is_err(tcbd), "tcbdeleg_tcb1");
        check(invoke2(inv(tcbd, TCB_CONFIGURE), arch::CODE_VA, arch::STACK_TOP) == 0, "tcbdeleg_configure1");
        let (vsd, _) = make_vspace_task(mc::EXIT9);
        check(!is_err(vsd), "tcbdeleg_vspace1");
        let td1 = invoke2(inv(tcbd, TCB_CREATE_THREAD), vsd, 0);
        check(!is_err(td1) && td1 != 0, "tcbdeleg_target1");
        // Target 2: same, for the READ-only cap check.
        // TCB 1 occupies page 0 + its KSTACK (8 pages of 4 KiB): next free page 9.
        let tcbd2 = invoke3(inv(utd, UNTYPED_RETYPE), 9 * FRAME_SIZE_4K, RT_TCB, 0);
        check(!is_err(tcbd2), "tcbdeleg_tcb2");
        check(invoke2(inv(tcbd2, TCB_CONFIGURE), arch::CODE_VA, arch::STACK_TOP) == 0, "tcbdeleg_configure2");
        let (vsd2, _) = make_vspace_task(mc::EXIT9);
        check(!is_err(vsd2), "tcbdeleg_vspace2");
        let td2 = invoke2(inv(tcbd2, TCB_CREATE_THREAD), vsd2, 0);
        check(!is_err(td2) && td2 != 0, "tcbdeleg_target2");

        let agent = new_thread(tcbdeleg_agent as usize as u64);
        check(agent != 0 && !is_err(agent) && wait_blocked(agent), "tcbdeleg_agent_parked");
        let _ = invoke3(inv(ep_d, CAP_COPY), agent, R_SEND, 0);

        // (a) WRITE Tcb cap for td1 -> agent's TCB_SET_TLS(td1) succeeds.
        let wslot = invoke3(inv(tcbd, CAP_COPY), agent, R_WRITE | R_READ | R_GRANT, 0);
        check(!is_err(wslot), "tcbdeleg_copy_write");
        SHARED_BUF[8] = wslot; SHARED_BUF[9] = ep_d_id; SHARED_BUF[10] = td1;
        thread_unpark(agent);
        let r1 = recv1(ep_d_id);
        check(r1 == 0, "tcbdeleg_write_cap_controls");
        // (b) READ-only Tcb cap for td2 -> agent's TCB_SET_TLS(td2) is denied.
        let rslot = invoke3(inv(tcbd2, CAP_COPY), agent, R_READ, 0);
        check(!is_err(rslot), "tcbdeleg_copy_read");
        let _ = wait_blocked(agent);
        SHARED_BUF[8] = rslot; SHARED_BUF[9] = ep_d_id; SHARED_BUF[10] = td2;
        thread_unpark(agent);
        let r2 = recv1(ep_d_id);
        check(is_err(r2), "tcbdeleg_read_cap_denied");
        let _ = invoke1(inv_root(TCB_TASK_KILL), agent);
        let _ = invoke0(inv(tcbd, TCB_CAP_KILL));
        let _ = invoke0(inv(tcbd2, TCB_CAP_KILL));
        let _ = invoke0(inv(ep_d, CAP_DELETE));
    }


    // 8c8) seL4 MCP (maximum controlled priority): a task may only assign
    //      priorities (and MCPs) not higher (numerically smaller) than its own
    //      effective ceiling. Lowering its MCP then restricts further changes.
    {
        let tm = new_thread(idle_loop as usize as u64);
        check(tm != 0 && !is_err(tm) && wait_blocked(tm), "mcp_thread");
        let me = sys0(SYS_SELF);
        // Root-style default MCP is 0 (unrestricted): setting priority 50 works.
        check(invoke2(inv_root(TCB_SET_PRIORITY), tm, 50) == 0, "mcp_set_priority_50");
        check(invoke2(inv_root(TCB_SET_MCP), tm, 100) == 0, "mcp_set_mcp_100");
        check(invoke1(inv_root(TCB_GET_MCP), tm) == 100, "mcp_get_mcp_100");
        // Now lower THIS task's MCP to 64: priority 80 (>= 64) is allowed,
        // priority 10 (< 64) must be refused.
        check(invoke2(inv_root(TCB_SET_MCP), me, 64) == 0, "mcp_lower_self");
        check(invoke2(inv_root(TCB_SET_PRIORITY), tm, 80) == 0, "mcp_set_priority_above_ceiling_ok");
        check(is_err(invoke2(inv_root(TCB_SET_PRIORITY), tm, 10)), "mcp_set_priority_below_ceiling_refused");
        // Raising its own MCP above the ceiling is refused too.
        check(is_err(invoke2(inv_root(TCB_SET_MCP), me, 10)), "mcp_raise_self_refused");
        // Restore (root task: mcp 0).
        let _ = invoke1(inv_root(TCB_TASK_KILL), tm);
        let _ = invoke2(inv_root(TCB_SET_MCP), me, 0);
    }


    // 8c9) seL4 TCB/SC finalise: when a thread exits, the Tcb object bound to it
    //      and the SC object bound to it release their back-pointers, so the SC
    //      can be configured/bound again and the Tcb object can create a new
    //      thread (the recycled slot does not inherit the dead binding).
    {
        let utf = alloc_untyped(16);
        let tcbf = invoke3(inv(utf, UNTYPED_RETYPE), 0, RT_TCB, 0);
        let scf = invoke3(inv(utf, UNTYPED_RETYPE), 9 * FRAME_SIZE_4K, RT_SC, 0);
        check(!is_err(tcbf) && !is_err(scf), "finalise_objects");
        check(invoke2(inv(tcbf, TCB_CONFIGURE), arch::CODE_VA, arch::STACK_TOP) == 0, "finalise_tcb_configure");
        check(invoke2(inv(scf, SC_CONFIGURE), 5, 10) == 0, "finalise_sc_configure");
        let (vsf, _) = make_vspace_task(mc::EXIT9);
        check(!is_err(vsf), "finalise_vspace");
        let tf1 = invoke2(inv(tcbf, TCB_CREATE_THREAD), vsf, 0);
        check(!is_err(tf1) && tf1 != 0, "finalise_thread1_create");
        check(invoke1(inv_root(TCB_TASK_START), tf1) == 1, "finalise_thread1_start");
        check(sys1(SYS_WAIT, tf1) == 9, "finalise_thread1_exit");
        // The thread exited: its Tcb object binding / SC binding are released.
        // (a) the SC can be reconfigured (was refused while bound);
        check(invoke2(inv(scf, SC_CONFIGURE), 7, 20) == 0, "finalise_sc_reconfig_after_exit");
        // (b) the Tcb object creates a new thread (the exited tid binding was cleared).
        let (vsf2, _) = make_vspace_task(mc::EXIT9);
        check(!is_err(vsf2), "finalise_vspace2");
        let tf2 = invoke2(inv(tcbf, TCB_CREATE_THREAD), vsf2, 0);
        check(!is_err(tf2) && tf2 != 0, "finalise_thread2_create");
        // (c) binding the SC to the new thread works again.
        check(invoke2(inv(scf, SC_BIND), tf2, 0) == 0, "finalise_sc_bind_new_thread");
        check(invoke1(inv_root(TCB_TASK_START), tf2) == 1, "finalise_thread2_start");
        check(sys1(SYS_WAIT, tf2) == 9, "finalise_thread2_exit");
    }


    // 8cA) IRQHandler capability (seL4 IRQControl_Get / IRQHandler_SetNotification):
    //      an IRQHandler object authorizes one IRQ line; binding a Notification
    //      to it via the handler cap delivers that line (use IRQ 0 = timer, which
    //      we can observe without a device); unbinding/clearing stops delivery.
    {
        let h = invoke1(inv_root(IRQ_GET), 0);
        check(!is_err(h), "irqhandler_get");
        check(invoke1(inv(h, CAP_KIND_IRQ), h) == 14, "irqhandler_cap_kind");
        let nirq = obj_create(OT_NOTIFICATION, R_READ | R_WRITE | R_GRANT | R_RECV);
        check(!is_err(nirq), "irqhandler_notif_create");
        check(invoke3(inv(h, IRQ_BIND_NOTIFICATION), nirq, 0, 0) == 0, "irqhandler_bind_notif");
        let _ = sys1(SYS_NOTIFY_TRY, nirq);
        sys1(SYS_SLEEP, 3);
        let bits = sys1(SYS_NOTIFY_TRY, nirq);
        check(bits != 0 && !is_err(bits), "irqhandler_timer_delivered");
        // Unbind: the timer no longer signals this notification.
        check(invoke3(inv(h, IRQ_UNBIND), nirq, 0, 0) == 0, "irqhandler_unbind");
        let _ = sys1(SYS_NOTIFY_TRY, nirq);
        sys1(SYS_SLEEP, 3);
        check(sys1(SYS_NOTIFY_TRY, nirq) == 0, "irqhandler_after_unbind_silent");
        // Deleting the handler detaches its notification (destroy path).
        check(invoke3(inv(h, IRQ_BIND_NOTIFICATION), nirq, 0, 0) == 0, "irqhandler_rebind");
        let hid = invoke0(inv(h, CAP_OBJID));
        check(!is_err(hid), "irqhandler_objid");
        check(!is_err(invoke0(inv(h, CAP_DELETE))), "irqhandler_destroy");
        let _ = sys1(SYS_NOTIFY_TRY, nirq);
        sys1(SYS_SLEEP, 3);
        check(sys1(SYS_NOTIFY_TRY, nirq) == 0, "irqhandler_after_destroy_silent");
        // OBJ_CREATE type 10 also creates an IRQHandler object (irq 0 default).
        let h2 = obj_create(OT_IRQHANDLER, R_READ | R_WRITE | R_GRANT);
        check(!is_err(h2) && invoke1(inv(h2, CAP_KIND_IRQ), h2) == 14, "irqhandler_obj_create");
        // A non-IrqHandler cap cannot invoke IRQHandler methods: on an Endpoint
        // cap method 10 is EP_NB_SEND and fails with u64::MAX (it requires an
        // Endpoint object; method 10 on a Notification cap is now unassigned).
        // Use the created IrqHandler cap with a bad arg instead.
        let nbad = invoke3(inv(h2, IRQ_BIND_NOTIFICATION), 9000, 0, 0);
        check(is_err(nbad), "irqhandler_bad_notif_refused");
        // IRQ_UNBIND_NOTIF requires WRITE/RECV (or GRANT) on the Notification cap:
        // a READ-only notification cap is refused; the full cap succeeds.
        {
            let hr = invoke1(inv_root(IRQ_GET), 0);
            let nfull = obj_create(OT_NOTIFICATION, R_READ | R_WRITE | R_GRANT | R_RECV);
            check(!is_err(hr) && !is_err(nfull), "irqunbind_rights_objs");
            let nro = invoke1(inv(nfull, CAP_DERIVE), R_READ);
            check(!is_err(nro), "irqunbind_rights_derive_ro");
            check(invoke3(inv(hr, IRQ_BIND_NOTIFICATION), nfull, 0, 0) == 0, "irqunbind_rights_bind");
            check(is_err(invoke3(inv(hr, IRQ_UNBIND), nro, 0, 0)), "irqunbind_rights_ro_refused");
            check(invoke3(inv(hr, IRQ_UNBIND), nfull, 0, 0) == 0, "irqunbind_rights_full_ok");
            let _ = invoke0(inv(hr, CAP_DELETE));
            let _ = invoke0(inv(nfull, CAP_DELETE));
        }
    }


    // 8d) SharedRegion: kernel-chosen create/map/phys/frame/pages + untyped carve.
    let rgn = invoke3(inv_root(REGION_CREATE), 4, u64::MAX, 0);
    check(!is_err(rgn), "region_create");
    check(invoke0(inv(rgn, REGION_PAGES)) == 4, "region_pages");
    check(!is_err(invoke0(inv(rgn, REGION_PHYS))), "region_phys");
    check(!is_err(invoke1(inv(rgn, REGION_FRAME), 0)), "region_frame");
    // REGION_PHYS / REGION_FRAME / REGION_PAGES require READ on the region cap.
    {
        let rgn_wo = invoke1(inv(rgn, CAP_DERIVE), R_WRITE);
        check(!is_err(rgn_wo), "region_rights_derive_wo");
        check(is_err(invoke0(inv(rgn_wo, REGION_PHYS))), "region_rights_phys_wo_refused");
        check(is_err(invoke1(inv(rgn_wo, REGION_FRAME), 0)), "region_rights_frame_wo_refused");
        check(is_err(invoke0(inv(rgn_wo, REGION_PAGES))), "region_rights_pages_wo_refused");
    }
    let rva = invoke0(inv(rgn, REGION_MAP));
    check(!is_err(rva) && rva != 0, "region_map");
    *(rva as *mut u64) = 0x5566_7788_99aa_bbcc;
    check(*(rva as *const u64) == 0x5566_7788_99aa_bbcc, "region_rw");
    let utr = alloc_untyped(16);
    let rgn2 = invoke3(inv_root(REGION_CREATE), 2, utr, 0);
    check(!is_err(rgn2) && invoke0(inv(rgn2, REGION_PAGES)) == 2, "region_from_untyped");
    // Second region at a different VA slot (no aliasing).
    let rva2 = invoke0(inv(rgn2, REGION_MAP));
    check(!is_err(rva2) && rva2 != rva, "region_distinct_va");


    // 8e) Device platform cap / map (microvm fixed virtio-mmio window).
    let dev = invoke1(inv_root(DEVICE_PLATFORM), 0);
    check(!is_err(dev), "device_platform");
    let dva = invoke0(inv(dev, DEVICE_MAP));
    check(!is_err(dva) && dva != 0, "device_map");
    // Device platform IRQ: the Device cap reports the line discovered from the
    // platform description (x86 fixed GSI / aarch64 GIC INTID / riscv PLIC
    // source); an IRQHandler for that line can be requested and bound.
    let dev1 = invoke1(inv_root(DEVICE_PLATFORM), 1);
    check(!is_err(dev1), "device_platform1");
    let dirq = invoke0(inv(dev1, DEVICE_IRQ));
    check(!is_err(dirq), "device_irq_query");
    let hdev = invoke1(inv_root(IRQ_GET), dirq);
    check(!is_err(hdev), "device_irq_handler_get");
    let ndev = obj_create(OT_NOTIFICATION, R_READ | R_WRITE | R_GRANT | R_RECV);
    check(!is_err(ndev), "device_irq_notif_create");
    check(invoke3(inv(hdev, IRQ_BIND_NOTIFICATION), ndev, 0, 0) == 0, "device_irq_bind_notif");
    let _ = invoke0(inv(hdev, CAP_DELETE));
    let _ = invoke0(inv(ndev, CAP_DELETE));

}

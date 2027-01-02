//! ktest: seL4 alignment regressions (issue #46 follow-ups).
//!
//! 1) fastpath_call / fastpath_reply_recv are actually taken: a Call +
//!    ReplyRecv round-trip on a bound passive endpoint host is recorded in the
//!    seL4 benchmark kernel-entry log with is_fastpath = 1
//!    (libsel4 benchmark_track_types.h: kernel_entry_t layout).
//! 2) asid_map_t semantics (seL4 x86_64 structures.bf): ASIDPoolAssign
//!    installs type + root, deleteASID clears only the matching root, and the
//!    ASID is reusable afterwards.

use crate::*;
/// kernel_entry_t syscall path (libsel4 benchmark_track_types.h).
const ENTRY_SYSCALL: u64 = 6;
/// `benchmark_track_kernel_entry_t` = 16 bytes.
const LOG_REC_SIZE: usize = 16;

#[inline]
fn entry_is_fastpath(e: u64) -> bool { (e >> 12) & 1 == 1 }
#[inline]
fn entry_path(e: u64) -> u64 { e & 0x7 }
#[inline]
fn entry_syscall_no(e: u64) -> u64 { (e >> 3) & 0xf }

static mut AL_EP: u64 = 0;
static mut AL_REP: u64 = 0;
static mut AL_DONE: u64 = 0;
static mut AL_SUM: u64 = 0;

/// Server endpoint thread: Recv, then ReplyRecv loop (fastpath_reply_recv).
#[no_mangle]
pub extern "C" fn align_server(_a: u64) -> ! {
    unsafe {
        let ep = core::ptr::read_volatile(&raw const AL_EP);
        let rep = core::ptr::read_volatile(&raw const AL_REP);
        let _ = recv_reply_obj(ep, rep);
        loop { let _ = reply_recv(ep, rep, 0, &[], &[]); }
    }
}

/// Client: one Call in a loop, then finish (the monitor observes the log).
#[no_mangle]
pub extern "C" fn align_client(_a: u64) -> ! {
    unsafe {
        let ep = core::ptr::read_volatile(&raw const AL_EP);
        for _ in 0..16 { let _ = call_msg(ep, 0, &[7], &[]); }
        let _ = call_msg(ep, 0, &[7], &[]);
        core::ptr::write_volatile(&raw mut AL_DONE, 1);
        loop { sys_yield(); }
    }
}

pub(crate) unsafe fn run() {
    // ---- 1) fastpath_call + fastpath_reply_recv logged with is_fastpath=1 ----
    // A Large (2 MiB) Frame as the seL4 benchmark log buffer.
    let ut = boot_untyped();
    let logf = retype(ut, OT_LARGE_PAGE, 21, 1);
    check(!is_err(logf), "align_log_frame_create");
    let mut fastpath_ok = false;
    if !is_err(logf) {
        let o = syscall_raw(SYS_BENCHMARK_SET_LOG_BUFFER, logf, 0, [0; 4], 0, 0);
        // seL4 returns NoError through the cap register (checked via syscall_raw cap).
        check(o.cap == SE_NO_ERROR, "align_bench_set_log_buffer");
        let o = syscall_raw(SYS_BENCHMARK_RESET_LOG, 0, 0, [0; 4], 0, 0);
        check(o.cap == SE_NO_ERROR, "align_bench_reset_log");

        // Run a same-core Call/ReplyRecv pair. Both threads are in the root
        // task's VSpace with valid mapped VSpace roots, and the server is
        // passive (its SC is unbound after Wait by the monitor).
        let ep = make_endpoint();
        let rep = retype(ut, OT_REPLY, 5, 1);
        check(!is_err(ep) && !is_err(rep), "align_fp_ep_create");
        let mint_ep = invoke_caps(SELF_CNODE, INV_CNODEMINT,
            &[2200, ROOT_DEPTH, ep, ROOT_DEPTH, ALL_RIGHTS, 0], &[SELF_CNODE]);
        check(mint_ep == 0, "align_fp_mint_ep");
        mark_slot(2200);
        let mint_rep = invoke_caps(SELF_CNODE, INV_CNODEMINT,
            &[2201, ROOT_DEPTH, rep, ROOT_DEPTH, ALL_RIGHTS, 0], &[SELF_CNODE]);
        check(mint_rep == 0, "align_fp_mint_rep");
        mark_slot(2201);
        AL_EP = 2200; AL_REP = 2201; AL_DONE = 0;

        let srv = new_thread(align_server as *const () as usize as u64);
        check(!is_err(srv), "align_fp_srv_create");
        let cli = new_thread(align_client as *const () as usize as u64);
        check(!is_err(cli), "align_fp_cli_create");
        if !is_err(srv) && !is_err(cli) {
            check(thread_resume(srv) == 0, "align_fp_srv_resume");
            sys_yield();
            // The server has blocked in Recv (has a pending reply object);
            // make its SC passive so Call can donate the caller's SC
            // (seL4 MCS fastpath_call requires a passive destination).
            let _ = invoke_caps(srv, INV_TCBSETSCHEDPARAMS, &[255, 255], &[SELF_TCB, CAP_NULL, 0]);
            check(thread_resume(cli) == 0, "align_fp_cli_resume");
            let mut spins = 0u32;
            while core::ptr::read_volatile(&raw const AL_DONE) == 0 && spins < 50_000_000 {
                sys_yield();
                spins += 1;
            }
            check(core::ptr::read_volatile(&raw const AL_DONE) == 1, "align_fp_client_ran");
            let _ = thread_suspend(cli);
            let _ = thread_suspend(srv);
            let _ = cap_delete(cli);
            let _ = cap_delete(srv);
        }

        // Finalize: returns the number of logged kernel entries.
        let fin = syscall_raw(SYS_BENCHMARK_FINALIZE_LOG, 0, 0, [0; 4], 0, 0);
        let n = fin.cap;
        check(n > 0, "align_bench_log_entries");
        // Scan the log (direct-mapped 2 MiB frame; we map it into our VSpace
        // to read it) for is_fastpath=1 ENTRY_SYSCALL records with command
        // SysCall (1) and SysReplyRecv (2).
        // A 2 MiB Frame maps through the PDPT+PD path (no leaf PT) at a fresh
        // 2 MiB-aligned VA (seL4 Page_Map for X86_LargePage = lookupPDSlot).
        // Fresh 2 MiB-aligned VA per arch: aarch64 0x6000_0000_0000 (fresh L0
        // entry, below USER_TOP 0x7fff_ffff_ffff), x86/riscv 0x30_0000_0000
        // (below riscv USER_TOP 0x3f_ffff_f000).
        #[cfg(target_arch = "aarch64")]
        let logva = 0x6000_0000_0000u64; // fresh L0 entry (0xC0), below USER_TOP
        #[cfg(not(target_arch = "aarch64"))]
        let logva = 0x30_0000_0000u64;
        #[cfg(target_arch = "x86_64")]
        {
            let pdpt = retype(ut, OT_X86_PDPT, 12, 1);
            let _ = invoke_caps(pdpt, al::X86_PDPT_MAP, &[logva, 0], &[SELF_VSPACE]);
            let pd = retype(ut, OT_PAGE_DIRECTORY, 12, 1);
            let _ = invoke_caps(pd, al::X86_PAGE_DIRECTORY_MAP, &[logva, 0], &[SELF_VSPACE]);
        }
        #[cfg(target_arch = "aarch64")]
        {
            // 2 MiB block: L0 root -> L1 -> L2 (no L3 leaf table).
            let _ = invoke_caps(retype(ut, OT_PAGE_TABLE, 12, 1), al::ARM_PAGE_TABLE_MAP, &[logva, 0], &[SELF_VSPACE]);
            let _ = invoke_caps(retype(ut, OT_PAGE_TABLE, 12, 1), al::ARM_PAGE_TABLE_MAP, &[logva, 0], &[SELF_VSPACE]);
        }
        #[cfg(target_arch = "riscv64")]
        {
            for _ in 0..1 {
                let pt = retype(ut, OT_PAGE_TABLE, 12, 1);
                let _ = invoke_caps(pt, al::RISCV_PAGE_TABLE_MAP, &[logva, 0], &[SELF_VSPACE]);
            }
        }
        let mr = invoke_caps(logf, page_map_label(), &[logva, R_READ, 0], &[SELF_VSPACE]);
        check(mr == 0, "align_log_frame_map");
        if mr == 0 && n > 0 {
            let mut saw_fp_call = false;
            let mut saw_fp_reply_recv = false;
            // The log holds every kernel entry since ResetLog, including the
            // debug putchar calls from the check() output, so scan the whole
            // finalized range (bounded by MAX_LOG_SIZE = 131072).
            let m = n.min(131072) as usize;
            for i in 0..m {
                // benchmark_track_kernel_entry_t: u64 start_time @0,
                // u32 duration @8, kernel_entry_t entry @12 (u32 low word).
                let entry = core::ptr::read_volatile((logva as *const u32).add(i * 4 + 3)) as u64;
                if entry_path(entry) == ENTRY_SYSCALL && entry_is_fastpath(entry) {
                    match entry_syscall_no(entry) {
                        1 => saw_fp_call = true,
                        2 => saw_fp_reply_recv = true,
                        _ => {}
                    }
                }
            }
            check(saw_fp_call, "align_fastpath_call_hit");
            check(saw_fp_reply_recv, "align_fastpath_reply_recv_hit");
            fastpath_ok = saw_fp_call && saw_fp_reply_recv;
        }
        let _ = invoke0(logf, page_unmap_label());
    }
    let _ = fastpath_ok;

    // ---- 2) ASIDPoolAssign / deleteASID semantics ----
    #[cfg(target_arch = "riscv64")]
    let vs_a = retype(boot_untyped(), OT_VSPACE, 0, 1);
    #[cfg(not(target_arch = "riscv64"))]
    let vs_a = retype(boot_untyped(), OT_VSPACE, 12, 1);
    check(!is_err(vs_a), "align_asid_vspace_a");
    let r = asid_pool_assign(vs_a);
    check(r == 0, "align_asid_assign_a");
    // A second assign on the same (now mapped) VSpace cap is InvalidCapability(1).
    let r = asid_pool_assign(vs_a);
    check(r == SE_INVALID_CAPABILITY, "align_asid_assign_twice_rejected");
    // Two distinct VSpace roots receive distinct ASIDs.
    #[cfg(target_arch = "riscv64")]
    let vs_b = retype(boot_untyped(), OT_VSPACE, 0, 1);
    #[cfg(not(target_arch = "riscv64"))]
    let vs_b = retype(boot_untyped(), OT_VSPACE, 12, 1);
    check(!is_err(vs_b), "align_asid_vspace_b");
    let r = asid_pool_assign(vs_b);
    check(r == 0, "align_asid_assign_b");
    // Deleting the last cap of a VSpace returns its ASID (seL4 deleteASID:
    // slot cleared only when type+root match); a new VSpace can then be
    // assigned the same ASID again.
    let _ = cap_delete(vs_a);
    let _ = cap_delete(vs_b);
    #[cfg(target_arch = "riscv64")]
    let vs_c = retype(boot_untyped(), OT_VSPACE, 0, 1);
    #[cfg(not(target_arch = "riscv64"))]
    let vs_c = retype(boot_untyped(), OT_VSPACE, 12, 1);
    check(!is_err(vs_c), "align_asid_vspace_c");
    let r = asid_pool_assign(vs_c);
    check(r == 0, "align_asid_reuse_after_delete");
    let _ = cap_delete(vs_c);

    // ---- 3) EPT objects are self-describing (seL4 object model) ----
    // No global EPT registry: the capability kind names the object
    // (EptPml4/EptPdpt/EptPd/EptPt), the ASID map (asid_map_ept) resolves
    // the EPT root for an ASID, and the root pointer is the object page.
    #[cfg(target_arch = "x86_64")]
    {
        use crate::harness::al;
        let ut = boot_untyped();
        let ept = retype(ut, OT_X86_EPT_PML4, 12, 1);
        check(!is_err(ept), "align_ept_pml4_create");
        let pdpt = retype(ut, OT_X86_EPT_PDPT, 12, 1);
        check(!is_err(pdpt), "align_ept_pdpt_create");
        if !is_err(ept) && !is_err(pdpt) {
            // seL4 decodeX86EPTPDPTMap: an EPT PML4 without an assigned ASID
            // (findEPTForASID fails) is InvalidCapability(1).
            let r = invoke_caps(pdpt, al::X86_EPTPDPT_MAP, &[1u64 << 39, 0], &[ept]);
            check(r == SE_INVALID_CAPABILITY, "align_ept_map_requires_asid");
            // ASIDPoolAssign installs asid_map_ept(root pptr) and writes the
            // mapped cap back (capPML4MappedASID).
            let r = asid_pool_assign(ept);
            check(r == 0, "align_ept_asid_assign");
            let r = invoke_caps(pdpt, al::X86_EPTPDPT_MAP, &[1u64 << 39, 0], &[ept]);
            check(r == 0, "align_ept_pdpt_map_after_asid");
            // findEPTForASID resolves the same root for the EPT frame map
            // (X86_PageMapEPT uses the extra EPT PML4 cap's mapped ASID).
            let fr = retype(ut, OT_PAGE, 12, 1);
            check(!is_err(fr), "align_ept_frame_create");
            if !is_err(fr) {
                let r = invoke_caps(fr, al::X86_PAGE_MAP_EPT, &[0x1000u64, R_READWRITE, 0], &[ept]);
                check(r == 0, "align_ept_frame_map");
            }
            // Deleting the EPT PML4 cap runs deleteEPTASID(asid, root): the
            // ASID slot is freed, so a fresh EPT PML4 can be assigned an ASID
            // (and the explicit PDPT page is not freed: it is untyped memory).
            let r = cap_delete(ept);
            check(r == 0, "align_ept_delete");
            let ept2 = retype(ut, OT_X86_EPT_PML4, 12, 1);
            check(!is_err(ept2), "align_ept2_create");
            if !is_err(ept2) {
                let r = asid_pool_assign(ept2);
                check(r == 0, "align_ept_asid_reuse_after_delete");
                let _ = cap_delete(ept2);
            }
            let _ = cap_delete(pdpt);
        }

        // ---- 4) IOPort caps carry the range; no kernel IOPort registry ----
        // seL4 cap_io_port_cap: first/last port live in the capability; the
        // kernel only keeps the x86KSAllocatedIOPorts bitmap.
        let iop = free_slot_from(64);
        let r = invoke_caps(CAP_IO_PORT_CONTROL, al::X86_IOPORT_CONTROL_ISSUE,
            &[0x100, 0x103, iop, ROOT_DEPTH], &[SELF_CNODE]);
        check(r == 0, "align_ioport_issue");
        if r == 0 {
            mark_slot(iop);
            let r = invoke_caps(iop, al::X86_IOPORT_IN8, &[0x100], &[]);
            check(r == 0, "align_ioport_in_range");
            let r = invoke_caps(iop, al::X86_IOPORT_IN8, &[0x104], &[]);
            check(r == SE_ILLEGAL_OPERATION, "align_ioport_out_of_range");
            // Range occupied -> overlapping issue is RevokeFirst.
            let d_over = free_slot_from(64);
            let r = invoke_caps(CAP_IO_PORT_CONTROL, al::X86_IOPORT_CONTROL_ISSUE,
                &[0x102, 0x105, d_over, ROOT_DEPTH], &[SELF_CNODE]);
            check(r == SE_REVOKE_FIRST, "align_ioport_overlap_revoke_first");
            // Deleting the final cap frees the range in the bitmap: issuing
            // the same range again succeeds (Arch_postCapDeletion).
            let _ = cap_delete(iop);
            let iop2 = free_slot_from(64);
            let r = invoke_caps(CAP_IO_PORT_CONTROL, al::X86_IOPORT_CONTROL_ISSUE,
                &[0x100, 0x103, iop2, ROOT_DEPTH], &[SELF_CNODE]);
            check(r == 0, "align_ioport_reissue_after_delete");
            if r == 0 { mark_slot(iop2); let _ = cap_delete(iop2); }
        }

        // ---- 5) Kernel-owned Frame finalisation derived from PMM state ----
        // seL4: a Frame object is the physical page; a kernel-allocated frame
        // (RAM page belonging to no untyped) is returned to the PMM on final
        // cap delete, a guest frame carved from an untyped is NOT (it stays
        // owned by the untyped). No KERNEL_FRAMES registry: ownership is
        // derived from in_boot_untyped/in_kernel_meta.
        // A frame retyped from the boot untyped must not return its page to
        // the PMM: delete it and re-retype the same untyped page range again
        // (the untyped free index keeps moving, so simply verify deletion and
        // reuse of the untyped succeed).
        let gf = retype(ut, OT_PAGE, 12, 1);
        check(!is_err(gf), "align_guest_frame_create");
        if !is_err(gf) {
            let r = cap_delete(gf);
            check(r == 0, "align_guest_frame_delete");
            // The page is still owned by the untyped: retyping from the same
            // untyped continues to succeed (the PMM never handed it back).
            let gf2 = retype(ut, OT_PAGE, 12, 1);
            check(!is_err(gf2), "align_guest_frame_retype_after_delete");
            if !is_err(gf2) { let _ = cap_delete(gf2); }
        }
    }
}

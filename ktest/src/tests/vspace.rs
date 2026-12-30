//! ktest: VSpace / Frame mapping (seL4 Page_Map / Page_Unmap / GetAddress).

use crate::*;
use crate::harness::arch;

pub(crate) unsafe fn run() {
    // 1) Frame GetAddress returns its physical address.
    let f = make_frame();
    check(!is_err(f), "vspace_frame_create");
    let r = invoke0(f, page_getaddr_label());
    let _ = r;
    let paddr = cur_mr(0);
    check(paddr != 0 && (paddr & 0xfff) == 0, "vspace_frame_getaddress");

    // 2) Map the frame into our own VSpace at a fresh VA, write and read back.
    let va = arch::TEST_VA;
    let r = map_frame(SELF_VSPACE, f, va, R_READWRITE, 0);
    check(r == 0, "vspace_frame_map");
    let p = va as *mut u64;
    core::ptr::write_volatile(p, 0xDEAD_BEEF_1234_5678);
    check(core::ptr::read_volatile(p) == 0xDEAD_BEEF_1234_5678, "vspace_map_rw");

    // seL4: re-mapping the same frame at the same VA replaces the mapping
    // (allows permission change); mapping the same frame at a different VA
    // fails because the frame cap is already mapped.
    let r = map_frame(SELF_VSPACE, f, va, R_READ, 0);
    check(r == 0, "vspace_map_same_va_remap");
    let r = map_frame(SELF_VSPACE, f, va, R_READWRITE, 0);
    check(r == 0, "vspace_map_same_va_restore");
    // seL4 X86Frame: same VSpace, different VA -> InvalidArgument(0).
    let r = map_frame(SELF_VSPACE, f, arch::DATA_VA, R_READWRITE, 0);
    check(r == SE_INVALID_ARGUMENT, "vspace_map_other_va_rejected");
    // Different VSpace -> InvalidCapability(1).
    let vs_other = make_vspace();
    check(!is_err(vs_other), "vspace_other_create_for_remap");
    let r = map_frame(vs_other, f, va, R_READWRITE, 0);
    check(r == SE_INVALID_CAPABILITY, "vspace_map_other_vspace_rejected");

    // seL4 USER_TOP boundary: vaddr > USER_TOP or vaddr+size > USER_TOP is
    // rejected with InvalidArgument(0) (user_top: x86 0x7ffffffff000,
    // aarch64 0x7fffffffffff, riscv64 0x3ffffff000).
    #[cfg(target_arch = "x86_64")]
    const USER_TOP: u64 = 0x0000_7fff_ffff_f000;
    #[cfg(target_arch = "aarch64")]
    const USER_TOP: u64 = 0x0000_7fff_ffff_ffff;
    #[cfg(target_arch = "riscv64")]
    const USER_TOP: u64 = 0x0000_003f_ffff_f000;
    let r = map_frame(SELF_VSPACE, f, USER_TOP, R_READWRITE, 0);
    check(r == SE_INVALID_ARGUMENT, "vspace_map_above_user_top_rejected");
    // The page ending exactly at USER_TOP is the last valid page (allowed by
    // the range check; may fail on alignment/occupancy, but not InvalidArgument).
    let last_va = if cfg!(target_arch = "aarch64") { (USER_TOP & !0xfff) - 0x1000 } else { USER_TOP - 0x1000 };
    let f_last = make_frame();
    check(!is_err(f_last), "vspace_last_frame_create");
    let r = map_frame(SELF_VSPACE, f_last, last_va, R_READWRITE, 0);
    check(r == 0 || r == SE_DELETE_FIRST || r == SE_FAILED_LOOKUP || r == SE_ALIGNMENT_ERROR, "vspace_map_last_page_allowed");
    if r == 0 { let _ = invoke0(f_last, page_unmap_label()); }

    // 3) Unmap; the VA now faults (we just verify the unmap succeeds).
    let r = invoke0(f, page_unmap_label());
    check(r == 0, "vspace_frame_unmap");
    let r = map_frame(SELF_VSPACE, f, va, R_READWRITE, 0);
    check(r == 0, "vspace_frame_remap");
    let r = invoke0(f, page_unmap_label());
    check(r == 0, "vspace_frame_unmap2");

    // 4) Mapping into a fresh VSpace (a separate VSpace object).
    let vs = make_vspace();
    check(!is_err(vs), "vspace_create");
    let f2 = make_frame();
    check(!is_err(f2), "vspace_frame2_create");
    let r = map_frame(vs, f2, arch::DATA_VA, R_READWRITE, 0);
    check(r == 0, "vspace_other_map");

    // 4b) seL4 Page_Map requires the leaf PageTable path to exist: with no
    // intermediate tables a Page_Map returns FailedLookup (MR0=0 wasSource,
    // MR1=LUF_MISSING_CAPABILITY+1, MR2=bitsLeft); after explicit
    // PageTableMap of the path the same Page_Map succeeds.
    {
        let vs_nt = make_vspace();
        check(!is_err(vs_nt), "vspace_notable_create");
        let f_nt = make_frame();
        check(!is_err(f_nt), "vspace_notable_frame");
        let va_nt = arch::DATA_VA + 0x8000_0000;
        let r = invoke_caps(f_nt, page_map_label(), &[va_nt, R_READWRITE, 0], &[vs_nt]);
        check(r == SE_FAILED_LOOKUP, "vspace_map_missing_table_failed_lookup");
        check(cur_mr(0) == 0 && cur_mr(1) == 3, "vspace_map_missing_table_mr");
        check(cur_mr(2) >= 12, "vspace_map_missing_table_bitsleft");
        ensure_leaf_tables(vs_nt, va_nt);
        let r = invoke_caps(f_nt, page_map_label(), &[va_nt, R_READWRITE, 0], &[vs_nt]);
        check(r == 0, "vspace_map_after_explicit_pagetable");
        let _ = invoke0(f_nt, page_unmap_label());
    }

    // 5) Map a page table into a VSpace.
    let pt = make_pagetable();
    check(!is_err(pt), "vspace_pagetable_create");
    let r = invoke_caps(pt, pt_map_label(), &[arch::CODE_VA, 0], &[SELF_VSPACE]);
    let _ = r;
    // seL4 lookupPDSlot/lookupPDPTSlot: mapping a level-3 table requires the
    // parent PD/PDPT to exist, else FailedLookup; an occupied entry is
    // DeleteFirst.
    check(r == 0 || r == SE_DELETE_FIRST || r == SE_ILLEGAL_OPERATION || r == SE_FAILED_LOOKUP,
          "vspace_pagetable_map_status");

    // 5b) Device untyped (seL4 device memory): BootInfo lists isDevice=1
    // untypeds covering the platform MMIO windows; only Frames may be retyped
    // from one, and Page_Map maps the device Frame with device attributes.
    let ustart = bi(BI_UNTYPED);
    let uend = bi(BI_UNTYPED + 1);
    let mut dev_slot = 0u64;
    let mut dev_bits = 0u64;
    for i in 0..(uend - ustart).min(50) as usize {
        let d = *((arch::STARTUP_VA as *const u64).add(BI_UNTYPED_LIST + i * 2 + 1));
        // Pick a 4 KiB page-granular device untyped: the low RAM gap (BIOS
        // area 0xf0000, bits 16) and the ACPI table block are larger device
        // untypeds now listed before the page-granular MMIO windows, so the
        // first isDevice entry is no longer guaranteed to be 4 KiB.
        if (d >> 8) & 1 == 1 && (d & 0xff) == 12 { dev_slot = ustart + i as u64; dev_bits = d & 0xff; break; }
    }
    check(dev_slot != 0 && dev_bits == 12, "vspace_device_untyped_present");
    if dev_slot != 0 {
        // Non-frame retype from a device untyped must fail.
        let ep_bad = retype(dev_slot, OT_ENDPOINT, 4, 1);
        check(is_err(ep_bad), "vspace_device_retype_nonframe_rejected");
        // Frame retype + Page_Map at a fresh user VA.
        let df = retype(dev_slot, OT_PAGE, 12, 1);
        check(!is_err(df), "vspace_device_frame_create");
        let dva = arch::FRESH_HUGE_VA + 0x10_0000;
        let r = map_frame(SELF_VSPACE, df, dva, R_READWRITE, 0);
        check(r == 0, "vspace_device_frame_map");
        let r = invoke0(df, page_unmap_label());
        check(r == 0, "vspace_device_frame_unmap");
        let r = map_frame(SELF_VSPACE, df, dva, R_READ, 0);
        check(r == 0 || r == SE_DELETE_FIRST, "vspace_device_frame_ro_map");
    }

    // 5c) x86_64 seL4 X86PDPTMap/Unmap (39/40) and X86PageDirectoryMap/Unmap
    //     (41/42): map a fresh PDPT/PD page-table object into the root VSpace
    //     at a naturally aligned fresh region, verify the cap is written back
    //     (map-twice -> InvalidCapability(0)), unmap detaches, and wrong-level
    //     labels are IllegalOperation.
    #[cfg(target_arch = "x86_64")]
    {
        let ut = boot_untyped();
        // Fresh PDPT region: 512 GiB-aligned, unused by the root task.
        let pdpt_va = 0x4000_0000_0000u64; // 4 TiB: 512 GiB-aligned, unused by earlier tests
        let pdpt = retype(ut, OT_X86_PDPT, 12, 1);
        check(!is_err(pdpt), "vspace_pdpt_retype");
        if !is_err(pdpt) {
            // Wrong-level invocation: PDPT cap with PageTable label -> IllegalOperation.
            let r = invoke_caps(pdpt, pt_map_label(), &[pdpt_va, 0], &[SELF_VSPACE]);
            check(r == SE_ILLEGAL_OPERATION, "vspace_pdpt_wrong_label_illegal");
            // seL4 mask vaddr down to the PDPT span: a misaligned address maps
            // at the rounded-down 512 GiB boundary (no AlignmentError).
            let r = invoke_caps(pdpt, al::X86_PDPT_MAP, &[pdpt_va + 0x1000, 0], &[SELF_VSPACE]);
            check(r == 0, "vspace_pdpt_map_unaligned");
            let r = invoke_caps(pdpt, al::X86_PDPT_MAP, &[pdpt_va, 0], &[SELF_VSPACE]);
            check(r == SE_INVALID_CAPABILITY || r == SE_DELETE_FIRST, "vspace_pdpt_map_twice_after_unaligned");
            let r = invoke_caps(pdpt, al::X86_PDPT_MAP, &[pdpt_va + (1u64 << 39), 0], &[SELF_VSPACE]);
            check(r == SE_INVALID_CAPABILITY, "vspace_pdpt_map_twice_rejected");
            // Map a PD under the PDPT at index 0 (1 GiB-aligned).
            let pd_va = pdpt_va;
            let pd = retype(ut, OT_PAGE_DIRECTORY, 12, 1);
            check(!is_err(pd), "vspace_pd_retype");
            if !is_err(pd) {
                let r = invoke_caps(pd, pt_map_label(), &[pd_va, 0], &[SELF_VSPACE]);
                check(r == SE_ILLEGAL_OPERATION, "vspace_pd_wrong_label_illegal");
                let r = invoke_caps(pd, al::X86_PAGE_DIRECTORY_MAP, &[pd_va, 0], &[SELF_VSPACE]);
                check(r == 0, "vspace_pd_map");
                let r = invoke_caps(pd, al::X86_PAGE_DIRECTORY_MAP, &[pd_va + (1u64 << 30), 0], &[SELF_VSPACE]);
                check(r == SE_INVALID_CAPABILITY || r == SE_DELETE_FIRST, "vspace_pd_map_twice_rejected");
                let r = invoke_caps(pd, al::X86_PAGE_DIRECTORY_UNMAP, &[], &[]);
                check(r == 0, "vspace_pd_unmap");
                let r = invoke_caps(pd, al::X86_PAGE_DIRECTORY_UNMAP, &[], &[]);
                check(r == 0, "vspace_pd_unmap_unmapped_noop");
            }
            let r = invoke_caps(pdpt, al::X86_PDPT_UNMAP, &[], &[]);
            check(r == 0, "vspace_pdpt_unmap");
            // After unmap the hook is gone: a fresh PDPT can be mapped there.
            let pdpt2 = retype(ut, OT_X86_PDPT, 12, 1);
            check(!is_err(pdpt2), "vspace_pdpt2_retype");
            let r = invoke_caps(pdpt2, al::X86_PDPT_MAP, &[pdpt_va, 0], &[SELF_VSPACE]);
            check(r == 0, "vspace_pdpt_remap");
            let r = invoke_caps(pdpt2, al::X86_PDPT_UNMAP, &[], &[]);
            check(r == 0, "vspace_pdpt2_unmap");

            // seL4 Arch_finaliseCap(page_table): deleting the final PageTable
            // cap while mapped automatically unmaps it from the parent VSpace,
            // so a fresh PDPT can be mapped at the same address afterwards.
            let pdpt3 = retype(ut, OT_X86_PDPT, 12, 1);
            check(!is_err(pdpt3), "vspace_pdpt3_retype");
            if !is_err(pdpt3) {
                let r = invoke_caps(pdpt3, al::X86_PDPT_MAP, &[pdpt_va, 0], &[SELF_VSPACE]);
                check(r == 0, "vspace_pdpt3_map");
                let r = cap_delete(pdpt3);
                check(r == 0, "vspace_pdpt3_delete_while_mapped");
                let pdpt4 = retype(ut, OT_X86_PDPT, 12, 1);
                check(!is_err(pdpt4), "vspace_pdpt4_retype");
                if !is_err(pdpt4) {
                    let r = invoke_caps(pdpt4, al::X86_PDPT_MAP, &[pdpt_va, 0], &[SELF_VSPACE]);
                    check(r == 0, "vspace_pdpt4_map_after_finalise_detach");
                    let r = invoke_caps(pdpt4, al::X86_PDPT_UNMAP, &[], &[]);
                    check(r == 0, "vspace_pdpt4_unmap");
                }
            }
        }
    }

    // 6) seL4 ASIDPoolAssign / VSpace root semantics.
    // An unassigned VSpace cap cannot be derived (CNode_Copy -> IllegalOperation)
    // and cannot be installed in a TCB (TCB_Configure -> IllegalOperation).
    let ut = boot_untyped();
    #[cfg(target_arch = "riscv64")]
    let vs_un = retype(ut, OT_VSPACE, 0, 1);
    #[cfg(not(target_arch = "riscv64"))]
    let vs_un = retype(ut, OT_VSPACE, 12, 1);
    check(!is_err(vs_un), "asid_vspace_unassigned_retype");
    let cp = cap_copy(vs_un, ALL_RIGHTS);
    check(cp == SE_ILLEGAL_OPERATION, "asid_vspace_copy_unmapped_rejected");
    let tcb_un = make_tcb();
    check(!is_err(tcb_un), "asid_tcb_create");
    let f_un = make_frame();
    check(!is_err(f_un), "asid_frame_create");
    let r = invoke_caps(tcb_un, INV_TCBCONFIGURE, &[0, 0, 0], &[SELF_CNODE, vs_un, f_un]);
    check(r == SE_ILLEGAL_OPERATION, "asid_tcb_configure_unassigned_vspace_rejected");
    let r = map_frame(vs_un, f_un, arch::TEST_VA + 0x20_0000, R_READWRITE, 0);
    check(r == SE_INVALID_CAPABILITY, "asid_page_map_unassigned_vspace_rejected");

    // ASIDPoolAssign writes the mapped cap back into the slot: afterwards the
    // cap is derivable, mapping works, and a second assign (already mapped)
    // returns InvalidCapability(1).
    let r = asid_pool_assign(vs_un);
    check(r == 0, "asid_pool_assign");
    let r = asid_pool_assign(vs_un);
    check(r == SE_INVALID_CAPABILITY, "asid_pool_assign_twice_rejected");
    let cp = cap_copy(vs_un, ALL_RIGHTS);
    check(!is_err(cp) && cp != 0, "asid_vspace_copy_mapped_ok");
    let r = map_frame(vs_un, f_un, arch::TEST_VA + 0x20_0000, R_READWRITE, 0);
    check(r == 0, "asid_page_map_assigned_vspace_ok");
    let r = invoke_caps(tcb_un, INV_TCBCONFIGURE, &[0, 0, 0], &[SELF_CNODE, vs_un, f_un]);
    check(r == 0, "asid_tcb_configure_assigned_vspace_ok");
    // Delete the derived copy and the original: the last cap finalises the
    // VSpace, returning its ASID to the pool (seL4 deleteASID).
    let _ = cap_delete(cp);
    let _ = cap_delete(vs_un);
    let _ = cap_delete(tcb_un);
    let _ = cap_delete(f_un);
    // ASIDs are reusable: create + assign again succeeds.
    #[cfg(target_arch = "riscv64")]
    let vs3 = retype(ut, OT_VSPACE, 0, 1);
    #[cfg(not(target_arch = "riscv64"))]
    let vs3 = retype(ut, OT_VSPACE, 12, 1);
    check(!is_err(vs3), "asid_vspace_retype_again");
    let r = asid_pool_assign(vs3);
    check(r == 0, "asid_pool_assign_after_reclaim");

    // 7) issue #22: the execve VSpace-swap pattern — TCB_SetSpace to a fresh
    //    VSpace with a mapped frame, then delete the old VSpace cap, repeated
    //    many times. Must not leak page-table frames, corrupt the PMM or panic
    //    the kernel heap.
    {
        let tcb_swap = make_tcb();
        check(!is_err(tcb_swap), "vspace_swap_tcb_create");
        let mut vs_cur = make_vspace();
        check(!is_err(vs_cur), "vspace_swap_initial_vspace");
        let mut swap_ok = !is_err(tcb_swap) && !is_err(vs_cur);
        for i in 0..64u64 {
            let vs_new = make_vspace();
            if is_err(vs_new) { swap_ok = false; break; }
            let f_new = make_frame();
            if is_err(f_new) { swap_ok = false; break; }
            let va = arch::DATA_VA + 0x20_0000 + (i % 8) * 0x1000;
            if map_frame(vs_new, f_new, va, R_READWRITE, 0) != 0 { swap_ok = false; break; }
            let r = invoke_caps(tcb_swap, INV_TCBSETSPACE, &[0, 0], &[0, SELF_CNODE, vs_new]);
            if r != 0 { swap_ok = false; break; }
            let r = cap_delete(vs_cur);
            if r != 0 { swap_ok = false; break; }
            vs_cur = vs_new;
        }
        check(swap_ok, "vspace_swap_repeated_set_destroy");
        let _ = cap_delete(tcb_swap);
        let _ = cap_delete(vs_cur);
        // Kernel still healthy after the loop: a fresh frame retype + map works.
        let f_after = make_frame();
        check(!is_err(f_after), "vspace_swap_frame_after_loop");
        let r = map_frame(SELF_VSPACE, f_after, arch::TEST_VA + 0x3000_0000, R_READWRITE, 0);
        check(r == 0, "vspace_swap_map_after_loop");
        if r == 0 { let _ = invoke0(f_after, page_unmap_label()); }
    }
    run_issue41();
}

// Time regression for the D design (seL4-style: the kernel provides no clock
// page; user space reads the hardware counter directly + the platform
// frequency). After TCB_SetSpace switches a thread to a fresh VSpace (the
// execve pattern, issue #41), the thread still gets monotonic time from the
// hardware counter with no kernel mapping at all.
static mut CLK_READY: u64 = 0;
static mut CLK_T0: u64 = 0;
static mut CLK_T1: u64 = 0;
static mut CLK_HZ: u64 = 0;

#[no_mangle]
pub extern "C" fn clock_reader_thread(_arg: u64) -> ! {
    unsafe {
        // The fresh VSpace maps only the image frames + stack (no BootInfo
        // page), so the counter frequency comes from the parent via the shared
        // image statics; the counter itself is read directly in user mode.
        let hz = core::ptr::read_volatile(&raw const CLK_HZ);
        let c0 = arch_counter();
        while arch_counter().wrapping_sub(c0) == 0 { core::hint::spin_loop(); }
        let t0 = if hz != 0 { ((c0 as u128 * 1_000_000_000u128) / hz as u128) as u64 } else { 0 };
        let c1 = arch_counter();
        let t1 = if hz != 0 { ((c1 as u128 * 1_000_000_000u128) / hz as u128) as u64 } else { 0 };
        core::ptr::write_volatile(&raw mut CLK_T0, t0);
        core::ptr::write_volatile(&raw mut CLK_T1, t1);
        core::ptr::write_volatile(&raw mut CLK_READY, 1);
        loop { sys_yield(); }
    }
}

pub(crate) unsafe fn run_issue41() {
    // Fresh VSpace containing only the image frames at their link VA plus a
    // stack page: no clock page is mapped by the kernel anywhere.
    let vs_new = make_vspace();
    check(!is_err(vs_new), "dtime_vspace_create");
    let (uif_s, uif_e) = (bi(BI_USER_IMAGE_FRAMES), bi(BI_USER_IMAGE_FRAMES + 1));
    #[cfg(target_arch = "x86_64")]
    let img_base: u64 = 0x80_0000_0000;
    #[cfg(target_arch = "aarch64")]
    let img_base: u64 = 0x80_0000_0000;
    #[cfg(target_arch = "riscv64")]
    let img_base: u64 = 0x20_0000_0000;
    let n = (uif_e - uif_s).min(4096);
    let mut ok = true;
    for p in 0..n {
        let r = map_frame(vs_new, uif_s + p, img_base + p * 0x1000, R_READWRITE, 0);
        if r != 0 { ok = false; break; }
    }
    check(ok, "dtime_image_map");

    // Fresh TCB + SC configured against a scratch VSpace (via TCB_Configure),
    // then switched to vs_new with TCB_SetSpace.
    let vs_init = make_vspace();
    check(!is_err(vs_init), "dtime_init_vspace");
    let tcb = make_tcb();
    check(!is_err(tcb), "dtime_tcb_create");
    let sc = make_sched_context(7);
    check(!is_err(sc), "dtime_sc_create");
    let ipb = make_frame();
    check(!is_err(ipb), "dtime_ipb_create");
    let buf_va = IPC_BUF_VA + 9 * 0x1000;
    let r = map_frame(vs_init, ipb, buf_va, R_READWRITE, 0);
    check(r == 0, "dtime_ipb_map");
    let r = invoke_caps(tcb, INV_TCBCONFIGURE, &[0, 0, buf_va], &[SELF_CNODE, vs_init, ipb]);
    check(r == 0, "dtime_tcb_configure");
    let r = invoke_caps(tcb, INV_TCBSETSCHEDPARAMS, &[255, 255], &[SELF_TCB, sc, 0]);
    check(r == 0, "dtime_tcb_sched");
    let stk = make_frame();
    check(!is_err(stk), "dtime_stack_create");
    let stk_va = arch::DATA_VA + 0x40_0000;
    let r = map_frame(vs_new, stk, stk_va, R_READWRITE, 0);
    check(r == 0, "dtime_stack_map");
    let r = invoke_caps(tcb, INV_TCBSETSPACE, &[0, 0], &[0, SELF_CNODE, vs_new]);
    check(r == 0, "dtime_tcb_setspace");
    core::ptr::write_volatile(&raw mut CLK_HZ, arch_counter_hz());
    write_thread_entry(tcb, clock_reader_thread as *const () as usize as u64, stk_va + 0x1000 - 16);
    let r = thread_resume(tcb);
    check(r == 0, "dtime_resume");
    let mut tries = 0u64;
    while core::ptr::read_volatile(&raw const CLK_READY) == 0 && tries < 2000 {
        sys_yield();
        tries += 1;
    }
    check(core::ptr::read_volatile(&raw const CLK_READY) != 0, "dtime_thread_ran");
    check(core::ptr::read_volatile(&raw const CLK_HZ) != 0, "dtime_counter_hz");
    #[cfg(target_arch = "x86_64")]
    check(core::ptr::read_volatile(&raw const CLK_HZ) >= 500_000_000, "dtime_counter_hz_plausible");
    check(core::ptr::read_volatile(&raw const CLK_T0) != 0, "dtime_time_nonzero");
    check(core::ptr::read_volatile(&raw const CLK_T1) > core::ptr::read_volatile(&raw const CLK_T0),
          "dtime_time_advances");
    let _ = thread_suspend(tcb);
}

#[cfg(target_arch = "x86_64")]
pub(crate) const fn page_getaddr_label() -> u32 { al::X86_PAGE_GET_ADDRESS }
#[cfg(target_arch = "aarch64")]
pub(crate) const fn page_getaddr_label() -> u32 { al::ARM_PAGE_GET_ADDRESS }
#[cfg(target_arch = "riscv64")]
pub(crate) const fn page_getaddr_label() -> u32 { al::RISCV_PAGE_GET_ADDRESS }
#[cfg(target_arch = "x86_64")]
pub(crate) const fn pt_map_label() -> u32 { al::X86_PAGE_TABLE_MAP }
#[cfg(target_arch = "aarch64")]
pub(crate) const fn pt_map_label() -> u32 { al::ARM_PAGE_TABLE_MAP }
#[cfg(target_arch = "riscv64")]
pub(crate) const fn pt_map_label() -> u32 { al::RISCV_PAGE_TABLE_MAP }

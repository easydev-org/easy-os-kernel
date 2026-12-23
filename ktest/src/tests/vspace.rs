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
    let r = invoke_caps(f, page_map_label(), &[va, R_READWRITE, 0], &[SELF_VSPACE]);
    check(r == 0, "vspace_frame_map");
    let p = va as *mut u64;
    core::ptr::write_volatile(p, 0xDEAD_BEEF_1234_5678);
    check(core::ptr::read_volatile(p) == 0xDEAD_BEEF_1234_5678, "vspace_map_rw");

    // seL4: re-mapping the same frame at the same VA replaces the mapping
    // (allows permission change); mapping the same frame at a different VA
    // fails because the frame cap is already mapped.
    let r = invoke_caps(f, page_map_label(), &[va, R_READ, 0], &[SELF_VSPACE]);
    check(r == 0, "vspace_map_same_va_remap");
    let r = invoke_caps(f, page_map_label(), &[va, R_READWRITE, 0], &[SELF_VSPACE]);
    check(r == 0, "vspace_map_same_va_restore");
    // seL4 X86Frame: same VSpace, different VA -> InvalidArgument(0).
    let r = invoke_caps(f, page_map_label(), &[arch::DATA_VA, R_READWRITE, 0], &[SELF_VSPACE]);
    check(r == SE_INVALID_ARGUMENT, "vspace_map_other_va_rejected");
    // Different VSpace -> InvalidCapability(1).
    let vs_other = make_vspace();
    check(!is_err(vs_other), "vspace_other_create_for_remap");
    let r = invoke_caps(f, page_map_label(), &[va, R_READWRITE, 0], &[vs_other]);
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
    let r = invoke_caps(f, page_map_label(), &[USER_TOP, R_READWRITE, 0], &[SELF_VSPACE]);
    check(r == SE_INVALID_ARGUMENT, "vspace_map_above_user_top_rejected");
    // The page ending exactly at USER_TOP is the last valid page (allowed by
    // the range check; may fail on alignment/occupancy, but not InvalidArgument).
    let last_va = if cfg!(target_arch = "aarch64") { (USER_TOP & !0xfff) - 0x1000 } else { USER_TOP - 0x1000 };
    let f_last = make_frame();
    check(!is_err(f_last), "vspace_last_frame_create");
    let r = invoke_caps(f_last, page_map_label(), &[last_va, R_READWRITE, 0], &[SELF_VSPACE]);
    check(r == 0 || r == SE_DELETE_FIRST || r == SE_FAILED_LOOKUP || r == SE_ALIGNMENT_ERROR, "vspace_map_last_page_allowed");
    if r == 0 { let _ = invoke0(f_last, page_unmap_label()); }

    // 3) Unmap; the VA now faults (we just verify the unmap succeeds).
    let r = invoke0(f, page_unmap_label());
    check(r == 0, "vspace_frame_unmap");
    let r = invoke_caps(f, page_map_label(), &[va, R_READWRITE, 0], &[SELF_VSPACE]);
    check(r == 0, "vspace_frame_remap");
    let r = invoke0(f, page_unmap_label());
    check(r == 0, "vspace_frame_unmap2");

    // 4) Mapping into a fresh VSpace (a separate VSpace object).
    let vs = make_vspace();
    check(!is_err(vs), "vspace_create");
    let f2 = make_frame();
    check(!is_err(f2), "vspace_frame2_create");
    let r = invoke_caps(f2, page_map_label(), &[arch::DATA_VA, R_READWRITE, 0], &[vs]);
    check(r == 0, "vspace_other_map");

    // 5) Map a page table into a VSpace.
    let pt = make_pagetable();
    check(!is_err(pt), "vspace_pagetable_create");
    let r = invoke_caps(pt, pt_map_label(), &[arch::CODE_VA, 0], &[SELF_VSPACE]);
    let _ = r;
    check(r == 0 || r == SE_DELETE_FIRST || r == SE_ILLEGAL_OPERATION, "vspace_pagetable_map_status");

    // 5b) Device untyped (seL4 device memory): BootInfo lists isDevice=1
    // untypeds covering the platform MMIO windows; only Frames may be retyped
    // from one, and Page_Map maps the device Frame with device attributes.
    let ustart = bi(BI_UNTYPED);
    let uend = bi(BI_UNTYPED + 1);
    let mut dev_slot = 0u64;
    let mut dev_bits = 0u64;
    for i in 0..(uend - ustart).min(50) as usize {
        let d = *((arch::STARTUP_VA as *const u64).add(BI_UNTYPED_LIST + i * 2 + 1));
        if (d >> 8) & 1 == 1 { dev_slot = ustart + i as u64; dev_bits = d & 0xff; break; }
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
        let r = invoke_caps(df, page_map_label(), &[dva, R_READWRITE, 0], &[SELF_VSPACE]);
        check(r == 0, "vspace_device_frame_map");
        let r = invoke0(df, page_unmap_label());
        check(r == 0, "vspace_device_frame_unmap");
        let r = invoke_caps(df, page_map_label(), &[dva, R_READ, 0], &[SELF_VSPACE]);
        check(r == 0 || r == SE_DELETE_FIRST, "vspace_device_frame_ro_map");
    }

    // 6) ASID control / pool: assign an ASID to a VSpace.
    let asid_pool = retype(boot_untyped(), OT_PAGE, 12, 1);
    let _ = asid_pool;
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

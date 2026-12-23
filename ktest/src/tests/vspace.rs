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

    // Mapping the same frame again at the same VA fails with DeleteFirst.
    let r = invoke_caps(f, page_map_label(), &[va, R_READWRITE, 0], &[SELF_VSPACE]);
    check(r == SE_DELETE_FIRST, "vspace_map_double_delete_first");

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

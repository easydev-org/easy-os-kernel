//! ktest: boot / BootInfo / initial CSpace (seL4 boot model).

use crate::*;
use crate::harness::arch;

pub(crate) unsafe fn run() {
    // BootInfo layout.
    let bi_ptr = arch::STARTUP_VA as *const u64;
    check(bi(BI_NUM_NODES) >= 1, "bootinfo_num_nodes");
    check(bi(BI_IPC_BUFFER) != 0, "bootinfo_ipc_buffer");
    check(bi(BI_INIT_THREAD_CNODE_SIZE_BITS) == 12, "bootinfo_cnode_bits");
    check(bi(BI_INIT_THREAD_DOMAIN) == 0, "bootinfo_domain");
    let untyped_start = bi(BI_UNTYPED);
    let untyped_end = bi(BI_UNTYPED + 1);
    check(untyped_start >= NUM_INITIAL_CAPS && untyped_end > untyped_start, "bootinfo_untyped_region");
    let empty_start = bi(BI_EMPTY);
    let empty_end = bi(BI_EMPTY + 1);
    check(empty_start >= untyped_end && empty_end == 4096, "bootinfo_empty_region");
    let sc_start = bi(BI_SCHEDCONTROL);
    let sc_end = bi(BI_SCHEDCONTROL + 1);
    check(sc_end > sc_start, "bootinfo_schedcontrol");
    // Untyped descriptors.
    let paddr = *bi_ptr.add(BI_UNTYPED_LIST);
    let size_bits = *bi_ptr.add(BI_UNTYPED_LIST + 1) & 0xff;
    check(paddr != 0 && size_bits >= 4 && size_bits <= 47, "bootinfo_untyped_desc");
    check(bi(BI_EXTRA_LEN) == 0, "bootinfo_extra_len_zero");

    // Boot payload: the kernel hands the root task the manifest/archive Frame
    // caps (one per page) when a payload module is present.
    let pslot = bi(BI_BOOT_PAYLOAD_SLOT);
    let ppages = bi(BI_BOOT_PAYLOAD_PAGES);
    let psize = bi(BI_BOOT_PAYLOAD_SIZE);
    if pslot != 0 && ppages != 0 {
        let cap_type = |slot: u64| -> u64 {
            syscall_raw(SYS_DEBUG_CAP_IDENTIFY, slot, 0, [0; 4], 0, 0).cap
        };
        check(cap_type(pslot) == 6, "boot_payload_frame_cap");
        check(psize > 0 && ppages == (psize + 0xfff) / 0x1000, "boot_payload_sizes");
        // Map the first payload page read-only and read its first bytes.
        let va = arch::FRESH_HUGE_VA + 0x20_0000;
        let r = invoke_caps(pslot, page_map_label(), &[va, R_READ, 0], &[SELF_VSPACE]);
        check(r == 0, "boot_payload_map");
        if r == 0 {
            let b0 = *(va as *const u8);
            let _ = b0;
            let _ = invoke0(pslot, page_unmap_label());
        }
    }

    // Initial CSpace slot cap types via DebugCapIdentify (CAP_REG returns the
    // seL4 cap type tag).
    let cap_type = |slot: u64| -> u64 {
        let o = syscall_raw(SYS_DEBUG_CAP_IDENTIFY, slot, 0, [0; 4], 0, 0);
        o.cap
    };
    check(cap_type(CAP_INIT_THREAD_TCB) == 4, "initial_tcb_cap");
    check(cap_type(CAP_INIT_THREAD_CNODE) == 5, "initial_cnode_cap");
    check(cap_type(CAP_INIT_THREAD_VSPACE) == 8, "initial_vspace_cap");
    check(cap_type(CAP_IRQ_CONTROL) == 12, "initial_irqcontrol_cap");
    check(cap_type(CAP_ASID_CONTROL) == 14, "initial_asidcontrol_cap");
    check(cap_type(CAP_INIT_THREAD_ASID_POOL) == 15, "initial_asidpool_cap");
    check(cap_type(CAP_BOOTINFO_FRAME) == 6, "initial_bootinfo_frame_cap");
    check(cap_type(CAP_INIT_THREAD_IPCBUFFER) == 6, "initial_ipcbuffer_cap");
    check(cap_type(CAP_DOMAIN) == 16, "initial_domain_cap");
    check(cap_type(CAP_INIT_THREAD_SC) == 10, "initial_sc_cap");
    check(cap_type(CAP_NULL) == 0, "initial_null_cap");

    // Untyped_Retype: create an Endpoint from the boot untyped.
    let ep = make_endpoint();
    check(!is_err(ep), "retype_endpoint");
    check(cap_type(ep) == 2, "retyped_endpoint_cap");

    // Yield syscall returns.
    sys_yield();
    check(true, "sys_yield");

    // Clock page still mapped and advancing (kernel-internal optimisation).
    let clk = *(arch::CLOCK_VA as *const u64);
    check(clk == 0x434c_4f43_4b00_0001, "clock_magic");
    let t0 = *((arch::CLOCK_VA + 8) as *const u64);
    let mut spins = 0u64;
    while spins < 5_000_000 {
        sys_yield();
        spins += 1;
        if *((arch::CLOCK_VA + 8) as *const u64) > t0 { break; }
    }
    check(*((arch::CLOCK_VA + 8) as *const u64) > t0, "clock_ticks_advance");
}

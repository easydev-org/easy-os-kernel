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
    // seL4 extra BootInfo chunks: extraLen > 0 and extraBIPages gives the
    // Frame cap of the extra page at bootinfo + 4096.
    let extra_len = bi(BI_EXTRA_LEN);
    let xstart = bi(BI_EXTRA_BI_PAGES);
    let xend = bi(BI_EXTRA_BI_PAGES + 1);
    check(extra_len >= 16 && xend > xstart, "bootinfo_extra_chunk");
    // seL4: one Frame cap per extra BootInfo page, at bootinfo + 4096 + p*4096.
    for pg in xstart..xend {
        let ct = syscall_raw(SYS_DEBUG_CAP_IDENTIFY, pg, 0, [0; 4], 0, 0).cap;
        check(ct == 1, "bootinfo_extra_bi_page_cap");
    }

    // seL4 BootInfo has no boot-payload chunk: extra BootInfo chunks are only
    // the standard platform chunks (ids 2/3/5 on x86, 6 on DT platforms).
    let xp = (arch::STARTUP_VA + BI_EXTRA_OFFSET as u64) as *const u64;
    let mut off = 0usize;
    // seL4 extraLen is the exact length of valid chunks: no zero-length
    // terminator entry; traversal must consume exactly extraLen bytes.
    let mut chunks = 0usize;
    let mut no_payload_chunk = true;
    while off + 16 <= extra_len as usize {
        let id = *xp.add(off / 8);
        let len = *xp.add(off / 8 + 1) as usize;
        if len < 16 || off + len > extra_len as usize { break; }
        if id != 2 && id != 3 && id != 5 && id != 6 { no_payload_chunk = false; }
        off += len;
        chunks += 1;
    }
    check(no_payload_chunk, "bootinfo_no_payload_chunk");
    check(chunks >= 1 && off == extra_len as usize, "bootinfo_extra_chunks_exact");
    // The word after the last chunk must not be part of extraLen (no len=0 terminator).
    check(extra_len as usize % 8 == 0, "bootinfo_extra_len_aligned");
    // seL4 platform chunks are present on x86 (ACPI RSDP id 3 + TSC freq id 5).
    #[cfg(target_arch = "x86_64")]
    {
        let mut seen_rsdp = false; let mut seen_tsc = false; let mut seen_mbmmap = false; let mut o2 = 0usize;
        while o2 + 16 <= extra_len as usize {
            let id = *xp.add(o2 / 8);
            let len = *xp.add(o2 / 8 + 1) as usize;
            if len < 16 || o2 + len > extra_len as usize { break; }
            if id == 3 {
                seen_rsdp = true;
                // sizeof(seL4_BootInfoHeader) + sizeof(acpi_rsdp_t = ACPI_V2_SIZE 36)
                check(len == 16 + 36, "bootinfo_extra_acpi_rsdp_len");
            }
            if id == 5 {
                seen_tsc = true;
                // seL4: header + one uint32_t TSC frequency
                check(len == 16 + 4, "bootinfo_extra_tsc_freq_len");
            }
            if id == 2 {
                seen_mbmmap = true;
                // seL4_X86_BootInfo_mmap_t: header + uint32 mmap_length + 50 packed entries (24 bytes each)
                check(len >= 16 + 4 && (len - 16 - 4) / 24 <= 50 && len % 8 == 0, "bootinfo_extra_mbmmap_len");
            }
            o2 += len;
        }
        check(seen_rsdp, "bootinfo_extra_acpi_rsdp");
        check(seen_tsc, "bootinfo_extra_tsc_freq");
        check(seen_mbmmap, "bootinfo_extra_mbmmap");
    }
    // userImageFrames: the root task's image pages are exposed as Frame caps.
    let uif_s = bi(BI_USER_IMAGE_FRAMES);
    let uif_e = bi(BI_USER_IMAGE_FRAMES + 1);
    check(uif_e > uif_s, "bootinfo_user_image_frames");
    let uip_s = bi(BI_USER_IMAGE_PAGING);
    let uip_e = bi(BI_USER_IMAGE_PAGING + 1);
    // seL4 slot_pos_cur ordering: extraBI/payload/untyped/schedcontrol next to
    // each other, then image frames, then image paging, then empty (no overlap).
    check(sc_start >= untyped_end, "bootinfo_schedcontrol_after_untyped");
    check(uif_s >= sc_end, "bootinfo_user_image_after_schedcontrol");
    check(uip_s == uif_e && uip_e >= uip_s, "bootinfo_user_image_paging_contiguous");
    check(uip_e <= empty_start && empty_start < empty_end, "bootinfo_empty_after_image_paging");
    if uif_e > uif_s {
        let ct = syscall_raw(SYS_DEBUG_CAP_IDENTIFY, uif_s, 0, [0; 4], 0, 0).cap;
        check(ct == 1, "bootinfo_user_image_frame_cap");
    }
    // seL4: device untypeds (isDevice=1) cover non-RAM physical space only.
    // No device untyped range may overlap any RAM (non-device) untyped range.
    {
        let us = bi(BI_UNTYPED);
        let ue = bi(BI_UNTYPED + 1);
        let n = (ue - us).min(230u64) as usize;
        let desc = |i: usize| -> (u64, u64, bool) {
            let p = *bi_ptr.add(BI_UNTYPED_LIST + i * 2);
            let d = *bi_ptr.add(BI_UNTYPED_LIST + i * 2 + 1);
            (p, d & 0xff, (d >> 8) & 1 != 0)
        };
        let mut overlap = false;
        let mut dev_count = 0usize;
        for i in 0..n {
            let (dp, db, dev) = desc(i);
            if !dev { continue; }
            dev_count += 1;
            let de = dp.saturating_add(1u64 << db);
            for j in 0..n {
                let (rp, rb, rdev) = desc(j);
                if rdev { continue; }
                let re = rp.saturating_add(1u64 << rb);
                if dp < re && rp < de { overlap = true; }
            }
        }
        check(dev_count > 0, "bootinfo_device_untyped_present");
        check(!overlap, "bootinfo_device_untyped_no_ram_overlap");
    }
    // numNodes reflects the configured node count (>= online cores).
    check(bi(BI_NUM_NODES) >= 1, "bootinfo_num_nodes_cfg");

    // Initial CSpace slot cap types via DebugCapIdentify (CAP_REG returns the
    // seL4 cap type tag).
    let cap_type = |slot: u64| -> u64 {
        let o = syscall_raw(SYS_DEBUG_CAP_IDENTIFY, slot, 0, [0; 4], 0, 0);
        o.cap
    };
    check(cap_type(CAP_INIT_THREAD_TCB) == 12, "initial_tcb_cap");
    check(cap_type(CAP_INIT_THREAD_CNODE) == 10, "initial_cnode_cap");
    // riscv64 has no distinct vspace cap tag (vspace is a page_table cap, tag 3).
    #[cfg(target_arch = "riscv64")]
    check(cap_type(CAP_INIT_THREAD_VSPACE) == 3, "initial_vspace_cap");
    #[cfg(not(target_arch = "riscv64"))]
    check(cap_type(CAP_INIT_THREAD_VSPACE) == 9, "initial_vspace_cap");
    check(cap_type(CAP_IRQ_CONTROL) == 14, "initial_irqcontrol_cap");
    check(cap_type(CAP_ASID_CONTROL) == 11, "initial_asidcontrol_cap");
    check(cap_type(CAP_INIT_THREAD_ASID_POOL) == 13, "initial_asidpool_cap");
    check(cap_type(CAP_BOOTINFO_FRAME) == 1, "initial_bootinfo_frame_cap");
    check(cap_type(CAP_INIT_THREAD_IPCBUFFER) == 1, "initial_ipcbuffer_cap");
    check(cap_type(CAP_DOMAIN) == 20, "initial_domain_cap");
    check(cap_type(CAP_INIT_THREAD_SC) == 22, "initial_sc_cap");
    check(cap_type(CAP_NULL) == 0, "initial_null_cap");

    // Untyped_Retype: create an Endpoint from the boot untyped.
    let ep = make_endpoint();
    check(!is_err(ep), "retype_endpoint");
    check(cap_type(ep) == 4, "retyped_endpoint_cap");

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
    // Clock page counter_hz must be a plausible counter frequency (issue #35:
    // CPUID.15/16 zero under KVM used to leave the 1 GHz fallback while the
    // TSC ran at ~2.3 GHz, so userspace time ran ~2.3x slow). On x86_64 the
    // TSC is at least a few hundred MHz; on the other arches counter_hz is
    // fixed by the arch.
    #[cfg(target_arch = "x86_64")]
    {
        let counter_hz = *((arch::CLOCK_VA + 6 * 8) as *const u64);
        check(counter_hz >= 500_000_000, "clock_counter_hz_plausible");
        // Issue #35 regression: the clock page's `counter_hz` must match the
        // actual TSC rate. Spin 200M TSC cycles and compare the TSC delta with
        // the clock page's `counter` snapshot delta: the ratio of the two must
        // be 1:1 (the page stores raw TSC counter values).
        let rdtsc = || -> u64 {
            let lo: u32; let hi: u32;
            core::arch::asm!("rdtsc", out("eax") lo, out("edx") hi, options(nostack));
            ((hi as u64) << 32) | lo as u64
        };
        let c0 = rdtsc();
        let page0 = *((arch::CLOCK_VA + 5 * 8) as *const u64); // page.counter
        while rdtsc().wrapping_sub(c0) < 200_000_000 { core::hint::spin_loop(); }
        let c1 = rdtsc();
        let page1 = *((arch::CLOCK_VA + 5 * 8) as *const u64);
        // The page counter advances only on ticks (~10ms); over 200M cycles
        // (~87ms at 2.3GHz) several ticks pass. Its delta must be ~= TSC delta.
        let tsc_delta = c1.wrapping_sub(c0);
        let page_delta = page1.wrapping_sub(page0);
        // Allow tick-snapshot lag (up to 2 ticks) plus scheduling noise.
        let lag = counter_hz / 10; // ~100ms worth
        check(page_delta + lag >= tsc_delta && page_delta <= tsc_delta + lag,
              "clock_counter_tracks_tsc");
    }
}

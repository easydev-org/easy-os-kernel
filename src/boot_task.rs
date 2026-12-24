//! boot_task — seL4 root-task bootstrap.
//!
//! Mirrors `src/kernel/boot.c`: load the root task ELF, build the initial
//! CSpace (root CNode with the fixed seL4 initial capability slots), VSpace,
//! IPC buffer, BootInfo frame, ASID pool, SchedControl caps and untyped caps,
//! then start the initial thread.

use crate::abi::*;
use crate::cap::{Cap, ObjKind, Rights};
use crate::object;

fn puts(s: &str) { crate::serial::write_str(s); }

/// Root image tracking: the physical backing range and virtual range of the
/// root task ELF image (recorded by `user::build`, consumed by grant_root_caps
/// to expose seL4 `userImageFrames` / `userImagePaging` caps).
static ROOT_IMG_PHYS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
static ROOT_IMG_PAGES: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
static ROOT_IMG_VBASE: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
static ROOT_IMG_VPAGES: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// Record the root task image's physical backing and virtual range.
pub fn record_root_image(phys: u64, pages: u64, vbase: u64, vpages: u64) {
    ROOT_IMG_PHYS.store(phys, core::sync::atomic::Ordering::Relaxed);
    ROOT_IMG_PAGES.store(pages, core::sync::atomic::Ordering::Relaxed);
    ROOT_IMG_VBASE.store(vbase, core::sync::atomic::Ordering::Relaxed);
    ROOT_IMG_VPAGES.store(vpages, core::sync::atomic::Ordering::Relaxed);
}
pub fn root_image_phys() -> Option<(u64, u64)> {
    let p = ROOT_IMG_PHYS.load(core::sync::atomic::Ordering::Relaxed);
    let n = ROOT_IMG_PAGES.load(core::sync::atomic::Ordering::Relaxed);
    if p != 0 && n != 0 { Some((p, n)) } else { None }
}
pub fn root_image_va() -> Option<(u64, u64)> {
    let b = ROOT_IMG_VBASE.load(core::sync::atomic::Ordering::Relaxed);
    let n = ROOT_IMG_VPAGES.load(core::sync::atomic::Ordering::Relaxed);
    if b != 0 && n != 0 { Some((b, n)) } else { None }
}

/// Initial CSpace slot numbers (seL4 `RootCNodeCapSlots`). These alias the
/// ABI constants directly; there is no legacy `SLOT_ROOT` (the old alias that
/// pointed at IRQControl was misleading and has been removed, A77).
pub const SLOT_IRQCONTROL: usize = CAP_IRQ_CONTROL;
pub const SLOT_UNTYPED: usize = NUM_INITIAL_CAPS;
pub const SLOT_TCB: usize = CAP_INIT_THREAD_TCB;
pub const SLOT_VSPACE: usize = CAP_INIT_THREAD_VSPACE;
pub const SLOT_CNODE: usize = CAP_INIT_THREAD_CNODE;
pub const SLOT_FIRST_FREE: usize = NUM_INITIAL_CAPS;

/// BootInfo structure written into the BootInfo frame.
#[repr(C)]
struct BootInfoWords {
    words: [u64; BI_WORDS],
}

/// Parse `easyos_payload=<phys_hex>:<size_hex>` from the kernel cmdline.
fn parse_payload_arg(cmdline: &[u8]) -> Option<(u64, u64)> {
    let key = b"easyos_payload=";
    let mut i = 0usize;
    while i + key.len() <= cmdline.len() {
        if &cmdline[i..i + key.len()] == key {
            let mut j = i + key.len();
            if j + 2 <= cmdline.len() && cmdline[j] == b'0' && (cmdline[j+1] == b'x' || cmdline[j+1] == b'X') { j += 2; }
            let mut pa = 0u64; let mut any = false;
            while j < cmdline.len() {
                let c = cmdline[j];
                let d = match c {
                    b'0'..=b'9' => (c - b'0') as u64,
                    b'a'..=b'f' => (c - b'a' + 10) as u64,
                    b'A'..=b'F' => (c - b'A' + 10) as u64,
                    _ => break,
                };
                pa = pa * 16 + d; any = true; j += 1;
            }
            if !any || j >= cmdline.len() || cmdline[j] != b':' { return None; }
            j += 1;
            if j + 2 <= cmdline.len() && cmdline[j] == b'0' && (cmdline[j+1] == b'x' || cmdline[j+1] == b'X') { j += 2; }
            let mut sz = 0u64; let mut any2 = false;
            while j < cmdline.len() {
                let c = cmdline[j];
                let d = match c {
                    b'0'..=b'9' => (c - b'0') as u64,
                    b'a'..=b'f' => (c - b'a' + 10) as u64,
                    b'A'..=b'F' => (c - b'A' + 10) as u64,
                    _ => break,
                };
                sz = sz * 16 + d; any2 = true; j += 1;
            }
            if any2 && sz > 0 { return Some((pa & !0xfff, sz)); }
            return None;
        }
        i += 1;
    }
    None
}

/// PVH start_info pointer (x86_64), recorded at boot so grant_root_caps can
/// emit the seL4 MBMMAP extra BootInfo chunk.
#[cfg(target_arch = "x86_64")]
static PVH_START_INFO: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
#[cfg(target_arch = "x86_64")]
pub fn set_pvh_start_info(si: u64) { PVH_START_INFO.store(si, core::sync::atomic::Ordering::Relaxed); }

pub fn grant_root_caps(
    t: usize,
    _archive: Option<(u64, usize)>,
    cmdline: &[u8],
    _module_paddr: u64,
    _module_size: u64,
) -> bool {
    let root_cr3 = crate::sched::task_space_root(t);
    if root_cr3 == 0 { return false; }
    let root_cnode = match crate::sched::task_cspace_of(t) {
        Some(id) => id,
        None => { puts("[mk]   root CNode missing\n"); return false; }
    };
    let _ = crate::sched::give_cap_at(t, 0, ObjKind::Empty, Rights::NONE, 0);

    // ---- InitThreadTCB (slot 1) ----
    let tcb_id = match object::create(object::ObjType::Tcb) {
        Some(id) => id,
        None => { puts("[mk]   TCB alloc failed\n"); return false; }
    };
    object::tcb_set_tid(tcb_id, t as i32);
    object::tcb_set_prio(tcb_id, MAX_PRIO);
    object::tcb_set_mcp(tcb_id, MAX_PRIO);
    let cnode_cap = Cap::cnode(root_cnode, ROOT_CNODE_SIZE_BITS as u8, 0, (64 - ROOT_CNODE_SIZE_BITS) as u8);
    object::tcb_set_slot(tcb_id, object::TCB_CTABLE, cnode_cap);
    let vs_id = match object::create_vspace_for_root(root_cr3) {
        Some(id) => id,
        None => { puts("[mk]   VSpace alloc failed\n"); return false; }
    };
    let vspace_cap = Cap::new(ObjKind::VSpace(vs_id), Rights::ALL, 0);
    object::tcb_set_slot(tcb_id, object::TCB_VTABLE, vspace_cap);
    {
        let tt = crate::sched::task_mut(t);
        tt.tcb_obj = tcb_id;
        tt.root_cap = cnode_cap;
        tt.cspace = root_cnode;
        tt.prio = MAX_PRIO;
        tt.mcp = MAX_PRIO;
        tt.domain = 0;
    }
    crate::sched::give_cap_at(t, CAP_INIT_THREAD_TCB, ObjKind::Tcb(tcb_id), Rights::ALL, 0);

    // ---- InitThreadCNode (slot 2), InitThreadVSpace (slot 3: granted after
    // the ASID pool assigns it an ASID, so the cap is marked mapped) ----
    let _ = crate::sched::give_cap_raw(t, CAP_INIT_THREAD_CNODE, cnode_cap);

    // ---- IRQControl (4), ASIDControl (5), IOPortControl (7) ----
    let _ = crate::sched::give_cap_at(t, CAP_IRQ_CONTROL, ObjKind::IrqControl, Rights::ALL, 0);
    let _ = crate::sched::give_cap_at(t, CAP_ASID_CONTROL, ObjKind::AsidControl, Rights::ALL, 0);
    #[cfg(target_arch = "x86_64")]
    let _ = crate::sched::give_cap_at(t, CAP_IO_PORT_CONTROL, ObjKind::IoPortControl, Rights::ALL, 0);
    // seL4 master_iospace_cap at CapIOSpace (slot 8) when an IOMMU exists.
    #[cfg(target_arch = "x86_64")]
    {
        if crate::acpi::dmar_count() > 0 {
            if let Some(io) = object::create_iospace() {
                let _ = crate::sched::give_cap_at(t, CAP_IO_SPACE, ObjKind::IOSpace(io), Rights::ALL, 0);
            }
        }
    }

    // ---- InitThreadASIDPool (6) ----
    if let Some(pool) = object::create_asid_pool(0, root_cr3) {
        object::asid_pool_register_slot(pool, 0);
        let _ = crate::sched::give_cap_at(t, CAP_INIT_THREAD_ASID_POOL, ObjKind::AsidPool(pool), Rights::ALL, 0);
        // Root task gets the first ASID from its pool (skip ASID 0, as in seL4).
        let asid = object::asid_pool_alloc(pool).unwrap_or(1);
        object::vspace_set_asid(vs_id, asid);
        object::asid_map_set(asid, object::ASID_MAP_VSPACE);
        object::vspace_assign_pool(root_cr3, pool, asid);
        let mut vc = vspace_cap;
        vc.mapped = true;
        vc.mapped_asid = asid;
        object::tcb_set_slot(tcb_id, object::TCB_VTABLE, vc);
        let _ = crate::sched::give_cap_raw(t, CAP_INIT_THREAD_VSPACE, vc);
    }

    // ---- InitThreadSC (slot 14): initial scheduling context ----
    if let Some(sc) = object::create(object::ObjType::SchedContext) {
        object::sc_configure(sc, 100, 100);
        object::sc_set_max_refills(sc, 2);
        object::sc_bind(sc, t);
        object::tcb_set_sc(tcb_id, sc);
        let _ = crate::sched::give_cap_at(t, CAP_INIT_THREAD_SC,
            ObjKind::SchedContext(sc, MIN_SCHED_CONTEXT_BITS), Rights::ALL, 0);
        crate::sched::bind_sc_refills_pub(t, sc, 100, 100);
    }

    // ---- Domain cap (slot 11) ----
    let _ = crate::sched::give_cap_at(t, CAP_DOMAIN, ObjKind::Domain, Rights::ALL, 0);

    // ---- BootInfo frame (slot 9) + IPC buffer frame cap (slot 10) ----
    let bi_va = crate::user::STARTUP_VA;
    let bi_phys = match crate::pmm::alloc_frame() {
        Some(p) => p,
        None => { puts("[mk]   bootinfo frame alloc failed\n"); return false; }
    };
    unsafe { core::ptr::write_bytes(bi_phys as *mut u8, 0, crate::pmm::FRAME_SIZE) };
    let bi_id = match object::create_frame_at(bi_phys, 4096, true) {
        Some(id) => id,
        None => { puts("[mk]   bootinfo frame object failed\n"); return false; }
    };
    crate::arch::map_page(root_cr3, bi_va, bi_phys,
        crate::arch::map::READ | crate::arch::map::WRITE | crate::arch::map::USER);
    let _ = crate::sched::give_cap_at(t, CAP_BOOTINFO_FRAME, ObjKind::Frame(bi_id), Rights::ALL, 0);

    // IPC buffer frame cap.
    let ipb_phys = crate::sched::task_ref(t).ipcbuf_phys;
    let ipb_va = crate::sched::task_ref(t).ipcbuf_va;
    if ipb_phys != 0 {
        let ipb_page = ipb_phys & !0xfff;
        let ipb_id = object::create_frame_at(ipb_page, 4096, true).unwrap_or(0);
        if ipb_id != 0 {
            let cap = Cap::new(ObjKind::Frame(ipb_id), Rights::ALL, 0);
            let _ = crate::sched::give_cap_raw(t, CAP_INIT_THREAD_IPCBUFFER, cap);
            object::tcb_set_slot(tcb_id, object::TCB_BUFFER, cap);
            object::tcb_set_ipcbuf_va(tcb_id, ipb_va);
            crate::sched::task_mut(t).ipcbuf_cap = cap;
        }
    }

    // ---- Device untypeds: seL4 device memory (isDevice=1), page-granular ----
    // seL4 boot.c carves all non-RAM physical space (between reserved regions)
    // into device untypeds. We take every non-RAM platform MMIO range (virtio
    // windows, GIC/UART, x86 MMIO hole: LAPIC/IOAPIC/PCI ECAM/HPET/ROM) and
    // split it into 4 KiB device untyped entries, capped at the BootInfo
    // descriptor capacity.
    let mut dev_pages: [(u64, bool); MAX_NUM_BOOTINFO_UNTYPED_CAPS] =
        [(0, false); MAX_NUM_BOOTINFO_UNTYPED_CAPS];
    let mut dev_bits: [u8; MAX_NUM_BOOTINFO_UNTYPED_CAPS] = [12; MAX_NUM_BOOTINFO_UNTYPED_CAPS];
    let mut dev_page_n = 0usize;
    {
        // seL4 create_untypeds_for_region: device/MMIO regions become
        // power-of-two, naturally aligned device untypeds (isDevice=1). The
        // platform's discovered slot windows (4 KiB granular, so a virtio-mmio
        // driver can retype its exact 4 KiB Frame from CAP_DEV_UNTYPED(n)) and
        // the platform device MMIO ranges are collected as physical intervals,
        // sorted and merged (removing overlap), then clipped against the real
        // boot RAM map so no RAM address is ever also handed out as a device
        // untyped (seL4 iterates the real memory map's non-RAM space). Capped so
        // the BootInfo descriptor table (230 entries) still leaves room for the
        // RAM untypeds.
        const MAX_DEV_UNTYPEDS: usize = 96;
        const MAX_INTERVALS: usize = 64;
        let mut iv: [(u64, u64, bool); MAX_INTERVALS] = [(0, 0, false); MAX_INTERVALS];
        let mut n_iv = 0usize;
        let mut push_iv = |b: u64, l: u64, pages: bool| {
            if l == 0 || b == 0 || n_iv >= MAX_INTERVALS { return; }
            let start = b & !0xfff;
            let end = (b + l + 0xfff) & !0xfff;
            iv[n_iv] = (start, end, pages);
            n_iv += 1;
        };
        let nslots = crate::platform::slot_count();
        for i in 0..nslots as u64 {
            if let Some((b, l)) = crate::platform::slot_window(i) { push_iv(b, l, true); }
        }
        let mut ranges: [(u64, u64); 8] = [(0, 0); 8];
        let nr = crate::platform::device_ranges(&mut ranges);
        for r in 0..nr {
            let (b, l) = ranges[r];
            push_iv(b, l, false);
        }
        // Sort by base (insertion sort; tiny array).
        for i in 1..n_iv {
            let cur = iv[i];
            let mut j = i;
            while j > 0 && iv[j - 1].0 > cur.0 {
                iv[j] = iv[j - 1];
                j -= 1;
            }
            iv[j] = cur;
        }
        // Merge overlapping/adjacent intervals; a page-granular slot window
        // keeps its granularity if it starts the merged run.
        let mut merged: [(u64, u64, bool); MAX_INTERVALS] = [(0, 0, false); MAX_INTERVALS];
        let mut nm = 0usize;
        for i in 0..n_iv {
            let (mut b, mut e, pages) = iv[i];
            // Clip against real RAM ranges: split at RAM boundaries by walking.
            // (RAM ranges are few; subtract each and re-check.)
            let mut clips: [(u64, u64); MAX_INTERVALS] = [(0, 0); MAX_INTERVALS];
            let mut nc = 1usize;
            clips[0] = (b, e);
            let mut rr = [(0u64, 0u64); crate::pmm::MAX_RAM_RANGES];
            let nrr = crate::pmm::ram_ranges(&mut rr);
            for r in 0..nrr {
                let (rb, rs) = rr[r];
                let re = rb.saturating_add(rs);
                let mut next: [(u64, u64); MAX_INTERVALS] = [(0, 0); MAX_INTERVALS];
                let mut nn = 0usize;
                for c in 0..nc {
                    let (cb, ce) = clips[c];
                    if ce <= rb || cb >= re { if nn < MAX_INTERVALS { next[nn] = (cb, ce); nn += 1; } continue; }
                    if cb < rb && nn < MAX_INTERVALS { next[nn] = (cb, rb); nn += 1; }
                    if ce > re && nn < MAX_INTERVALS { next[nn] = (re, ce); nn += 1; }
                }
                nc = nn;
                for c in 0..nc { clips[c] = next[c]; }
                if nc == 0 { break; }
            }
            for c in 0..nc {
                let (mut cb, ce) = clips[c];
                if ce <= cb { continue; }
                // Never let an interval with a different granularity overlap an
                // earlier merged run: trim the overlapping prefix so the earlier
                // run (lower base) keeps ownership of those addresses.
                if nm > 0 && cb < merged[nm - 1].1 {
                    cb = merged[nm - 1].1;
                    if cb >= ce { continue; }
                }
                if nm > 0 && cb == merged[nm - 1].1 && pages == merged[nm - 1].2 {
                    if ce > merged[nm - 1].1 { merged[nm - 1].1 = ce; }
                } else if nm < MAX_INTERVALS {
                    merged[nm] = (cb, ce, pages);
                    nm += 1;
                }
            }
            let _ = (&mut b, &mut e);
        }
        // Carve chunks from each merged non-RAM interval.
        let mut dev: [(u64, u8); MAX_NUM_BOOTINFO_UNTYPED_CAPS] = [(0, 0); MAX_NUM_BOOTINFO_UNTYPED_CAPS];
        let mut dn = 0usize;
        for m in 0..nm {
            let (mb, me, pages) = merged[m];
            let mut cur = mb;
            while cur < me && dn < MAX_DEV_UNTYPEDS {
                let size = if pages {
                    0x1000u64
                } else {
                    let align = if cur == 0 { 1u64 << MAX_UNTYPED_BITS } else { cur & (!cur + 1) };
                    let mut sz = align.min(1u64 << MAX_UNTYPED_BITS);
                    while sz > (me - cur) { sz >>= 1; }
                    sz
                };
                if size < (1u64 << MIN_UNTYPED_BITS) || cur + size > me { break; }
                if crate::pmm::overlaps_ram(cur, size) { cur += size; continue; }
                let size_bits = size.trailing_zeros() as u8;
                let mut seen = false;
                for k in 0..dn { if dev[k].0 == cur { seen = true; break; } }
                if !seen { dev[dn] = (cur, size_bits); dn += 1; }
                cur += size;
            }
        }
        for k in 0..dn {
            dev_pages[k] = (dev[k].0, true);
            dev_bits[k] = dev[k].1;
            dev_page_n = dn;
        }
    }

    // ---- Untyped caps: free RAM as power-of-two aligned untypeds ----
    let mut untyped_start = 0u64;
    let mut untyped_count = 0usize;
    let mut untyped_list: [(u64, u8, u8); MAX_NUM_BOOTINFO_UNTYPED_CAPS] =
        [(0, 0, 0); MAX_NUM_BOOTINFO_UNTYPED_CAPS];
    let mut slot = NUM_INITIAL_CAPS as u64;
    let ram_cap = MAX_NUM_BOOTINFO_UNTYPED_CAPS - dev_page_n;
    // seL4 hands all free memory to the root task as untypeds. easyos still
    // allocates VSpace page tables, VCPU VMCS pages and kernel metadata from the
    // PMM bitmap at runtime (until kernel objects are fully carved from untyped,
    // audit 2.3), so keep a small explicit reserve out of the untyped region for
    // those kernel-internal allocations: 8192 frames = 32 MiB (the static
    // metadata pool `pmm::init_kernel_pool` is part of it).
    const KERNEL_RESERVE_FRAMES: usize = 8192;
    // seL4 create_untypeds iterates ALL free regions of the boot memory map,
    // not only the largest one; keep the small kernel reserve out of the first
    // (usually largest) run only so multiple RAM segments are all exposed.
    let mut runs: [(u64, usize); 64] = [(0, 0); 64];
    let nruns = crate::pmm::free_runs(&mut runs, 1 << MIN_UNTYPED_BITS as usize);
    let mut reserve_left = KERNEL_RESERVE_FRAMES;
    for run_i in 0..nruns.min(runs.len()) {
        let (base, mut frames) = runs[run_i];
        if reserve_left > 0 && frames > 1 {
            let take = frames.saturating_sub(1).min(reserve_left);
            frames -= take;
            reserve_left -= take;
        }
        let mut cur = (base + 0xFFF) & !0xFFF;
        let mut end = base + (frames as u64) * crate::pmm::FRAME_SIZE as u64;
        while cur < end && untyped_count < ram_cap {
            // Largest power-of-two block aligned at `cur` and fitting in [cur,end).
            let align = if cur == 0 { 1u64 << MAX_UNTYPED_BITS } else { cur & (!cur + 1) };
            let mut size = align.min(1u64 << MAX_UNTYPED_BITS);
            while size > (end - cur) { size >>= 1; }
            if size < (1u64 << MIN_UNTYPED_BITS) { break; }
            let first = (cur / crate::pmm::FRAME_SIZE as u64) as usize;
            let count = (size / crate::pmm::FRAME_SIZE as u64) as usize;
            if crate::pmm::take_run(first, count) {
                let size_bits = size.trailing_zeros() as u8;
                if let Some(uid) = object::create_boot_untyped(cur, size) {
                    if let Some(e) = object::entry(uid) { e.mmio_len = size; }
                    let mut cap = Cap::new(ObjKind::Untyped(uid), Rights::ALL, 0);
                    cap.block_size = size_bits;
                    cap.free_index = 0;
                    cap.is_device = false;
                    if crate::sched::give_cap_raw(t, slot as usize, cap) {
                        if untyped_count == 0 { untyped_start = slot; }
                        untyped_list[untyped_count] = (cur, size_bits, 0);
                        untyped_count += 1;
                        slot += 1;
                    } else {
                        let _ = object::destroy(uid);
                        break;
                    }
                }
            }
            cur += size;
            if end < cur { break; }
            let _ = &mut end;
        }
    }
    // Append the device untypeds (isDevice=1) to the same untyped range.
    for k in 0..dev_page_n {
        let pg = dev_pages[k].0;
        let bits = dev_bits[k];
        let size = 1u64 << bits;
        if let Some(uid) = object::create_device_untyped(pg, size) {
            if let Some(e) = object::entry(uid) { e.mmio_len = size; }
            let mut cap = Cap::new(ObjKind::Untyped(uid), Rights::ALL, 0);
            cap.block_size = bits;
            cap.free_index = 0;
            cap.is_device = true;
            if crate::sched::give_cap_raw(t, slot as usize, cap) {
                untyped_list[untyped_count] = (pg, bits, 1);
                untyped_count += 1;
                slot += 1;
            } else {
                let _ = object::destroy(uid);
            }
        }
    }
    let untyped_end = slot;

    // ---- Boot payload argument (parsed before sizing the extra BI pages) ----
    let payload = parse_payload_arg(cmdline)
        .or_else(|| _archive.map(|(a, b)| (a as u64, b as u64)));

    // ---- Extra BootInfo page(s): seL4 extraLen/extraBIPages mechanism --------
    // seL4 `calculate_extra_bi_size_bits`: size the platform chunks first, allocate
    // the smallest power-of-two-aligned page run covering them, map each page at
    // bootinfo_va + BI_EXTRA_OFFSET + p*4096 and expose a Frame cap per page.
    let extra_va = bi_va + BI_EXTRA_OFFSET as u64;
    let mut extra_need: usize = 0;
    #[cfg(target_arch = "x86_64")]
    {
        if crate::acpi::rsdp_pa().is_some() { extra_need += BOOTINFO_HEADER_BYTES + 36; } // sizeof(acpi_rsdp_t) = ACPI_V2_SIZE
        extra_need += BOOTINFO_HEADER_BYTES + 4; // seL4: header + uint32_t tsc freq
        // seL4 always emits the multiboot mmap chunk (id 2): header +
        // uint32 length + 50 * seL4_X86_mb_mmap_t (each 4+8+8+4 = 24 bytes packed).
        extra_need += BOOTINFO_HEADER_BYTES + 4 + 50 * 24;
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        if let Some((dtb_pa, dtb_sz)) = crate::platform::dtb_info() {
            if dtb_pa != 0 { extra_need += BOOTINFO_HEADER_BYTES + ((dtb_sz as usize + 7) & !7); }
        }
    }
    if payload.is_some() { extra_need += BOOTINFO_HEADER_BYTES + 24; }
    if extra_need == 0 { extra_need = BOOTINFO_HEADER_BYTES; } // padding chunk
    const MAX_EXTRA_BI_PAGES: usize = 64;
    // seL4 `calculate_extra_bi_size_bits`: the extra BootInfo region is a
    // power-of-two number of pages (extraBIPages / extraLen chunk layout
    // assumes it, and BootInfo consumers map BIT(size_bits) pages).
    let raw_pages = ((extra_need + 0xFFF) / 0x1000).max(1);
    let extra_pages = raw_pages.next_power_of_two().min(MAX_EXTRA_BI_PAGES);
    let extra_cap = extra_pages * 0x1000;
    let extra_phys = match crate::pmm::alloc_contiguous(extra_pages) {
        Some(p) => { unsafe { core::ptr::write_bytes(p as *mut u8, 0, extra_cap) }; p }
        None => { puts("[mk]   extra bootinfo frames alloc failed\n"); return false; }
    };
    let extra_slot = slot;
    for pg in 0..extra_pages {
        let pa = extra_phys + (pg as u64) * 0x1000;
        let fid = match object::create_frame_at(pa, 4096, true) {
            Some(id) => id,
            None => { puts("[mk]   extra bootinfo frame object failed\n"); return false; }
        };
        let cap = Cap::new(ObjKind::Frame(fid), Rights::ALL, 0);
        if !crate::sched::give_cap_raw(t, slot as usize, cap) {
            let _ = object::destroy(fid);
            puts("[mk]   extra bootinfo frame cap failed\n");
            return false;
        }
        slot += 1;
        crate::arch::map_page(root_cr3, extra_va + (pg as u64) * 0x1000, pa,
            crate::arch::map::READ | crate::arch::map::WRITE | crate::arch::map::USER);
    }
    let extra_slot_end = slot;
    let mut extra_len: u64 = 0;

    // ---- Boot payload: one Frame capability per page (seL4 Frame caps; no
    // SharedRegion object), described by an extra BootInfo chunk.
    let mut payload_slot = 0u64;
    let mut payload_pages = 0u64;
    let mut payload_size = 0u64;
    if let Some((pa, sz)) = payload {
        let pages = (sz + 0xfff) / 0x1000;
        // One Frame cap per payload page in the root CNode. The only real
        // bound is the CNode capacity (seL4 gives the root task its modules
        // as Frame caps in the initial CSpace, with no 2 MiB limit).
        let cnode_cap = 1u64 << ROOT_CNODE_SIZE_BITS;
        let free_slots = cnode_cap.saturating_sub(slot);
        if pages > 0 && pages <= free_slots && crate::pmm::reserve_range(pa, sz) {
            let mut ok = true;
            let first_slot = slot;
            for p in 0..pages {
                let f = (pa + p * 0x1000) & !0xfff;
                match object::create_frame_at(f, 4096, false) {
                    Some(fid) => {
                        let cap = Cap::new(ObjKind::Frame(fid), Rights::ALL, 0);
                        if !crate::sched::give_cap_raw(t, slot as usize, cap) { ok = false; break; }
                        slot += 1;
                    }
                    None => { ok = false; break; }
                }
            }
            if ok {
                payload_slot = first_slot;
                payload_pages = pages;
                payload_size = sz;
            }
        }
    }
    // Write extra BootInfo chunks.
    {
        let ep = extra_phys as *mut u64;
        let mut off: usize = 0;
        // seL4 platform chunks (seL4_BootInfoHeader ids from bootinfo_types.h):
        //   x86: ACPI RSDP (3, 36 bytes) and TSC frequency (5, u32);
        //   DT platforms: FDT (6, whole DTB). Then EASY_BOOTINFO_PAYLOAD (0x1000).
        #[cfg(target_arch = "x86_64")]
        {
            // seL4_BootInfoHeader id 2 = X86 MBMMAP: fixed
            // seL4_X86_BootInfo_mmap_t layout { header, uint32 mmap_length,
            // seL4_X86_mb_mmap_t mmap[50] } (each packed entry 24 bytes).
            // Emit the full 50-entry table (unused entries zero) exactly like
            // seL4, padding the chunk to an 8-byte boundary.
            const MAX_ENTRIES: usize = 50;
            let mut n = 0usize;
            let si = PVH_START_INFO.load(core::sync::atomic::Ordering::Relaxed);
            let base_ptr = unsafe { (extra_phys as *mut u8).add(off + BOOTINFO_HEADER_BYTES + 4) };
            if off + BOOTINFO_HEADER_BYTES + 4 + MAX_ENTRIES * 24 <= extra_cap {
                if si != 0 {
                    crate::boot::for_each_mmap(si, |addr, size, ty| {
                        if n >= MAX_ENTRIES { return; }
                        let p = unsafe { base_ptr.add(n * 24) };
                        unsafe {
                            core::ptr::write_unaligned(p as *mut u32, 20);
                            core::ptr::write_unaligned(p.add(4) as *mut u64, addr);
                            core::ptr::write_unaligned(p.add(12) as *mut u64, size);
                            core::ptr::write_unaligned(p.add(20) as *mut u32, ty);
                        }
                        n += 1;
                    });
                }
                // header(16) + uint32(4) + 50*24 = 1220; pad to word boundary
                // (1224) so the next BootInfo chunk stays 8-byte aligned.
                let chunk_len = (BOOTINFO_HEADER_BYTES + 4 + MAX_ENTRIES * 24 + 7) & !7;
                unsafe {
                    *ep.add(off / 8) = 2; // SEL4_BOOTINFO_HEADER_X86_MBMMAP
                    *ep.add(off / 8 + 1) = chunk_len as u64;
                    core::ptr::write_unaligned((ep as *mut u8).add(off + BOOTINFO_HEADER_BYTES) as *mut u32,
                        (MAX_ENTRIES * 24) as u32);
                }
                off += chunk_len;
            }
        }
        #[cfg(target_arch = "x86_64")]
        if let Some(rsdp_pa) = crate::acpi::rsdp_pa() {
            if off + BOOTINFO_HEADER_BYTES + 36 <= extra_cap {
                unsafe {
                    *ep.add(off / 8) = 3; // SEL4_BOOTINFO_HEADER_X86_ACPI_RSDP
                    *ep.add(off / 8 + 1) = (BOOTINFO_HEADER_BYTES + 36) as u64;
                    let dst = (ep as *mut u8).add(off + BOOTINFO_HEADER_BYTES);
                    let src = rsdp_pa as *const u8;
                    for i in 0..36 { *dst.add(i) = core::ptr::read_volatile(src.add(i)); }
                }
                off += BOOTINFO_HEADER_BYTES + 36;
            }
        }
        #[cfg(target_arch = "x86_64")]
        if off + BOOTINFO_HEADER_BYTES + 4 <= extra_cap {
            let mhz = (crate::cpu::tsc_hz() / 1_000_000) as u32;
            unsafe {
                *ep.add(off / 8) = 5; // SEL4_BOOTINFO_HEADER_X86_TSC_FREQ
                *ep.add(off / 8 + 1) = (BOOTINFO_HEADER_BYTES + 4) as u64;
                core::ptr::write_volatile((ep as *mut u8).add(off + BOOTINFO_HEADER_BYTES) as *mut u32, mhz);
            }
            off += BOOTINFO_HEADER_BYTES + 4;
        }
        #[cfg(not(target_arch = "x86_64"))]
        if let Some((dtb_pa, dtb_sz)) = crate::platform::dtb_info() {
            let sz8 = ((dtb_sz as usize) + 7) & !7usize;
            // seL4 copies the complete DTB; only clamp if it exceeds the
            // kernel's extra-BI page budget (MAX_EXTRA_BI_PAGES).
            if dtb_pa != 0 && off + BOOTINFO_HEADER_BYTES + sz8 <= extra_cap {
                unsafe {
                    *ep.add(off / 8) = 6; // SEL4_BOOTINFO_HEADER_FDT
                    *ep.add(off / 8 + 1) = (BOOTINFO_HEADER_BYTES + sz8) as u64;
                    let dst = (ep as *mut u8).add(off + BOOTINFO_HEADER_BYTES);
                    let src = dtb_pa as *const u8;
                    for i in 0..dtb_sz as usize { *dst.add(i) = core::ptr::read_volatile(src.add(i)); }
                    for i in dtb_sz as usize..sz8 { *dst.add(i) = 0; }
                }
                off += BOOTINFO_HEADER_BYTES + sz8;
            }
        }
        if payload_pages != 0 {
            if off + BOOTINFO_HEADER_BYTES + 24 <= extra_cap {
                unsafe {
                    *ep.add(off / 8) = EASY_BOOTINFO_PAYLOAD;
                    *ep.add(off / 8 + 1) = (BOOTINFO_HEADER_BYTES + 24) as u64;
                    *ep.add(off / 8 + 2) = payload_slot;
                    *ep.add(off / 8 + 3) = payload_pages;
                    *ep.add(off / 8 + 4) = payload_size;
                }
                off += BOOTINFO_HEADER_BYTES + 24;
            }
        }
        // seL4 `extraLen` is the total length of the valid chunks; there is no
        // zero-length terminator entry (parsers iterate while off < extraLen).
        if off == 0 {
            unsafe {
                *ep.add(0) = 0;
                *ep.add(1) = BOOTINFO_HEADER_BYTES as u64;
            }
            off = BOOTINFO_HEADER_BYTES;
        }
        extra_len = off as u64;
    }

    // ---- SchedControl caps: one per core (seL4 init_sched_control) ----
    let schedcontrol_start = slot;
    let ncpus = crate::smp::MAX_CPUS; // seL4 numNodes = CONFIG_MAX_NUM_NODES
    for core in 0..ncpus.min(crate::sched::MAX_CORES) {
        if crate::sched::give_cap_at(t, slot as usize, ObjKind::SchedControl(core as u64), Rights::ALL, 0).is_some() {
            slot += 1;
        }
    }
    let schedcontrol_end = slot;

    // ---- User image frames: the root task's ELF physical pages (seL4
    // userImageFrames). Frame caps are granted for every page of the image's
    // backing range. seL4's `slot_pos_cur` allocator places image caps
    // sequentially after the untyped/schedcontrol caps, and the `empty` range
    // starts right after them (no overlap).
    let mut img_slot = slot as usize;
    let user_image_frames_start = img_slot as u64;
    if let Some((phys_base, pages)) = crate::boot_task::root_image_phys() {
        for p in 0..pages {
            let pa = phys_base + p * 0x1000;
            match object::create_frame_at(pa, 4096, false) {
                Some(fid) => {
                    let cap = Cap::new(ObjKind::Frame(fid), Rights::ALL, 0);
                    if !crate::sched::give_cap_raw(t, img_slot, cap) { let _ = object::destroy(fid); break; }
                    img_slot += 1;
                }
                None => break,
            }
        }
    }
    let user_image_frames_end = img_slot as u64;
    // ---- User image paging structures (seL4 userImagePaging): PageTable caps
    // for the page tables that map the image range, at each level.
    let user_image_paging_start = img_slot as u64;
    {
        let root = root_cr3;
        let mut vas: [(u64, u64); 128] = [(0, 0); 128]; // (pa, level)
        let mut nv = 0usize;
        let mut add_va = |pa: u64, level: u64| {
            for k in 0..nv { if vas[k].0 == pa { return; } }
            if nv < vas.len() { vas[nv] = (pa, level); nv += 1; }
        };
        if let Some((vbase, vpages)) = crate::boot_task::root_image_va() {
            // seL4 walks every image page's page tables (no arbitrary 64-page cap).
            for p in 0..vpages {
                let va = vbase + p * 0x1000;
                for level in 0..4u64 {
                    if let Some(pa) = crate::arch::pt_table_at(root, level, va) { add_va(pa, level); }
                }
            }
        }
        for k in 0..nv {
            if let Some(pid) = object::pagetable_object_by_pa(vas[k].0, vas[k].1) {
                let cap = Cap::new(ObjKind::PageTable(pid), Rights::ALL, 0);
                if crate::sched::give_cap_raw(t, img_slot, cap) { img_slot += 1; }
            }
        }
    }
    let user_image_paging_end = img_slot as u64;
    slot = img_slot as u64;

    // ---- Write BootInfo ----
    let bi = bi_phys as *mut u64;
    unsafe {
        *bi.add(BI_EXTRA_LEN) = extra_len;
        *bi.add(BI_NODE_ID) = 0;
        *bi.add(BI_NUM_NODES) = ncpus as u64;
        // seL4: x86KSnumIOPTLevels = 0 when no IOMMU (DMAR) is present;
        // otherwise the number of second-level translation levels easyos's
        // 4-level I/O page tables use (root + PDPT + PD + PT).
        #[cfg(target_arch = "x86_64")]
        { *bi.add(BI_NUM_IOPT_LEVELS) = if crate::acpi::dmar_count() > 0 { 4 } else { 0 }; }
        #[cfg(not(target_arch = "x86_64"))]
        { *bi.add(BI_NUM_IOPT_LEVELS) = 0; }
        *bi.add(BI_IPC_BUFFER) = ipb_va;
        *bi.add(BI_EMPTY) = slot;
        *bi.add(BI_EMPTY + 1) = 1u64 << ROOT_CNODE_SIZE_BITS;
        *bi.add(BI_SHARED_FRAMES) = 0;
        *bi.add(BI_SHARED_FRAMES + 1) = 0;
        *bi.add(BI_USER_IMAGE_FRAMES) = user_image_frames_start;
        *bi.add(BI_USER_IMAGE_FRAMES + 1) = user_image_frames_end;
        *bi.add(BI_USER_IMAGE_PAGING) = user_image_paging_start;
        *bi.add(BI_USER_IMAGE_PAGING + 1) = user_image_paging_end;
        *bi.add(BI_IO_SPACE_CAPS) = 0;
        *bi.add(BI_IO_SPACE_CAPS + 1) = 0;
        *bi.add(BI_EXTRA_BI_PAGES) = extra_slot;
        *bi.add(BI_EXTRA_BI_PAGES + 1) = extra_slot_end;
        *bi.add(BI_INIT_THREAD_CNODE_SIZE_BITS) = ROOT_CNODE_SIZE_BITS as u64;
        *bi.add(BI_INIT_THREAD_DOMAIN) = 0;
        *bi.add(BI_SCHEDCONTROL) = schedcontrol_start;
        *bi.add(BI_SCHEDCONTROL + 1) = schedcontrol_end;
        *bi.add(BI_UNTYPED) = untyped_start;
        *bi.add(BI_UNTYPED + 1) = untyped_end;
        for i in 0..untyped_count {
            let (paddr, bits, dev) = untyped_list[i];
            *bi.add(BI_UNTYPED_LIST + i * 2) = paddr;
            *bi.add(BI_UNTYPED_LIST + i * 2 + 1) = (bits as u64) | ((dev as u64) << 8);
        }
    }
    // Initial thread registers: PC = entry, SP = stack top, capRegister = bootinfo VA.
    {
        let entry = crate::sched::task_ref(t).entry;
        let sp = crate::sched::task_ref(t).user_rsp;
        let mut regs = [0u64; crate::arch::TRAP_WORDS];
        #[cfg(target_arch = "x86_64")]
        {
            regs[crate::regs::FAULT_IP] = entry; // rip
            regs[crate::regs::SP] = sp;          // rsp
            regs[crate::regs::FLAGS] = 0x202;    // rflags
            regs[crate::regs::CAP_REG] = bi_va;  // rdi
        }
        #[cfg(target_arch = "aarch64")]
        {
            regs[crate::regs::FAULT_IP] = entry; // elr
            regs[crate::regs::SP] = sp;          // sp_el0
            regs[crate::regs::FLAGS] = 0;        // spsr: EL0t
            regs[crate::regs::CAP_REG] = bi_va;  // x0
        }
        #[cfg(target_arch = "riscv64")]
        {
            regs[crate::regs::FAULT_IP] = entry; // mepc
            regs[crate::regs::SP] = sp;          // sp
            regs[crate::regs::CAP_REG] = bi_va;  // a0
        }
        let tt = crate::sched::task_mut(t);
        tt.regs = regs;
        tt.regs_valid = true;
        tt.entry = entry;
        tt.user_rsp = sp;
        tt.state = crate::sched::ST_RUNNABLE;
    }
    for i in 0..untyped_count {
        let (paddr, bits, _) = untyped_list[i];
        puts("[mk]   untyped[");
        crate::serial::write_u32(i as u32);
        puts("] paddr="); crate::serial::write_hex(paddr);
        puts(" bits="); crate::serial::write_u32(bits as u32);
        puts("\n");
    }
    puts("[mk]   seL4 root task boot: untyped caps=");
    crate::serial::write_u32(untyped_count as u32);
    puts(" bootinfo=");
    crate::serial::write_hex(bi_va);
    puts("\n");
    true
}

pub fn spawn_root_task(paddr: u64, size: u64) -> Option<(usize, Option<(u64, usize)>)> {
    let size_us = size as usize;
    unsafe {
        let is_fs = crate::cpio_ro::is_fs(paddr, size_us);
        let init_img: Option<(*const u8, usize)> = if is_fs {
            puts("[mk]   cpio initramfs; locating /init\n");
            crate::cpio_ro::find_init(paddr, size_us)
        } else {
            Some((paddr as *const u8, size_us))
        };
        let archive = if is_fs { Some((paddr, size_us)) } else { None };
        let (ptr, len) = init_img?;
        let img = core::slice::from_raw_parts(ptr, len);
        let t = crate::sched::spawn(img)?;
        puts("[mk]   spawned root task init tid=");
        crate::serial::write_u32(t as u32);
        puts("\n");
        Some((t, archive))
    }
}

#[allow(dead_code)]
pub fn load_and_run(paddr: u64, size: u64) -> bool {
    let (t, archive) = match spawn_root_task(paddr, size) { Some(v) => v, None => return false };
    if !grant_root_caps(t, archive, &[], paddr, size) { return false; }
    crate::sched::set_persistent();
    crate::sched::run();
    true
}

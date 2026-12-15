#![no_std]
#![no_main]

extern crate alloc;

use core::panic::PanicInfo;

mod arch;

// Arch modules re-exported at the crate root so crate::<name> still resolves
// (they live under arch::<target> now).
#[cfg(target_arch = "x86_64")]
pub(crate) use arch::x86_64::{arch_asm, boot, acpi, ioapic, cpu, paging, percpu, smp, gdt, idt, timer, serial, user, vmx, vmm, platform};

#[cfg(target_arch = "aarch64")]
pub(crate) use arch::aarch64::{arch_asm, boot, acpi, ioapic, cpu, paging, percpu, smp, gdt, idt, timer, serial, user, vmx, vmm, platform};
mod cpio_ro;
mod cap;
mod clock;
mod syscall;
mod sync;
mod elf;
mod fdt;
mod heap;
mod ipc;
mod object;
mod pmm;
mod sched;
use cap::{CapTable, ObjKind, Rights};
use ipc::{Endpoint, Message};

fn pass(cond: bool, name: &str) {
    if cond {
        serial::write_str("[mk]   PASS ");
        serial::write_str(name);
        serial::write_str("\n");
    } else {
        serial::write_str("[mk]   FAIL ");
        serial::write_str(name);
        serial::write_str("\n");
    }
}

/// after the scheduler round finishes.

/// after the scheduler round finishes.

#[no_mangle]
pub extern "C" fn kmain(start_info: u64) -> ! {
    serial::init();
    serial::write_str("\n");
    serial::write_str("[mk] Rust microkernel M0 booting on qemu -machine microvm\n");
    serial::write_str("[mk] long mode + identity map (1 GiB, 2 MiB pages) OK\n");
    serial::write_str("RUST-MK-OK\n\n");

    // ---- M2a: parse PVH boot info / memory map ----
    serial::write_str("[mk] M2a: PVH boot info / memory map\n");
    let si = unsafe { &*(start_info as *const boot::HvmStartInfo) };
    let bootstrap_mod: Option<(u64, u64)> = boot::module(start_info, 0); // captured early (start_info low page is only identity-mapped before paging setup)
    serial::write_str("[mk]   hvm_start_info @ ");
    serial::write_hex(start_info);
    serial::write_str(" magic=");
    serial::write_hex(si.magic as u64);
    serial::write_str(" memmap_entries=");
    serial::write_u32(si.memmap_entries);
    serial::write_str("\n");

    let mut ram_total = 0u64;
    let mut ram_regions = 0;
    boot::for_each_ram(start_info, |addr, size| {
        serial::write_str("[mk]   RAM ");
        serial::write_hex(addr);
        serial::write_str(" + ");
        serial::write_hex(size);
        serial::write_str("\n");
        ram_total += size;
        ram_regions += 1;
    });
    serial::write_str("[mk]   RAM regions=");
    serial::write_u32(ram_regions as u32);
    serial::write_str(" total=");
    serial::write_u64(ram_total);
    serial::write_str(" bytes\n");
    pass(ram_regions >= 1 && ram_total >= (64 << 20), "PVH memory map reports RAM");

    // ---- M2b: physical frame allocator + kernel heap ----
    serial::write_str("[mk] M2b: physical page allocator + heap\n");
    pmm::init(start_info);
    // Carve a boot untyped pool (root-task memory) for kernel-internal image
    // regions, so boot allocation is untyped-backed rather than ad-hoc.
    object::init_boot_untyped(65536); // 256 MiB boot pool (boot image regions only)
    pmm::report();
    // The bootloader set up a fixed 1 GiB identity map. Now that PMM knows the real
    // RAM extent, extend the LIVE boot CR3 to cover all managed RAM (> 1 GiB), so
    // the kernel can dereference/zero every frame it hands out (large guest RAM).
    {
        let top = pmm::ram_top();
        if top > (1u64 << 30) {
            let cr3 = paging::read_cr3() & !0xfff;
            paging::map_identity_range(cr3, 1u64 << 30, top);
            serial::write_str("[mk]   extended identity map to RAM top=");
            serial::write_u64(top);
            serial::write_str("\n");
        }
    }
    let (free0, _) = pmm::stats();
    pass(free0 > 1000, "PMM has free frames");

    // Device-tree platform discovery — INTEGRATED into the real platform path.
    // platform::init(dtb) enumerates virtio-mmio slots from a bootloader-supplied
    // device tree, falling back to the fixed build-time window when there is none.
    // On this x86 microvm boot::dtb() is None (ACPI/PVH), so we (1) verify the
    // fallback path yields the fixed window, and (2) drive the real init() with a
    // spec-shaped DTB to prove the integrated device-tree path actually reconfigures
    // slot enumeration, then restore the fixed source for the rest of the boot.
    {
        // Boot-path initialisation (what boot.rs would supply): no DTB on x86.
        let from_dtb = platform::init(boot::dtb(start_info));
        let fixed_ok = !from_dtb
            && platform::source() == platform::Source::Fixed
            && platform::slot_window(0) == Some((platform::MMIO_BASE, platform::MMIO_STRIDE));

        // Now drive the integrated path with a real DTB blob.
        let dtb = build_test_dtb();
        let dtb_ok = platform::init(Some(&dtb[..]))
            && platform::source() == platform::Source::DeviceTree
            && platform::slot_window(0) == Some((0x0a00_0000, 0x200));

        // Restore the fixed source for the remaining boot (real devices live there).
        platform::init(boot::dtb(start_info));

        serial::write_str("[mk]   platform: dtb_slots source=DeviceTree, fallback source=Fixed\n");
        pass(
            fixed_ok && dtb_ok,
            "device-tree platform: boot falls back to fixed window, and platform::init(dtb) enumerates slots from the tree",
        );
    }

    let a = pmm::alloc_frame();
    let b = pmm::alloc_frame();
    pass(a.is_some() && b.is_some() && a != b, "alloc_frame returns distinct frames");
    if let (Some(x), Some(y)) = (a, b) {
        pmm::free_frame(x);
        pmm::free_frame(y);
    }

    let contig = pmm::alloc_contiguous(16);
    pass(contig.is_some(), "alloc_contiguous(16) succeeds");
    if let Some(c) = contig {
        pmm::free_frame(c); // free first frame only; fine for the demo
    }

    pass(heap::selftest(), "heap alloc: Box + Vec(1000) round-trip");

    // Free-list heap steady state: repeatedly alloc+free many blocks; the pooled
    // free-list must absorb the churn so the PMM free-frame count does NOT grow
    // unbounded (unlike a bump allocator, which would leak every block). This is the
    // key property a reclaiming heap must have.
    {
        use alloc::boxed::Box;
        let (free_before, _) = pmm::stats();
        // Warm up: allocate a working set, then free it — establishes pooled blocks.
        for _ in 0..2000 {
            let b = Box::new(0xABCDu64);
            core::hint::black_box(&*b);
            drop(b);
        }
        let (free_after, _) = pmm::stats();
        let pooled_after = heap::pooled_blocks();
        // A second identical batch must reuse pooled blocks: PMM free count stays
        // essentially constant (allow a tiny slack for the Vec-growing paths).
        for _ in 0..2000 {
            let b = Box::new(0x1234u64);
            core::hint::black_box(&*b);
            drop(b);
        }
        let (free_after2, _) = pmm::stats();
        serial::write_str("[mk]   heap steady: free_before=");
        serial::write_u32(free_before as u32);
        serial::write_str(" after_warm=");
        serial::write_u32(free_after as u32);
        serial::write_str(" after_2nd=");
        serial::write_u32(free_after2 as u32);
        serial::write_str(" pooled=");
        serial::write_u32(pooled_after as u32);
        serial::write_str("\n");
        // The 2nd batch must not consume more PMM frames than the warm batch left
        // (it reuses the pooled free list) — i.e. no per-iteration growth.
        pass(
            pooled_after > 0 && free_after2 + 8 >= free_after,
            "heap free-list: repeated alloc/free reuses pooled blocks (steady PMM frame count, no leak)",
        );
    }
    pmm::report();

    // GDT/TSS + IDT must be live BEFORE bringing up APs: the AP trampoline loads
    // our permanent GDT and APs install per-core TSS entries in it.
    gdt::init();
    idt::init();
    cpu::enable_fpu();
    // Report optional MMU/TLB features + exact CPU identity so the CI log records
    // what the runner CPU actually is (PGE/PCID/INVPCID are runtime-gated; the
    // vendor + signature lets us reproduce CPU-specific bugs on a fixed model).
    {
        let (vb, sig) = cpu::cpu_identity();
        serial::write_str("[mk] CPU: ");
        for &b in vb.iter() { serial::write_byte(b); }
        serial::write_str(" sig=0x");
        serial::write_hex(sig as u64);
        serial::write_str(" PGE=");
        serial::write_u32(cpu::has_pge() as u32);
        serial::write_str(" PCID=");
        serial::write_u32(cpu::has_pcid() as u32);
        serial::write_str(" INVPCID=");
        serial::write_u32(cpu::has_invpcid() as u32);
        serial::write_str("\n");
    }
    smp::set_gs_core(0);
    // Program the syscall/sysret fastpath MSRs (single biggest per-syscall win:
    // `int 0x80` is a KVM VM-exit, `syscall` is not). Both entry paths dispatch
    // to the same handler; userland opts into `syscall` where available.
    unsafe {
        let sc_ok = cpu::has_syscall();
        cpu::SYSCALL_ENABLED.store(sc_ok, core::sync::atomic::Ordering::Relaxed);
        if sc_ok {
            extern "C" { fn syscall_entry(); }
            cpu::init_syscall_msrs(syscall_entry as u64);
        }
        serial::write_str("[mk] SYSCALL=");
        serial::write_u32(sc_ok as u32);
        serial::write_str("\n");
    }
    // Program the PIT at 100 Hz and enable interrupts for preemption.
    timer::init(100);
    clock::init(100);
    serial::write_str("[mk]   PIT @100Hz, IRQ0 -> vector 0x20, interrupts enabled\n");

    // IOAPIC: device-IRQ routing for ring-3 drivers (device as a capability). A
    // driver binds a GSI to a Notification (irq_bind); we route that GSI to
    // vector 0x40+gsi so the ISR delivers it. Initialised here, after the IDT/
    // paging are up.
    ioapic::init();

    // Declarative desktop mode: if the boot cmdline requests it, declare the
    // desktop in a manifest and let ring-3 init activate it (never returns).

    {
        // Product kernel: load the bootstrap image from a PVH boot module (qemu
        // `-initrd`, or any PVH bootloader-provided module) and run it. The kernel
        // embeds NO user programs; the bootstrap (init) then loads all services
        // from the rootfs. This is the Linux/Genode/seL4 model: kernel is just the
        // kernel; userland arrives as a separate module.
        serial::write_str("[mk] product boot: loading bootstrap from PVH module\n");
        match bootstrap_mod {
            Some((paddr, size)) => {
                let size = size as usize;
                serial::write_str("[mk]   bootstrap module paddr=");
                serial::write_hex(paddr);
                serial::write_str(" size=");
                serial::write_u64(size as u64);
                serial::write_str("\n");
                // The module is a standard CPIO (newc) initramfs — the same format
                // the Linux kernel and seL4's elfloader use — or a raw ELF for the
                // minimal "boot one program" case. CPIO is a flat self-describing
                // record stream (no filesystem); the kernel only walks records to
                // locate the root-task ELF. All other files are extracted by
                // bootinit in userspace from the same archive. The kernel knows no
                // filesystem format.
                let is_fs = crate::cpio_ro::is_fs(paddr, size);
                let init_img: Option<(*const u8, usize)> = if is_fs {
                    serial::write_str("[mk]   cpio initramfs; locating /init\n");
                    crate::cpio_ro::find_init(paddr, size)
                } else {
                    Some((paddr as *const u8, size))
                };
                let archive = is_fs;
                match init_img {
                    Some((ptr, len)) => {
                        let img = unsafe { core::slice::from_raw_parts(ptr, len) };
                        match sched::spawn(img) {
                            Some(t) => {
                                serial::write_str("[mk]   spawned root task init tid=");
                                serial::write_u32(t as u32);
                                serial::write_str("\n");
                                // seL4 model: hand the root task the boot image(s) and
                                // nothing else. For an archive (easyfs/cpio) copy it
                                // into a SharedRegion granted to init so init parses it
                                // and loads blk/fs/etc. itself — in userspace.
                                if archive {
                                    // Layout the granted region as: [u64 module_size][archive bytes].
                                    // bootinit reads the exact byte length from offset 0 (a CPIO
                                    // archive is self-terminating, but the mapped region is
                                    // page-rounded, so the length lets bootinit bound its walk
                                    // without knowing page counts or guessing).
                                    let pages = (size + 8 + 4095) / 4096;
                                    if let Some(rgn) = object::create_region(pages) {
                                        if let Some((phys, _)) = object::region_info(rgn) {
                                            unsafe {
                                                core::ptr::write_unaligned(phys as *mut u64, size as u64);
                                                core::ptr::copy_nonoverlapping(paddr as *const u8, (phys + 8) as *mut u8, size);
                                            }
                                            let _ = sched::give_cap(t, ObjKind::SharedRegion(rgn), Rights::READ | Rights::WRITE, 0);
                                            serial::write_str("[mk]   granted boot archive region to init (size@0)\n");
                                        }
                                    }
                                }
                                // seL4 model: NO endpoint numbers. Mint real Endpoint
                                // OBJECTS and grant bootinit caps to them, in a fixed
                                // order (nth). bootinit discovers them via
                                // find_endpoint_nth(k) and forwards caps by objid.
                                //   nth0=blk_req nth1=blk_rep nth2=fs_req nth3=fs_rep nth4=init_ctl
                                for _ in 0..5 {
                                    if let Some(id) = object::create(object::ObjType::Endpoint) {
                                        let _ = sched::give_cap(t, ObjKind::Endpoint(id), Rights::SEND | Rights::RECV | Rights::GRANT, 0);
                                    }
                                }
                                serial::write_str("[mk]   granted root task service endpoint caps\n");
                                sched::set_persistent();
                                sched::run();
                            }
                            None => serial::write_str("[mk] PANIC: bootstrap is not a loadable ELF\n"),
                        }
                    }
                    None => serial::write_str("[mk] PANIC: initramfs has no /init\n"),
                }
            }
            None => {
                serial::write_str("[mk] no PVH module present; provide bootstrap via -initrd\n");
            }
        }
    }

    serial::write_str("\nRUST-MK-M1-OK\n");

    loop {
        { #[cfg(target_arch="x86_64")] unsafe { core::arch::asm!("hlt", options(nomem, nostack)) };
                 #[cfg(target_arch="aarch64")] unsafe { core::arch::asm!("wfe", options(nomem, nostack)) }; }
    }
}
/// Build a minimal valid flattened device tree (DTB) for the platform test.
fn build_test_dtb() -> [u8; 512] {
    let mut b = [0u8; 512];
    // ---- header (40 bytes) ----
    let be32 = |b: &mut [u8; 512], o: usize, v: u32| {
        b[o] = (v >> 24) as u8; b[o+1] = (v >> 16) as u8; b[o+2] = (v >> 8) as u8; b[o+3] = v as u8;
    };
    // strings block content: "compatible\0reg\0" placed after struct+rsvmap.
    // We'll lay out: header(0..40), rsvmap(40..56), struct(56..), strings after.
    let off_rsvmap = 40usize;
    let off_struct = 56usize;

    // struct block
    let mut s = [0u8; 256];
    let mut w = 0usize;
    let tok = |s: &mut [u8;256], w: &mut usize, v: u32| { s[*w]=(v>>24)as u8; s[*w+1]=(v>>16)as u8; s[*w+2]=(v>>8)as u8; s[*w+3]=v as u8; *w+=4; };
    // BEGIN_NODE root: name "\0"
    tok(&mut s, &mut w, 0x0000_0001); s[w]=0; w+=1; while w%4!=0 { s[w]=0; w+=1; }
    // child BEGIN_NODE "virtio@a000000\0"
    tok(&mut s, &mut w, 0x0000_0001);
    let name = b"virtio@a000000\0";
    for &c in name { s[w]=c; w+=1; } while w%4!=0 { s[w]=0; w+=1; }
    // prop compatible="virtio,mmio"  (nameoff points into strings: 0)
    let compat = b"virtio,mmio\0";
    tok(&mut s, &mut w, 0x0000_0003);
    tok(&mut s, &mut w, compat.len() as u32); // len
    tok(&mut s, &mut w, 0);                   // nameoff=0 -> "compatible"
    for &c in compat { s[w]=c; w+=1; } while w%4!=0 { s[w]=0; w+=1; }
    // prop reg = <0x0a000000 0x200> as 2 cells base + 2 cells size
    tok(&mut s, &mut w, 0x0000_0003);
    tok(&mut s, &mut w, 16);                    // len
    tok(&mut s, &mut w, 11);                    // nameoff=11 -> "reg" (after "compatible\0")
    tok(&mut s, &mut w, 0x0000_0000);           // base hi
    tok(&mut s, &mut w, 0x0a00_0000);           // base lo
    tok(&mut s, &mut w, 0x0000_0000);           // size hi
    tok(&mut s, &mut w, 0x0000_0200);           // size lo
    // END_NODE child, END_NODE root, END
    tok(&mut s, &mut w, 0x0000_0002);
    tok(&mut s, &mut w, 0x0000_0002);
    tok(&mut s, &mut w, 0x0000_0004);
    let struct_len = w;

    let off_strings = off_struct + struct_len;
    // copy struct into b
    b[off_struct..off_struct+struct_len].copy_from_slice(&s[..struct_len]);
    // strings block: "compatible\0reg\0" (nameoff 0 = "compatible", 11 = "reg")
    let mut so = off_strings;
    for &c in b"compatible\0reg\0" { b[so]=c; so+=1; }
    let total = so;

    // header
    be32(&mut b, 0, 0xd00d_feed);
    be32(&mut b, 4, total as u32);
    be32(&mut b, 8, off_struct as u32);
    be32(&mut b, 12, off_strings as u32);
    be32(&mut b, 16, off_rsvmap as u32);
    be32(&mut b, 20, 17); // version
    be32(&mut b, 24, 16); // last_comp_version
    b
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    serial::write_str("[mk] PANIC: ");
    if let Some(loc) = info.location() {
        serial::write_str(loc.file());
        serial::write_str(":");
        serial::write_u32(loc.line());
        serial::write_str(" ");
    }
    if let Some(msg) = info.message().as_str() {
        serial::write_str(msg);
    }
    serial::write_str("\n");
    loop {
        { #[cfg(target_arch="x86_64")] unsafe { core::arch::asm!("hlt", options(nomem, nostack)) };
                 #[cfg(target_arch="aarch64")] unsafe { core::arch::asm!("wfe", options(nomem, nostack)) }; }
    }
}
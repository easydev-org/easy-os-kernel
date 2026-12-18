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
#[cfg(target_arch = "riscv64")]
pub(crate) use arch::riscv64::{arch_asm, boot, acpi, ioapic, cpu, paging, percpu, smp, gdt, idt, timer, serial, user, vmx, vmm, platform};
mod boot_task;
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

    // Platform (virtio-mmio slot enumeration) initialisation.
    platform::init(boot::dtb(start_info));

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
    // ---- SMP: x86 enumerates CPUs via ACPI MADT and starts APs via INIT-SIPI.
    // (aarch64/riscv APs enter their own per-core path directly from the reset
    // vector and are released by their arch kmain once the scheduler is ready.)
    #[cfg(target_arch = "x86_64")]
    {
        // ---- SMP: enumerate CPUs (ACPI MADT), enable LAPIC, start APs ----
        let rsdp = boot::rsdp_addr(start_info);
        acpi::probe_topology(rsdp);
        let n = acpi::topo_count();
        if n > 0 {
            smp::map_lapic();
            smp::enable_lapic();
            let apic = smp::apic_id_from_lapic().unwrap_or(0xff);
            let ids = acpi::topo_ids();
            let launched = smp::bring_up(&ids[..n], apic);
            smp::AP_GO.store(true, core::sync::atomic::Ordering::SeqCst);
            for _ in 0..80_000_000u64 { core::hint::spin_loop(); }
            let online = smp::AP_COUNT.load(core::sync::atomic::Ordering::SeqCst);
            serial::write_str("[mk] SMP: cpus=");
            serial::write_u32(n as u32);
            serial::write_str(" APs launched=");
            serial::write_u32(launched as u32);
            serial::write_str(" online=");
            serial::write_u32(online as u32);
            serial::write_str("\n");
        }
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

    loop { crate::arch::idle_halt(); }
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
    loop { crate::arch::idle_halt(); }
}
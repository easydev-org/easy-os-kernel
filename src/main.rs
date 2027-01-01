#![no_std]
#![allow(bad_asm_style)]
#![allow(unused_unsafe)]
#![no_main]

extern crate alloc;

use core::panic::PanicInfo;

/// Compile-time printing switch (seL4 CONFIG_PRINTING): build with
/// `--cfg easyos_no_printing` (or set this to false) to compile out all
/// kernel serial output / debug printing.
pub const PRINTING: bool = !cfg!(easyos_no_printing);

#[path = "../abi/src/abi_consts.rs"]
#[allow(dead_code)]
mod abi;
mod regs;
mod cspace;
mod ipc_buf;
mod arch;
mod extension;

// Arch modules re-exported at the crate root so crate::<name> still resolves
// (they live under arch::<target> now).
#[cfg(target_arch = "x86_64")]
pub(crate) use arch::x86_64::{boot, acpi, ioapic, cpu, paging, percpu, smp, gdt, idt, timer, serial, user, vmm, platform};

#[cfg(target_arch = "aarch64")]
pub(crate) use arch::aarch64::{boot, acpi, ioapic, cpu, paging, smp, gdt, idt, timer, serial, user, vmm, platform};
#[cfg(target_arch = "riscv64")]
pub(crate) use arch::riscv64::{boot, acpi, ioapic, cpu, paging, smp, gdt, idt, timer, serial, user, platform};
#[cfg(target_arch = "riscv64")]
pub(crate) use extension::riscv64::vmm;
mod boot_task;
mod cpio_ro;
mod cap;
mod clock;
mod syscall;
mod sync;
mod elf;
mod error;
mod fdt;
mod heap;
mod object;
mod pmm;
mod pagetable;
mod sched;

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
    #[cfg(target_arch = "x86_64")]
    crate::boot_task::set_pvh_start_info(start_info);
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
    pmm::report();
    // The bootloader set up a fixed 1 GiB identity map. Now that PMM knows the real
    // RAM extent, extend the LIVE boot CR3 to cover all managed RAM (> 1 GiB), so
    // the kernel can dereference/zero every frame it hands out (large guest RAM).
    // Must run BEFORE ACPI table reservation: with >1 GiB RAM QEMU places the
    // ACPI tables above 1 GiB, and reserve_tables reads them through the
    // identity map (issue #42).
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
    // Reserve the ACPI table pages right after the identity map covers them and
    // before any other kernel/user allocation can reuse those frames.
    #[cfg(target_arch = "x86_64")]
    {
        acpi::reserve_tables(boot::rsdp_addr(start_info));
    }
    // Reserve a small static pool of frames for the kernel's own metadata
    // (TCBs, kernel stacks, page-table tables) before user memory is handed out.
    pmm::init_kernel_pool(1024);
    // Object bookkeeping (Entry region) is carved once from kernel untyped
    // memory (the PMM reserve kept out of the root task's untyped caps).
    if !object::init_object_table() { serial::write_str("[mk] PANIC: object table region alloc failed\n"); }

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
        #[cfg(target_arch = "x86_64")]
        {
            serial::write_str(" FSGSBASE=");
            serial::write_u32(cpu::fsgsbase_enabled() as u32);
        }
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
            cpu::init_syscall_msrs(syscall_entry as *const () as u64);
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
        acpi::parse_dmar(rsdp);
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
            // seL4 apic_init: enable the BSP's LAPIC timer in TSC-deadline mode
            // (vector 0x20, one-shot; setNextInterrupt programs the deadline).
            smp::enable_lapic_timer(0x20);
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
    // seL4 tsc_init: resolve the TSC frequency (CPUID/MSR, else PIT-measured)
    // before the BootInfo extra chunk (X86_TSC_FREQ) is emitted.
    #[cfg(target_arch = "x86_64")]
    {
        let hz = cpu::tsc_hz();
        serial::write_str("[mk]   TSC frequency ");
        serial::write_u32((hz / 1_000_000) as u32);
        serial::write_str(" MHz\n");
    }
    // seL4 `setIRQState(IRQTimer, KERNEL_TIMER_IRQ)`: reserve the kernel timer
    // interrupt line so ring 3 can never issue an IRQ handler for it. x86 uses
    // the PIT on IRQ0; aarch64 qemu-virt uses the EL1 physical timer PPI 30.
    #[cfg(target_arch = "x86_64")]
    object::irq_reserve_timer(0);
    #[cfg(target_arch = "x86_64")]
    {
        // seL4 init_irqs: `setIRQState(IRQReserved, irq_iommu)` when an IOMMU
        // is present (irq_iommu = int_iommu - 0x20 = 124, vector 0x9c).
        if acpi::dmar_count() > 0 {
            object::irq_reserve_timer((crate::arch::x86_64::iommu::INT_IOMMU - 0x20) as u8);
        }
    }
    #[cfg(target_arch = "aarch64")]
    object::irq_reserve_timer(30);
    #[cfg(target_arch = "riscv64")]
    {
        // seL4 riscv platform_gen.h: KERNEL_TIMER_IRQ follows PLIC_MAX_IRQ=95
        // (and the two IPIs in SMP builds): 96 in UP builds, 98 in SMP.
        let timer_irq: u8 = if cfg!(easyos_up) { 96 } else { 98 };
        object::irq_reserve_timer(timer_irq);
        if !cfg!(easyos_up) {
            object::irq_reserve_timer(96); // IPI 0
            object::irq_reserve_timer(97); // IPI 1
        }
    }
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
        // Product kernel: spawn the bootstrap image from a PVH boot module
        // (qemu `-initrd`, or any PVH bootloader-provided module). The kernel
        // embeds NO user programs. The bootstrap (init) gets:
        //   * one Untyped capability covering all RAM the kernel does not keep
        //     for itself (seL4: all memory comes from untyped caps),
        //   * a Root capability (kernel-root invocations),
        //   * the boot archive as a SharedRegion (cpio initramfs only),
        //   * a read-only bootinfo page at user::STARTUP_VA describing them.
        serial::write_str("[mk] product boot: loading bootstrap from PVH module\n");
        match bootstrap_mod {
            Some((paddr, size)) => {
                serial::write_str("[mk]   bootstrap module paddr=");
                serial::write_hex(paddr);
                serial::write_str(" size=");
                serial::write_u64(size as u64);
                serial::write_str("\n");
                match crate::boot_task::spawn_root_task(paddr, size) {
                    Some(t) => {
                        if crate::boot_task::grant_root_caps(t) {
                            sched::set_persistent();
                            sched::run();
                            serial::write_str("[mk] scheduler: all user tasks exited; halting\n");
                        } else {
                            serial::write_str("[mk] PANIC: root capabilities grant failed\n");
                        }
                    }
                    None => serial::write_str("[mk] PANIC: bootstrap is not a loadable ELF\n"),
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

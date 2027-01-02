ENTRY(_start32)
/* seL4 x86_64 layout (issue #46):
 *   - .boot (the PVH stub) stays at physical 0x100000 so the ELF entry point
 *     is a 32-bit PVH physical address;
 *   - the Rust kernel image is linked at KERNEL_ELF_BASE = PPTR_TOP + 0x100000
 *     = 0xffffffff80100000 (PML4[511], PDPT[510]) with LMA = VMA - PPTR_TOP;
 *   - physical memory is direct-mapped at PPTR_BASE = 0xffffff8000000000
 *     (PML4[511], PDPT[0..509]): ptrFromPAddr(pa) = PPTR_BASE + pa;
 *   - user VSpaces copy only the kernel PML4 entries (copyGlobalMappings:
 *     510 = per-VSpace metadata / TLB bitmap slot, 511 = kernel window),
 *     leaving PML4[0..509] entirely to user mappings. */
__kbase = 0xFFFFFFFF80000000;   /* seL4 PPTR_TOP (KERNEL_ELF_BASE = PPTR_TOP + 0x100000 maps paddr 1M) */
__pbase = 0xFFFFFF8000000000;   /* seL4 PPTR_BASE: direct map (PML4[511]) */
SECTIONS {
  . = 0x100000;
  .note.Xen : { KEEP(*(.note.Xen)) }
  . = ALIGN(4096);
  .boot : { *(.boot) }
  . = ALIGN(4096);
  __boot_end = .;

  . = __kbase + 0x200000;       /* .text at physical 2 MiB = PPTR_TOP + LMA */

  .text : AT(ADDR(.text) - __kbase) { *(.text .text.*) }

  /* AP bring-up trampoline: copied to 0x8000 at runtime before SIPI. */
  .trampoline : AT(ADDR(.trampoline) - __kbase) {
    __trampoline_start = .;
    KEEP(*(.trampoline))
    __trampoline_end = .;
  }
  .rodata : AT(ADDR(.rodata) - __kbase) { *(.rodata .rodata.*) }
  .data : AT(ADDR(.data) - __kbase) { *(.data .data.*) }

  .bss : AT(ADDR(.bss) - __kbase) {
    __bss_start = .;
    *(.bss .bss.*)
    *(COMMON)
    __bss_end = .;
  }

  . = ALIGN(4096);
  __kernel_end = .;

  /DISCARD/ : {
    *(.comment)
    *(.eh_frame)
    *(.note.GNU-stack)
  }
}

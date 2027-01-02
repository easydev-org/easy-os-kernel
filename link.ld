ENTRY(_start32)
/* seL4-style x86_64 layout (issue #46):
 *   - .boot (the PVH stub) stays at physical 0x100000 so the ELF entry point
 *     is a 32-bit PVH physical address;
 *   - the Rust kernel image is linked at KBASE = 0xffffffff80000000
 *     (PML4[511]) with LMA = VMA - KBASE;
 *   - physical memory is direct-mapped at PBASE = 0xffff800000000000
 *     (PML4[256]): virt = pa + PBASE;
 *   - user VSpaces copy only the high-half PML4 entries (copyGlobalMappings),
 *     leaving PML4[0..255] entirely to user mappings. */
__kbase = 0xFFFFFFFF80000000;
__pbase = 0xFFFF800000000000;
SECTIONS {
  . = 0x100000;
  .note.Xen : { KEEP(*(.note.Xen)) }
  . = ALIGN(4096);
  .boot : { *(.boot) }
  . = ALIGN(4096);
  __boot_end = .;

  . = __kbase + 0x200000;       /* kernel at physical 2 MiB */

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

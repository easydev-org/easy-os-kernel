ENTRY(_start)
/* seL4 aarch64 layout (issue #46):
 *   - .boot stays at physical 0x4000_0000 (QEMU -kernel loads the ELF at its
 *     physical load addresses and jumps to the physical entry point);
 *   - the Rust kernel image is linked at KERNEL_ELF_BASE = 0xffffffffc0000000
 *     with LMA = VMA - KERNEL_OFFSET (physical, right after .boot);
 *   - physical memory is direct-mapped at PPTR_BASE = 0xffffff8000000000
 *     (TTBR1, L0[511] -> L1, 1 GiB blocks), kernel image at KERNEL_ELF_BASE,
 *     devices via the direct map (device attributes for pa < 1 GiB). */
__kbase = 0xFFFFFFFFC0000000;   /* seL4 KERNEL_ELF_BASE */
__pbase = 0xFFFFFF8000000000;   /* seL4 PPTR_BASE: direct map (TTBR1 L0[511]) */
__koff  = 0xFFFFFFFF80000000;   /* KERNEL_ELF_BASE - KERNEL_ELF_PADDR_BASE (0x40000000) */
SECTIONS {
  . = 0x40000000;
  .boot : {
    KEEP(*(.text.boot))
    *(.boot.rodata)
    *(.boot.data)
    *(.boot.bss)
    . = ALIGN(4096);
  }

  . = __kbase + (. - 0x40000000);

  .text : AT(ADDR(.text) - __koff) { *(.text .text.*) }
  .rodata : AT(ADDR(.rodata) - __koff) { *(.rodata .rodata.*) }
  .data : AT(ADDR(.data) - __koff) { *(.data .data.*) }

  .bss : AT(ADDR(.bss) - __koff) {
    __bss_start = .;
    *(.bss .bss.*)
    *(COMMON)
    __bss_end = .;
  }

  /* 64 KiB boot stack, 16-byte aligned top. */
  . = ALIGN(16);
  . += 0x10000;
  _stack_top = .;

  . = ALIGN(4096);
  __kernel_end = .;

  /DISCARD/ : {
    *(.comment)
    *(.eh_frame)
    *(.note.GNU-stack)
  }
}

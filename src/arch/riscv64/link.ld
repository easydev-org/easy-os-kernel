ENTRY(_start)
/* seL4 riscv64 layout (issue #46):
 *   - .boot stays at physical 0x8000_0000 (QEMU -kernel loads the ELF at its
 *     physical load addresses and starts the M-mode shim there);
 *   - the Rust kernel image is linked at KERNEL_ELF_BASE = PPTR_TOP
 *     = 0xffffffff80000000 with LMA = VMA - KERNEL_OFFSET (0x80000000 + ...);
 *   - physical memory is direct-mapped at PPTR_BASE = 0xffffffc000000000
 *     (L2[256..510], 1 GiB blocks); L2[258] (= PPTR_BASE + 0x80000000) and
 *     L2[510] (KERNEL_ELF_BASE) share the 2 MiB image page table. */
__kbase = 0xFFFFFFFF80000000;   /* seL4 KERNEL_ELF_BASE = PPTR_TOP */
__pbase = 0xFFFFFFC000000000;   /* seL4 PPTR_BASE: direct map */
__koff  = 0xFFFFFFFF00000000;   /* KERNEL_ELF_BASE - KERNEL_ELF_PADDR_BASE (0x80000000) */
SECTIONS {
  . = 0x80000000;
  .boot : {
    KEEP(*(.text.boot))
    *(.boot.rodata)
    *(.boot.data)
    . = ALIGN(4096);
  }

  . = __kbase + (. - 0x80000000);

  .text : AT(ADDR(.text) - __koff) {
    KEEP(*(.text.vectors))
    *(.text .text.*)
  }
  .rodata : AT(ADDR(.rodata) - __koff) { *(.rodata .rodata.*) }
  .data : AT(ADDR(.data) - __koff) { *(.data .data.*) }

  .bss : AT(ADDR(.bss) - __koff) {
    __bss_start = .;
    *(.bss .bss.*)
    *(COMMON)
    __bss_end = .;
  }

  /* Per-CPU kernel stacks (contiguous array: this_cpu() derives the core
     from sp's offset into KERNEL_STACKS). Core 0 is the boot stack. */
  . = ALIGN(4096);
  _kernel_stacks = .;
  . += 8 * 0x10000;
  _kernel_stacks_end = .;
  _stack_top = _kernel_stacks + 0x10000;

  . = ALIGN(4096);
  __kernel_end = .;

  /DISCARD/ : {
    *(.comment)
    *(.eh_frame)
    *(.note.GNU-stack)
  }
}

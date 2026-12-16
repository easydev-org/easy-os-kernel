ENTRY(_start)
SECTIONS {
  /* QEMU -machine virt loads -kernel at 0x8000_0000 (RAM base). */
  . = 0x80000000;

  .text : {
    KEEP(*(.text.boot))
    *(.text .text.*)
  }
  .rodata : { *(.rodata .rodata.*) }
  .data : { *(.data .data.*) }

  .bss : {
    __bss_start = .;
    *(.bss .bss.*)
    *(COMMON)
    __bss_end = .;
  }

  /* Boot stack, then __kernel_end AFTER it so the PMM bitmap (allocated just above
     __kernel_end) never overlaps the kernel stack. */
  . = ALIGN(16);
  . += 0x10000;
  _stack_top = .;

  /* Dedicated M-mode trap/exception stack, separate from the boot stack so an
     mscratch stack-swap on trap never collides with the interrupted kernel frame. */
  . = ALIGN(16);
  . += 0x10000;
  _exc_stack_top = .;

  . = ALIGN(4096);
  __kernel_end = .;

  /DISCARD/ : {
    *(.comment)
    *(.eh_frame)
    *(.note.GNU-stack)
  }
}

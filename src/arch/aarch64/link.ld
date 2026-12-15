ENTRY(_start)
SECTIONS {
  /* QEMU -machine virt loads -kernel at 0x4000_0000 (RAM base). */
  . = 0x40000000;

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

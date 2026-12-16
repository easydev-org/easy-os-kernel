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

  . = ALIGN(4096);
  __kernel_end = .;

  . = ALIGN(16);
  . += 0x10000;
  _stack_top = .;

  /DISCARD/ : {
    *(.comment)
    *(.eh_frame)
    *(.note.GNU-stack)
  }
}

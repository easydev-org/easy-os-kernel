.att_syntax prefix
/* Minimal PVH boot stub: 32-bit entry -> identity + high direct map (1 GiB with
 * 2 MiB pages) -> enter long mode -> jump to the high-half kernel entry ->
 * 64-bit Rust kmain.
 *
 * Memory model (issue #46, seL4 x86_64 layout):
 *   - the boot stub (.boot) is linked at physical 0x100000 so the ELF entry
 *     point stays a 32-bit PVH physical address (QEMU scans the Xen note);
 *   - the Rust kernel is linked at PPTR_TOP = 0xffffffff80000000 (PML4[511],
 *     PDPT[510]); physical memory is direct-mapped at PPTR_BASE =
 *     0xffffff8000000000 (PML4[511], PDPT[0..509]);
 *   - boot_pml4 maps PML4[0] (low identity, transition only) and PML4[511] ->
 *     boot_pdpt_k, which carries 1 GiB leaves for PPTR_BASE (PDPT[0]) and
 *     PPTR_TOP (PDPT[510]);
 *   - once kmain has built the real kernel root (PPTR_BASE direct map for
 *     0..509 GiB, KERNEL_ELF_BASE at PDPT[510], KDEV_BASE 4K PT at PDPT[511],
 *     plus the 0x8000 AP trampoline page) it switches CR3; user VSpaces copy
 *     only PML4[510..511]. */

    .set KBASE, 0xFFFFFFFF80000000   /* seL4 PPTR_TOP: kernel ELF window (KERNEL_ELF_BASE = PPTR_TOP + 0x100000) */
    .set PBASE, 0xFFFFFF8000000000   /* seL4 PPTR_BASE: direct map */

    .section .note.Xen, "a"
    .align 4
    .long 4
    .long 4
    .long 18            /* XEN_ELFNOTE_PHYS32_ENTRY */
    .asciz "Xen"
    .align 4
    .long _start32

    .section .boot, "ax"
    .code32
    .global _start32
_start32:
    cli
    /* QEMU's PVH loader passes a pointer to hvm_start_info in %ebx.
       Stash it now; every later instruction is free to clobber %ebx. */
    movl %ebx, (saved_start_info - KBASE)
    movl $(stack_top32 - KBASE), %esp

    /* Zero the page tables (they live in .bss, but be explicit). */
    movl $(boot_pml4 - KBASE), %edi
    xorl %eax, %eax
    movl $(4096*4/4), %ecx
    rep stosl

    /* PML4[0] -> boot PDPT (low identity, transition only) */
    movl $(boot_pdpt - KBASE), %eax
    orl  $0x3, %eax
    movl %eax, (boot_pml4 - KBASE)
    /* PML4[511] -> kernel PDPT (seL4: PPTR_BASE = PML4[511] PDPT[0],
       KERNEL_ELF_BASE = PPTR_TOP = PML4[511] PDPT[510], KDEV = PDPT[511]) */
    movl $(boot_pdpt_k - KBASE), %eax
    orl  $0x3, %eax
    movl %eax, (boot_pml4 - KBASE + 511*8)
    /* boot PDPT[0] -> boot PD (2 MiB pages covering low 1 GiB) */
    movl $(boot_pd - KBASE), %eax
    orl  $0x3, %eax
    movl %eax, (boot_pdpt - KBASE)
    /* kernel PDPT[0] = 1 GiB leaf phys 0 (direct map PPTR_BASE) */
    movl $0x83, %eax
    movl %eax, (boot_pdpt_k - KBASE)
    movl $0, (boot_pdpt_k - KBASE + 4)
    /* kernel PDPT[510] = 1 GiB leaf phys 0 (kernel ELF window PPTR_TOP) */
    movl $0x83, %eax
    movl %eax, (boot_pdpt_k - KBASE + 510*8)
    movl $0, (boot_pdpt_k - KBASE + 510*8 + 4)

    /* boot PD: 512 entries of 2 MiB huge pages => low 1 GiB identity */
    movl $(boot_pd - KBASE), %edi
    xorl %ecx, %ecx
1:
    movl %ecx, %eax
    shll $21, %eax              /* eax = i * 2 MiB */
    orl  $0x83, %eax            /* present | writable | huge */
    movl %eax, (%edi)
    movl $0, 4(%edi)
    addl $8, %edi
    incl %ecx
    cmpl $512, %ecx
    jb 1b

    /* CR3 = PML4 (physical) */
    movl $(boot_pml4 - KBASE), %eax
    movl %eax, %cr3

    /* CR4.PAE = 1 */
    movl %cr4, %eax
    orl $(1 << 5), %eax
    movl %eax, %cr4

    /* EFER.LME = 1 */
    movl $0xC0000080, %ecx
    rdmsr
    orl $(1 << 8), %eax
    wrmsr

    /* CR0.PG = 1 (also ensure PE already set) */
    movl %cr0, %eax
    orl $0x80000001, %eax
    movl %eax, %cr0

    /* 32-bit phase: the GDT lives in the kernel image at KBASE + phys; its
       physical base is gdt64 - KBASE. */
    lgdt (gdt64_ptr_lo - KBASE)
    ljmp $0x08, $_start64   /* _start64 is in .boot (physical) */

    .code64
    .global _start64
_start64:
    /* Running at the low alias: jump to the high-half Rust entry. */
    movabs $_start64_hi, %rax
    jmp *%rax

    .section .text
    .code64
    .global _start64_hi
_start64_hi:
    movw $0x10, %ax
    movw %ax, %ds
    movw %ax, %es
    movw %ax, %ss
    movw %ax, %fs
    movw %ax, %gs
    lea gdt64_ptr(%rip), %rax
    lgdt (%rax)
    movabs $stack_top64, %rsp
    xorq %rbp, %rbp
    /* pass the saved hvm_start_info physical pointer as the first (SysV) arg */
    movl saved_start_info(%rip), %edi
    call kmain

1:  cli
    hlt
    jmp 1b

    .section .rodata
    .align 16
gdt64:
    .quad 0x0000000000000000          /* null */
    .quad 0x00209A0000000000          /* 0x08: 64-bit code */
    .quad 0x0000920000000000          /* 0x10: data */
gdt64_ptr:
    .word gdt64_ptr - gdt64 - 1
    .quad gdt64
gdt64_ptr_lo:
    .word gdt64_ptr - gdt64 - 1
    .quad (gdt64 - KBASE)

    .section .bss
    .align 8
saved_start_info:
    .skip 8
    .align 4096
    .global boot_pml4
boot_pml4:
    .skip 4096
boot_pdpt:
    .skip 4096
boot_pd:
    .skip 4096
boot_pdpt_k:
    .skip 4096
    .align 16
stack32:
    .skip 65536
stack_top32:
    .align 16
stack64:
    .skip 65536
stack_top64:

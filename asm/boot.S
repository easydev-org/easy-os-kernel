.att_syntax prefix
/* Minimal PVH boot stub: 32-bit entry -> identity + high direct map (1 GiB with
 * 2 MiB pages) -> enter long mode -> jump to the high-half kernel entry ->
 * 64-bit Rust kmain.
 *
 * Memory model (issue #46, seL4-style):
 *   - the boot stub (.boot) is linked at physical 0x100000 so the ELF entry
 *     point stays a 32-bit PVH physical address (QEMU scans the Xen note);
 *   - the Rust kernel is linked at KBASE = 0xffffffff80000000 (PML4[511]) and
 *     physical memory is direct-mapped at PBASE = 0xffff800000000000
 *     (PML4[256]): virt = phys + PBASE;
 *   - boot_pml4 maps PML4[0] (low identity, transition only), PML4[256]
 *     (direct map) and PML4[511] (kernel window), all backed by the same
 *     low 1 GiB (boot_pd 512 x 2 MiB huge pages);
 *   - once kmain has built the real kernel root (high direct map + kernel
 *     window, no low identity except the 0x8000 AP trampoline page) it
 *     switches CR3; user VSpaces copy only the high PML4 entries. */

    .set KBASE, 0xFFFFFFFF80000000
    .set PBASE, 0xFFFF800000000000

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
    movl $(4096*5/4), %ecx
    rep stosl

    /* PML4[0] -> PDPT (low identity during transition) */
    movl $(boot_pdpt - KBASE), %eax
    orl  $0x3, %eax
    movl %eax, (boot_pml4 - KBASE)
    /* PML4[256] -> PDPT (high direct map at PBASE) */
    movl %eax, (boot_pml4 - KBASE + 256*8)
    /* PML4[511] -> kernel PDPT (kernel image window at KBASE) */
    movl $(boot_pdpt_k - KBASE), %eax
    orl  $0x3, %eax
    movl %eax, (boot_pml4 - KBASE + 511*8)
    /* PDPT[0] -> PD (identity + direct map) */
    movl $(boot_pd - KBASE), %eax
    orl  $0x3, %eax
    movl %eax, (boot_pdpt - KBASE)
    /* kernel PDPT[510] -> kernel PD (KBASE = 511*512GiB + 510*1GiB) */
    movl $(boot_pd_k - KBASE), %eax
    orl  $0x3, %eax
    movl %eax, (boot_pdpt_k - KBASE + 510*8)

    /* PD: 512 entries of 2 MiB huge pages => first 1 GiB (identity + direct) */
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

    /* Kernel window PD: 512 entries of 2 MiB => phys 0..1 GiB at KBASE */
    movl $(boot_pd_k - KBASE), %edi
    xorl %ecx, %ecx
2:
    movl %ecx, %eax
    shll $21, %eax
    orl  $0x83, %eax
    movl %eax, (%edi)
    movl $0, 4(%edi)
    addl $8, %edi
    incl %ecx
    cmpl $512, %ecx
    jb 2b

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

    /* 32-bit phase: GDT pointer must carry the PHYSICAL base of gdt64. */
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
boot_pd_k:
    .skip 4096
    .align 16
stack32:
    .skip 65536
stack_top32:
    .align 16
stack64:
    .skip 65536
stack_top64:

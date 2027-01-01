.att_syntax prefix
/* Interrupt/exception stubs (AT&T syntax).
 *
 * Uniform stack layout after isr_common pushes GPRs (low -> high address):
 *   r15 r14 r13 r12 r11 r10 r9 r8 rbp rdi rsi rdx rcx rbx rax  vector  error
 *   rip cs rflags rsp ss
 * This matches `TrapFrame` in src/idt.rs exactly.
 */

    .section .text

    .global isr_page_fault
isr_page_fault:
    pushq $14
    jmp isr_common

    .global isr_gp
isr_gp:
    pushq $13
    jmp isr_common

    .global isr_df
isr_df:
    pushq $8
    jmp isr_common

/* No-error-code CPU exceptions used by the user-fault delegation path:
 *   #DE(0) divide error, #UD(6) invalid opcode, #NM(7) device not available,
 *   #MF(16) x87 FP error, #XM(19) SIMD FP error.
 * Push a fake error code 0 then the vector (same layout as isr_syscall). */
    .global isr_de
isr_de:
    pushq $0
    pushq $0
    jmp isr_common

    .global isr_ud
isr_ud:
    pushq $0
    pushq $6
    jmp isr_common

    .global isr_nm
isr_nm:
    pushq $0
    pushq $7
    jmp isr_common

    .global isr_mf
isr_mf:
    pushq $0
    pushq $16
    jmp isr_common

    .global isr_xm
isr_xm:
    pushq $0
    pushq $19
    jmp isr_common

    .global isr_syscall
isr_syscall:
    pushq $0            /* fake error code */
    pushq $0x80
    jmp isr_common

/* ---- syscall/sysret fastpath (IA32_STAR/LSTAR/FMASK) ----------------------
 * `syscall` does NOT switch stacks: it leaves RSP pointing at the user stack
 * and only sets RCX=return RIP, R11=user RFLAGS, CS/SS=kernel. We must:
 *   1. save the user RSP, load the kernel RSP from gs:[8];
 *   2. build the SAME TrapFrame the int-0x80 path builds, so isr_dispatch is
 *      reused verbatim;
 *   3. return with `sysretq` (RCX->RIP, R11->RFLAGS), restoring user RSP.
 * In user mode GS base is the task's user GS base and KERNEL_GS_BASE is the
 * kernel per-CPU area; swapgs on entry swaps them so %gs: accesses the per-CPU
 * state, and the user return stubs swapgs back (seL4 SMP scheme). Because
 * `syscall` masks IF via FMASK, the window before interrupts are enabled is
 * atomic on this core (no timer IRQ mid-entry).
 *
 * Register save order must match TrapFrame (src/idt.rs):
 *   r15 r14 r13 r12 r11 r10 r9 r8 rbp rdi rsi rdx rcx rbx rax vector error
 *   rip cs rflags rsp ss
 * `syscall` clobbers RCX (return RIP) and R11 (user RFLAGS). We stash the user
 * RSP in the per-CPU scratch (gs:[16]) before overwriting RSP.
 */
    .global syscall_entry
syscall_entry:
.if {EASYOS_UP} == 0
    swapgs              /* GS <- kernel per-CPU area; user GS -> KERNEL_GS_BASE */
.endif
    cld                 /* FMASK clears DF on entry; keep kernel DF=0 */
.if {EASYOS_UP} == 0
    /* Save user RSP / RDI in GS scratch, then switch to the kernel stack. */
    movq %rsp, %gs:16
    movq %rdi, %gs:32
    movq %gs:8, %rsp
    andq $-16, %rsp
    /* gs:[24] points at the current task's saved TrapFrame (seL4
     * currentThreadUserContext): store user registers directly there. */
    movq %gs:24, %rdi
.else
    /* UP (seL4 ENABLE_SMP_SUPPORT off): no swapgs and no per-CPU GS base;
     * the single core's entry state lives in the global UP_PERCPU array. */
    movq %rsp, UP_PERCPU+16(%rip)
    movq %rdi, UP_PERCPU+32(%rip)
    movq UP_PERCPU+8(%rip), %rsp
    andq $-16, %rsp
    movq UP_PERCPU+24(%rip), %rdi
.endif
    movq %rax, 14*8(%rdi)       /* rax = syscall number */
    movq %r15, 0*8(%rdi)
    movq %r14, 1*8(%rdi)
    movq %r13, 2*8(%rdi)
    movq %r12, 3*8(%rdi)
    movq $0,   4*8(%rdi)        /* r11 clobbered by syscall */
    movq %r10, 5*8(%rdi)
    movq %r9,  6*8(%rdi)
    movq %r8,  7*8(%rdi)
    movq %rbp, 8*8(%rdi)
.if {EASYOS_UP} == 0
    movq %gs:32, %rax
.else
    movq UP_PERCPU+32(%rip), %rax
.endif
    movq %rax, 9*8(%rdi)        /* rdi */
    movq %rsi, 10*8(%rdi)
    movq %rdx, 11*8(%rdi)
    movq $0,   12*8(%rdi)       /* rcx clobbered by syscall */
    movq %rbx, 13*8(%rdi)
    movq $0x80, 15*8(%rdi)      /* vector */
    movq $-1, 16*8(%rdi)        /* error = -1 marks a syscall entry (seL4) */
    movq %rcx, 17*8(%rdi)       /* rip */
    movq $0x23, 18*8(%rdi)      /* cs */
    movq %r11, 19*8(%rdi)       /* rflags */
.if {EASYOS_UP} == 0
    movq %gs:16, %rax
.else
    movq UP_PERCPU+16(%rip), %rax
.endif
    movq %rax, 20*8(%rdi)       /* rsp */
    movq $0x1b, 21*8(%rdi)      /* ss */
    /* seL4 semantics: the kernel runs with interrupts disabled (FMASK
     * cleared IF on entry); sysretq restores the user RFLAGS with IF set, so
     * pending IRQs are taken immediately after the return. */
    call syscall_dispatch_entry
    cli
    ud2



    .global isr_timer
isr_timer:
    pushq $0            /* fake error code */
    pushq $0x20         /* vector 32 (IRQ0 remapped) */
    jmp isr_common

/* TLB shootdown IPI (vector 0x30): handler flushes this core's TLB entries for
 * the current address space, then returns to the interrupted context. */
    .global isr_tlb
isr_tlb:
    pushq $0            /* fake error code */
    pushq $0x30
    jmp isr_common

/* Reschedule IPI (vector 0x31): cross-core wakeup enqueued a thread on this
 * core; force a reschedule on trap return. Without a dedicated IDT gate this
 * vector fell through to isr_spurious and cross-core wakeups were silently
 * dropped (packed waiters woken from another core never ran). */
    .global isr_resched
isr_resched:
    pushq $0
    pushq $0x31
    jmp isr_common

/* Device IRQ stubs (vectors 0x40..0x5f): virtio-mmio GSIs routed by the IOAPIC.
 * GSI = vector - 0x40. isr_dispatch delivers the IRQ to a bound Notification. */
    /* Catch-all spurious handler: any stray hardware vector that lands on an
       otherwise-unpopulated IDT gate must NOT fault the kernel. We push a
       sentinel vector (0xFF) and error code 0, then jump to isr_common whose
       dispatcher default arm just EOIs and returns. */
    .global isr_spurious
isr_spurious:
    pushq $0            /* fake error code */
    pushq $0xff         /* sentinel vector */
    jmp isr_common

    .global isr_dev40
isr_dev40:
    pushq $0            /* fake error code */
    pushq $64        /* vector */
    jmp isr_common

/* IOMMU fault event MSI (seL4 int_iommu = 156 = vector 0x9c). The kernel
 * prints and clears the VT-d fault records (vtd_handle_fault). */
    .global isr_iommu
isr_iommu:
    pushq $0            /* fake error code */
    pushq $156          /* vector 0x9c */
    jmp isr_common

    .global isr_dev41
isr_dev41:
    pushq $0            /* fake error code */
    pushq $65        /* vector */
    jmp isr_common

    .global isr_dev42
isr_dev42:
    pushq $0            /* fake error code */
    pushq $66        /* vector */
    jmp isr_common

    .global isr_dev43
isr_dev43:
    pushq $0            /* fake error code */
    pushq $67        /* vector */
    jmp isr_common

    .global isr_dev44
isr_dev44:
    pushq $0            /* fake error code */
    pushq $68        /* vector */
    jmp isr_common

    .global isr_dev45
isr_dev45:
    pushq $0            /* fake error code */
    pushq $69        /* vector */
    jmp isr_common

    .global isr_dev46
isr_dev46:
    pushq $0            /* fake error code */
    pushq $70        /* vector */
    jmp isr_common

    .global isr_dev47
isr_dev47:
    pushq $0            /* fake error code */
    pushq $71        /* vector */
    jmp isr_common

    .global isr_dev48
isr_dev48:
    pushq $0            /* fake error code */
    pushq $72        /* vector */
    jmp isr_common

    .global isr_dev49
isr_dev49:
    pushq $0            /* fake error code */
    pushq $73        /* vector */
    jmp isr_common

    .global isr_dev4a
isr_dev4a:
    pushq $0            /* fake error code */
    pushq $74        /* vector */
    jmp isr_common

    .global isr_dev4b
isr_dev4b:
    pushq $0            /* fake error code */
    pushq $75        /* vector */
    jmp isr_common

    .global isr_dev4c
isr_dev4c:
    pushq $0            /* fake error code */
    pushq $76        /* vector */
    jmp isr_common

    .global isr_dev4d
isr_dev4d:
    pushq $0            /* fake error code */
    pushq $77        /* vector */
    jmp isr_common

    .global isr_dev4e
isr_dev4e:
    pushq $0            /* fake error code */
    pushq $78        /* vector */
    jmp isr_common

    .global isr_dev4f
isr_dev4f:
    pushq $0            /* fake error code */
    pushq $79        /* vector */
    jmp isr_common

    .global isr_dev50
isr_dev50:
    pushq $0            /* fake error code */
    pushq $80        /* vector */
    jmp isr_common

    .global isr_dev51
isr_dev51:
    pushq $0            /* fake error code */
    pushq $81        /* vector */
    jmp isr_common

    .global isr_dev52
isr_dev52:
    pushq $0            /* fake error code */
    pushq $82        /* vector */
    jmp isr_common

    .global isr_dev53
isr_dev53:
    pushq $0            /* fake error code */
    pushq $83        /* vector */
    jmp isr_common

    .global isr_dev54
isr_dev54:
    pushq $0            /* fake error code */
    pushq $84        /* vector */
    jmp isr_common

    .global isr_dev55
isr_dev55:
    pushq $0            /* fake error code */
    pushq $85        /* vector */
    jmp isr_common

    .global isr_dev56
isr_dev56:
    pushq $0            /* fake error code */
    pushq $86        /* vector */
    jmp isr_common

    .global isr_dev57
isr_dev57:
    pushq $0            /* fake error code */
    pushq $87        /* vector */
    jmp isr_common

    .global isr_dev58
isr_dev58:
    pushq $0            /* fake error code */
    pushq $88        /* vector */
    jmp isr_common

    .global isr_dev59
isr_dev59:
    pushq $0            /* fake error code */
    pushq $89        /* vector */
    jmp isr_common

    .global isr_dev5a
isr_dev5a:
    pushq $0            /* fake error code */
    pushq $90        /* vector */
    jmp isr_common

    .global isr_dev5b
isr_dev5b:
    pushq $0            /* fake error code */
    pushq $91        /* vector */
    jmp isr_common

    .global isr_dev5c
isr_dev5c:
    pushq $0            /* fake error code */
    pushq $92        /* vector */
    jmp isr_common

    .global isr_dev5d
isr_dev5d:
    pushq $0            /* fake error code */
    pushq $93        /* vector */
    jmp isr_common

    .global isr_dev5e
isr_dev5e:
    pushq $0            /* fake error code */
    pushq $94        /* vector */
    jmp isr_common

    .global isr_dev5f
isr_dev5f:
    pushq $0            /* fake error code */
    pushq $95        /* vector */
    jmp isr_common


isr_common:
    /* Trap from ring 3: swap to the kernel GS base before touching any
     * per-CPU state. KERNEL_GS_BASE then holds the user GS base. At isr_common
     * entry the CPU frame is [vector,error,rip,cs,...], so CS is at 24(%rsp).
     * Kernel-origin traps (CS RPL=0) keep the kernel GS base. */
.if {EASYOS_UP} == 0
    testq $3, 24(%rsp)
    jz 1f
    swapgs
1:
.endif
    cld                 /* kernel code must run with DF=0: a user task may have
                         * set DF (e.g. backward memmove) when the interrupt
                         * hit; the saved RFLAGS on the stack still restores
                         * the user's DF on iretq. */
    pushq %rax
    pushq %rbx
    pushq %rcx
    pushq %rdx
    pushq %rsi
    pushq %rdi
    pushq %rbp
    pushq %r8
    pushq %r9
    pushq %r10
    pushq %r11
    pushq %r12
    pushq %r13
    pushq %r14
    pushq %r15

    movq %rsp, %rdi     /* arg0 = *mut TrapFrame */
    call isr_dispatch

    /* Restore the user GS base for the iretq path (user traps normally diverge
     * through finish_user_trap -> user return stubs). After the pops CS is at
     * 8(%rsp) (past vector,error). */
    popq %r15
    popq %r14
    popq %r13
    popq %r12
    popq %r11
    popq %r10
    popq %r9
    popq %r8
    popq %rbp
    popq %rdi
    popq %rsi
    popq %rdx
    popq %rcx
    popq %rbx
    popq %rax

.if {EASYOS_UP} == 0
    testq $3, 24(%rsp)  /* saved CS (past vector,error,rip) */
    jz 2f
    swapgs
2:
.endif
    addq $16, %rsp      /* discard vector + error code */
    iretq

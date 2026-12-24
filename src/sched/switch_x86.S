
    .section .text
    // fn switch_context(old_rsp, new_rsp, old_fpu, new_fpu, *meta)
    //   rdi=old_rsp  rsi=new_rsp  rdx=old_fpu  rcx=new_fpu  r8=*SwitchMeta
    // SwitchMeta (5 u64): [0]=cr3 value (0=skip)  [1]=tss_rsp0 addr  [2]=gs_rsp addr
    //                     [3]=kstack top  [4]=reserved
    // Does the WHOLE switch inline: stores incoming kernel stack top into TSS.rsp0
    // and gs:[8] (syscall rsp), writes CR3, FXSAVE/FXRSTOR, and swaps callee-saved
    // GPRs + rsp — no C function calls on the hot path.
    .global switch_context
switch_context:
    /* Save this task's RFLAGS, then disable interrupts for the switch: we are
     * about to overwrite TSS.rsp0 with the incoming task's kernel stack and swap
     * stacks. A timer in that window would use the new TSS.rsp0 on the old stack
     * -> mismatched frames -> intermittent kernel #GP. The incoming task restores
     * its OWN saved RFLAGS (incl. IF) via popfq, so IF is per-task-correct. */
    cli
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    // r8 still valid (not clobbered by pushes).
    mov r9, [r8 + 24]           /* kstack top */
    mov rax, [r8 + 16]          /* gs_rsp addr */
    mov [rax], r9               /* gs:[8] = kstack top (syscall entry stack) */
    mov rax, [r8 + 8]           /* tss_rsp0 addr */
    mov [rax], r9               /* TSS.rsp0 = kstack top (int-trap stack) */
    /* Save FPU/vector state: XSAVE (YMM included) when enabled (meta bit2),
       else legacy FXSAVE. Skip when prev task has FPU disabled (meta bit0). */
    test qword ptr [r8 + 32], 4
    jz 2f
    test qword ptr [r8 + 32], 1
    jnz 8f
    mov r10, rdx
    mov eax, -1
    mov edx, -1
    xsave [r10]
    jmp 8f
2:
    test qword ptr [r8 + 32], 1
    jnz 8f
    fxsave [rdx]
8:
    mov [rdi], rsp
    mov rax, [r8]               /* cr3 value */
    test rax, rax
    jz 1f
    mov cr3, rax
1:
    mov rsp, rsi
    /* Restore FPU/vector state: XRSTOR when enabled (meta bit2), else FXRSTOR.
       Skip when next task has FPU disabled (meta bit1). */
    test qword ptr [r8 + 32], 4
    jz 3f
    test qword ptr [r8 + 32], 2
    jnz 9f
    mov r10, rcx
    mov eax, -1
    mov edx, -1
    xrstor [r10]
    jmp 9f
3:
    test qword ptr [r8 + 32], 2
    jnz 9f
    fxrstor [rcx]
9:
    /* Load the incoming task's TLS base (FS_BASE) when nonzero. */
    mov rax, [r8 + 40]
    test rax, rax
    jz 7f
    mov rdx, rax
    shr rdx, 32
    mov rcx, 0xC0000100
    wrmsr
7:
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret

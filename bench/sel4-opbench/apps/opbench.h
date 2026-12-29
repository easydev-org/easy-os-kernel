/*
 * Copyright 2026, easyos benchmark parity (opbench).
 *
 * Kernel-operation microbenchmarks mirroring easyos ktest mcbench
 * `MCBENCH misc` (object creation, CNode ops, finalise, VSpace teardown,
 * generic invocation, syscalls, notification Send). One struct shared by the
 * opbench app (raw samples) and the sel4benchapp driver (statistics/JSON).
 */
#pragma once

#include <sel4bench/sel4bench.h>

/* 8 warmup iterations + 64 timed samples, same as easyos mcbench misc. */
#define OPBENCH_N 64
#define OPBENCH_WARM 8

typedef enum opbench_op {
    OP_INVOKE_TCB_READREG = 0,
    OP_CREATE_ENDPOINT,
    OP_CREATE_NOTIFICATION,
    OP_CREATE_REPLY,
    OP_CREATE_TCB,
    OP_CREATE_FRAME,
    OP_CREATE_PAGETABLE,
    OP_CREATE_CNODE,
    OP_CNODE_MINT_DELETE,
    OP_CNODE_COPY_DELETE,
    OP_CNODE_DELETE_NONFINAL,
    OP_DELETE_FINAL_FRAME,
    OP_UNTYPED_REVOKE_CHILD,
    OP_VSPACE_EMPTY_TEARDOWN,
    OP_VSPACE_MAP64_TEARDOWN,
    OP_PAGE_MAP,
    OP_SYS_YIELD,
    OP_NBWAIT_EMPTY,
    OP_NTFN_SEND,
    OP_NUM
} opbench_op_t;

typedef struct opbench_results {
    ccnt_t op[OP_NUM][OPBENCH_N];
} opbench_results_t;

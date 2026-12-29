/*
 * Copyright 2026, easyos benchmark parity (opbench root task process).
 *
 * Kernel-operation microbenchmarks mirroring easyos ktest mcbench
 * `MCBENCH misc`: object creation (Untyped_Retype), CNode Mint/Copy/Delete,
 * finalise (leaf delete / non-final delete), untyped revoke with children,
 * VSpace teardown (empty and 64 mapped pages, explicit page tables), Page_Map,
 * generic TCB_ReadRegisters invocation, Yield and NBWait, and Notification
 * Send (fastpath). 8 warmup + 64 timed samples per op with the same
 * lfence;rdtsc / rdtscp;lfence sequence as mcbench, raw samples stored in the
 * shared results page for the driver to process.
 *
 * Runs as a sel4benchapp child process (benchmark_get_env/benchmark_finished),
 * so the same runner / JSON output / statistics path is used as the other
 * sel4bench apps.
 */
#include <autoconf.h>
#include <sel4benchopbench/gen_config.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <sel4/sel4.h>
#include <sel4bench/sel4bench.h>

#include <benchmark.h>
#include <opbench.h>

#define NOPS ""

/* Slot window in our root CNode for scratch objects (root CNode = 4096 slots) */
#define SCRATCH_SLOT 2000
#define SCRATCH_END  2200
/* Per-thread CNODE depth (sel4utils one-level cspace bits, CONFIG_SEL4UTILS_CSPACE_SIZE_BITS) */
#define CNODE_BITS 12

static inline ccnt_t ts_before(void)
{
    uint32_t lo, hi;
    __asm__ volatile("lfence\n\trdtsc" : "=a"(lo), "=d"(hi) :: "memory");
    return ((uint64_t)hi << 32) | lo;
}

static inline ccnt_t ts_after(void)
{
    uint32_t lo, hi, aux;
    __asm__ volatile("rdtscp\n\tlfence" : "=a"(lo), "=d"(hi), "=c"(aux) :: "memory");
    (void)aux;
    return ((uint64_t)hi << 32) | lo;
}

/* Simple timer: warmup excluded, raw samples stored. */
#define TIMED(out_arr, body) do { \
    for (int _w = 0; _w < OPBENCH_WARM; _w++) { body; } \
    for (int _i = 0; _i < OPBENCH_N; _i++) { \
        ccnt_t _t0 = ts_before(); \
        body; \
        ccnt_t _t1 = ts_after(); \
        (out_arr)[_i] = _t1 - _t0; \
    } \
} while (0)

static seL4_CPtr cnode_root(void)
{
    return SEL4UTILS_CNODE_SLOT;
}

static seL4_Error retype_at(seL4_CPtr untyped, seL4_Word ty, seL4_Word bits, seL4_Word slot)
{
    /* Same convention as sel4bench apps/page_mapping: root = the root CNode
       cap, node_index = the root CNode cap, node_depth = seL4_WordBits (no
       guard bits in this layout), node_offset = destination slot. */
    seL4_Error e = seL4_Untyped_Retype(untyped, ty, bits, SEL4UTILS_CNODE_SLOT,
                                       SEL4UTILS_CNODE_SLOT, seL4_WordBits, slot, 1);
    if (e != seL4_NoError) {
        static int once = 0;
        if (once++ < 12) printf("[opbench] retype ty=%lu bits=%lu slot=%lu untyped=%lu err=%d\n",
                                (unsigned long)ty, (unsigned long)bits, (unsigned long)slot,
                                (unsigned long)untyped, (int)e);
    }
    return e;
}

static seL4_Error cap_delete(seL4_CPtr cnode, seL4_Word slot)
{
    /* The root CNode cap is guard-skipped (sel4utils layout), so root slots
       are addressed at full word depth (page_mapping's untyped_retype_root
       convention). */
    return seL4_CNode_Delete(cnode, slot, seL4_WordBits);
}

static seL4_Error one_retype_delete_at(seL4_CPtr untyped, seL4_Word ty, seL4_Word bits, seL4_Word slot)
{
    seL4_Error e = retype_at(untyped, ty, bits, slot);
    if (e != seL4_NoError) { return e; }
    return cap_delete(cnode_root(), slot);
}

static seL4_Error one_retype_delete(seL4_CPtr untyped, seL4_Word ty, seL4_Word bits)
{
    return one_retype_delete_at(untyped, ty, bits, SCRATCH_SLOT);
}

int main(int argc, char **argv)
{
    static size_t object_freq[seL4_ObjectTypeCount] = {
        [seL4_TCBObject] = 1,
        [seL4_EndpointObject] = 1,
        [seL4_NotificationObject] = 1,
        [seL4_SchedContextObject] = 1,
        [seL4_ReplyObject] = 1,
    };

    env_t *env = benchmark_get_env(argc, argv, sizeof(opbench_results_t), object_freq);
    opbench_results_t *res = (opbench_results_t *)env->results;
    /* Allocate a dedicated 1 MiB untyped (same mechanism as the page_mapping
       app: vka_alloc_untyped via the driver RPC); env->args->untyped_cptr is
       shared with other caps in this cspace layout and not safe to retype. */
    vka_object_t ut_obj = {0};
    int ut_err = vka_alloc_untyped(&env->delegate_vka, 22, &ut_obj);
    if (ut_err != 0) { printf("[opbench] vka_alloc_untyped err=%d\n", ut_err); }
    seL4_CPtr untyped = ut_obj.cptr;
    seL4_CPtr cnode = cnode_root();

    /* ---- 1. generic invocation decode: TCB_ReadRegisters on a fresh TCB ---- */
    {
        seL4_CPtr tcb = SCRATCH_SLOT;
        if (retype_at(untyped, seL4_TCBObject, seL4_TCBBits, SCRATCH_SLOT) == seL4_NoError) {
            seL4_UserContext regs;
            TIMED(res->op[OP_INVOKE_TCB_READREG], (void)seL4_TCB_ReadRegisters(tcb, false, 0, 1, &regs));
            (void)cap_delete(cnode, SCRATCH_SLOT);
        }
    }

    /* ---- 2. object creation (retype + delete), same types as mcbench ---- */
    {
        seL4_Word types[] = { seL4_EndpointObject, seL4_NotificationObject, seL4_ReplyObject,
                              seL4_TCBObject, seL4_X86_4K, seL4_X86_PageTableObject,
                              seL4_CapTableObject };
        seL4_Word bits[]  = { seL4_EndpointBits, seL4_NotificationBits, seL4_ReplyBits,
                              seL4_TCBBits, seL4_PageBits, seL4_PageTableBits, 4 };
        int ids[] = { OP_CREATE_ENDPOINT, OP_CREATE_NOTIFICATION, OP_CREATE_REPLY,
                      OP_CREATE_TCB, OP_CREATE_FRAME, OP_CREATE_PAGETABLE, OP_CREATE_CNODE };
        for (int k = 0; k < 7; k++) {
            TIMED(res->op[ids[k]], (void)one_retype_delete(untyped, types[k], bits[k]));
        }
    }

    /* ---- 3. CNode ops on a 1024-slot CNode (swap to the scratch window) ---- */
    {
        seL4_CPtr cn = SCRATCH_SLOT;       /* cap to 1024-slot CNode */
        seL4_Word fslot = SCRATCH_SLOT + 1; /* frame cap in root CNode */
        if (retype_at(untyped, seL4_CapTableObject, 10, SCRATCH_SLOT) == seL4_NoError &&
            retype_at(untyped, seL4_X86_4K, seL4_PageBits, SCRATCH_SLOT + 1) == seL4_NoError) {
            seL4_CapRights_t all = seL4_AllRights;
            /* `cn` is the 1024-slot CNode at root slot SCRATCH_SLOT; address
               its slots directly with `cn` as the destination CNode (depth
               10), and the frame cap in the root at full depth. */
            TIMED(res->op[OP_CNODE_MINT_DELETE], {
                seL4_CNode_Mint(cn, 8, 10, cnode, fslot, seL4_WordBits, all, 7);
                seL4_CNode_Delete(cn, 8, 10);
            });
            TIMED(res->op[OP_CNODE_COPY_DELETE], {
                seL4_CNode_Copy(cn, 8, 10, cnode, fslot, seL4_WordBits, all);
                seL4_CNode_Delete(cn, 8, 10);
            });
            for (int i = 0; i < 32; i++) {
                seL4_CNode_Mint(cn, i, 10, cnode, fslot, seL4_WordBits, all, 0);
            }
            TIMED(res->op[OP_CNODE_DELETE_NONFINAL], {
                seL4_CNode_Delete(cn, 0, 10);
                seL4_CNode_Mint(cn, 0, 10, cnode, fslot, seL4_WordBits, all, 0);
            });
            /* final delete of a frame: retype + delete its only cap (use a
               free scratch slot; 2000/2001 hold cn/frame until section end) */
            TIMED(res->op[OP_DELETE_FINAL_FRAME], (void)one_retype_delete_at(untyped, seL4_X86_4K, seL4_PageBits, SCRATCH_SLOT + 50));
            /* untyped revoke with a child endpoint: carve a 64 KiB child
               untyped from the 1 MiB `untyped`, carve an endpoint from it,
               revoke the child (reclaims the endpoint) and delete the child.
               Both sides use a 1 MiB parent untyped (easyos mcbench uses a
               dedicated 1 MiB parent for this measurement too). */
            seL4_Word cus = SCRATCH_SLOT + 3;
            if (retype_at(untyped, seL4_UntypedObject, 16, cus) == seL4_NoError) {
                /* carve the child untyped once (untimed); the loop is exactly
                   endpoint retype from the child + revoke the child, same as
                   easyos mcbench misc */
                TIMED(res->op[OP_UNTYPED_REVOKE_CHILD], {
                    (void)seL4_Untyped_Retype(cus, seL4_EndpointObject, seL4_EndpointBits,
                                              SEL4UTILS_CNODE_SLOT, SEL4UTILS_CNODE_SLOT,
                                              seL4_WordBits, SCRATCH_SLOT + 4, 1);
                    (void)seL4_CNode_Revoke(cnode, cus, seL4_WordBits);
                });
                (void)cap_delete(cnode, cus);
            }
        }
        (void)cap_delete(cnode, fslot);
        (void)cap_delete(cnode, SCRATCH_SLOT);
    }

    /* ---- 4. VSpace teardown (empty, mapped 64 pages) + Page_Map ---- */
    {
        seL4_CPtr vs_slot = SCRATCH_SLOT;
        TIMED(res->op[OP_VSPACE_EMPTY_TEARDOWN], {
            if (retype_at(untyped, seL4_X64_PML4Object, seL4_PML4Bits, vs_slot) == seL4_NoError) {
                (void)seL4_X86_ASIDPool_Assign(seL4_CapInitThreadASIDPool, vs_slot);
                (void)cap_delete(cnode, vs_slot);
            }
        });

        /* pre-create 64 frames in root CNode slots SCRATCH_SLOT+16.. */
        int nf = 0;
        for (int i = 0; i < 64; i++) {
            if (retype_at(untyped, seL4_X86_4K, seL4_PageBits, SCRATCH_SLOT + 300 + i) != seL4_NoError) { break; }
            nf++;
        }
        printf("[opbench] diag frames nf=%d\n", nf);
        if (nf == 64) {
            seL4_Word test_va = 0x40000000; /* 1 GiB, same window easyos uses */
            /* 64 frames mapped into a fresh VSpace, then delete VSpace cap.
               Explicit page tables must be created per iteration (they are
               consumed by the VSpace and freed by deleteASID / finalise). */
            TIMED(res->op[OP_VSPACE_MAP64_TEARDOWN], {
                seL4_CPtr vs = SCRATCH_SLOT;
                if (retype_at(untyped, seL4_X64_PML4Object, seL4_PML4Bits, vs) == seL4_NoError) {
                    (void)seL4_X86_ASIDPool_Assign(SEL4UTILS_ASID_POOL_SLOT, vs);
                    seL4_CPtr pdpt = SCRATCH_SLOT + 2;
                    seL4_CPtr pd   = SCRATCH_SLOT + 3;
                    seL4_CPtr pt   = SCRATCH_SLOT + 4;
                    (void)retype_at(untyped, seL4_X86_PDPTObject, seL4_PDPTBits, pdpt);
                    (void)seL4_X86_PDPT_Map(pdpt, vs, test_va, seL4_ARCH_Default_VMAttributes);
                    (void)retype_at(untyped, seL4_X86_PageDirectoryObject, seL4_PageDirBits, pd);
                    (void)seL4_X86_PageDirectory_Map(pd, vs, test_va, seL4_ARCH_Default_VMAttributes);
                    (void)retype_at(untyped, seL4_X86_PageTableObject, seL4_PageTableBits, pt);
                    (void)seL4_X86_PageTable_Map(pt, vs, test_va, seL4_ARCH_Default_VMAttributes);
                    for (int i = 0; i < 64; i++) {
                        (void)seL4_X86_Page_Map(SCRATCH_SLOT + 300 + i, vs, test_va + i * 4096u,
                                                seL4_AllRights, seL4_ARCH_Default_VMAttributes);
                    }
                    (void)cap_delete(cnode, vs);
                    (void)cap_delete(cnode, pt);
                    (void)cap_delete(cnode, pd);
                    (void)cap_delete(cnode, pdpt);
                }
            });
            /* Page_Map / Unmap single page (leaf tables pre-created once) */
            seL4_CPtr vs = SCRATCH_SLOT + 1;
            if (retype_at(untyped, seL4_X64_PML4Object, seL4_PML4Bits, vs) == seL4_NoError) {
                (void)seL4_X86_ASIDPool_Assign(SEL4UTILS_ASID_POOL_SLOT, vs);
                seL4_CPtr pdpt = SCRATCH_SLOT + 2;
                seL4_CPtr pd   = SCRATCH_SLOT + 3;
                seL4_CPtr pt   = SCRATCH_SLOT + 4;
                (void)retype_at(untyped, seL4_X86_PDPTObject, seL4_PDPTBits, pdpt);
                (void)seL4_X86_PDPT_Map(pdpt, vs, test_va, seL4_ARCH_Default_VMAttributes);
                (void)retype_at(untyped, seL4_X86_PageDirectoryObject, seL4_PageDirBits, pd);
                (void)seL4_X86_PageDirectory_Map(pd, vs, test_va, seL4_ARCH_Default_VMAttributes);
                (void)retype_at(untyped, seL4_X86_PageTableObject, seL4_PageTableBits, pt);
                (void)seL4_X86_PageTable_Map(pt, vs, test_va, seL4_ARCH_Default_VMAttributes);
                /* warmup: map+unmap each of the 64 frames once */
                for (int round = 0; round < OPBENCH_WARM + 1; round++) {
                    for (int i = 0; i < OPBENCH_N; i++) {
                        int fi = i & 63;
                        seL4_Word va = test_va + fi * 4096u;
                        ccnt_t t0 = ts_before();
                        (void)seL4_X86_Page_Map(SCRATCH_SLOT + 300 + fi, vs, va, seL4_AllRights,
                                                seL4_ARCH_Default_VMAttributes);
                        ccnt_t t1 = ts_after();
                        if (round > 0) { res->op[OP_PAGE_MAP][i] = t1 - t0; }
                        (void)seL4_X86_Page_Unmap(SCRATCH_SLOT + 300 + fi);
                    }
                }
                (void)cap_delete(cnode, vs);
                (void)cap_delete(cnode, pt);
                (void)cap_delete(cnode, pd);
                (void)cap_delete(cnode, pdpt);
            }
        }
        for (int i = 0; i < nf; i++) { (void)cap_delete(cnode, SCRATCH_SLOT + 300 + i); }
    }

    /* ---- 5. syscall round trips: Yield and NBWait on an idle notification ---- */
    {
        TIMED(res->op[OP_SYS_YIELD], (void)seL4_Yield());
        seL4_CPtr nf_slot = SCRATCH_SLOT + 5;
        if (retype_at(untyped, seL4_NotificationObject, seL4_NotificationBits, nf_slot) == seL4_NoError) {
            TIMED(res->op[OP_NBWAIT_EMPTY], (void)seL4_NBWait(nf_slot, NULL));
            (void)cap_delete(cnode, nf_slot);
        }
    }

    /* ---- 6. Notification Send fastpath (Idle -> Active, then Active OR) ---- */
    {
        seL4_CPtr nf_slot = SCRATCH_SLOT + 6;
        if (retype_at(untyped, seL4_NotificationObject, seL4_NotificationBits, nf_slot) == seL4_NoError) {
            seL4_CPtr nfb = nf_slot;
            TIMED(res->op[OP_NTFN_SEND], (void)seL4_Send(nfb, seL4_MessageInfo_new(0, 0, 0, 0)));
            (void)cap_delete(cnode, nf_slot);
        }
    }

    benchmark_finished(EXIT_SUCCESS);
    return 0;
}

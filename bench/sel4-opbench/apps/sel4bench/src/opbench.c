/*
 * Copyright 2026, easyos benchmark parity (opbench driver-side results).
 */
#include "benchmark.h"
#include "processing.h"
#include "json.h"

#include <opbench.h>
#include <stdio.h>

static const char *opbench_names[OP_NUM] = {
    "invoke_tcb_readregisters",
    "create_endpoint",
    "create_notification",
    "create_reply",
    "create_tcb",
    "create_frame",
    "create_pagetable",
    "create_cnode",
    "cnode_mint_delete",
    "cnode_copy_delete",
    "cnode_delete_nonfinal",
    "delete_final_frame",
    "untyped_revoke_child",
    "vspace_empty_teardown",
    "vspace_map64_teardown",
    "page_map",
    "sys_yield",
    "nbwait_empty",
    "ntfn_send",
};

static json_t *opbench_process(void *results)
{
    opbench_results_t *raw = results;
    result_t out[OP_NUM];
    result_desc_t desc = {
        .stable = false,
        .name = "opbench",
        .ignored = 0,
        .overhead = 0,
    };
    for (int i = 0; i < OP_NUM; i++) {
        desc.name = opbench_names[i];
        out[i] = process_result(OPBENCH_N, raw->op[i], desc);
    }
    /* one result set per operation so JSON rows carry the op name */
    json_t *array = json_array();
    for (int i = 0; i < OP_NUM; i++) {
        result_set_t set = {
            .name = opbench_names[i],
            .n_results = 1,
            .n_extra_cols = 0,
            .results = &out[i],
        };
        json_array_append_new(array, result_set_to_json(set));
    }
    return array;
}

static benchmark_t opbench_benchmark = {
    .name = "opbench",
    .enabled = config_set(CONFIG_APP_OPBENCH),
    .results_pages = BYTES_TO_SIZE_BITS_PAGES(sizeof(opbench_results_t), seL4_PageBits),
    .process = opbench_process,
    .init = blank_init
};

benchmark_t *opbench_benchmark_new(void)
{
    return &opbench_benchmark;
}

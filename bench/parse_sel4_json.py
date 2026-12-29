#!/usr/bin/env python3
"""Parse seL4bench's JSON OUTPUT block from stdin.

Usage: parse_sel4_json.py single | smp
  single : print "Function\tSame vspace?\tMean" for the IPC benchmark.
  smp    : print "Cores:Mean" tokens for the SMP benchmark (Cores with Mean>0).
"""
import json
import re
import sys

data = sys.stdin.read()
m = re.search(r"JSON OUTPUT(.*?)END JSON", data, re.S)
if not m:
    sys.exit(0)
blob = m.group(1)
start = blob.find("[")
end = blob.rfind("]")
if start < 0 or end < 0:
    sys.exit(0)
try:
    results = json.loads(blob[start:end + 1])
except Exception:
    sys.exit(0)

mode = sys.argv[1] if len(sys.argv) > 1 else "single"
if mode == "single":
    for bench in results:
        for x in bench.get("Results", []):
            name = x.get("Function", x.get("Benchmark", ""))
            same = x.get("Same vspace?")
            print(f"{name}\t{same}\t{x.get('Mean')}")
elif mode == "opbench":
    # opbench: only the 19 op names (one "Benchmark" entry each, 64 samples).
    names = {"invoke_tcb_readregisters", "create_endpoint", "create_notification",
             "create_reply", "create_tcb", "create_frame", "create_pagetable",
             "create_cnode", "cnode_mint_delete", "cnode_copy_delete",
             "cnode_delete_nonfinal", "delete_final_frame", "untyped_revoke_child",
             "vspace_empty_teardown", "vspace_map64_teardown", "page_map",
             "sys_yield", "nbwait_empty", "ntfn_send"}
    for bench in results:
        name = bench.get("Benchmark", "")
        rows = bench.get("Results", [])
        if name in names and len(rows) == 1:
            med = rows[0].get("Median", 0) or 0
            if med > 0:
                print(f"{name}={int(round(med))}")
else:
    for bench in results:
        for x in bench.get("Results", []):
            mean = x.get("Mean", 0) or 0
            if mean > 0:
                print(f"{int(x.get('Cores', 0))}:{int(round(mean))}", end=" ")
    print()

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
else:
    for bench in results:
        for x in bench.get("Results", []):
            mean = x.get("Mean", 0) or 0
            if mean > 0:
                print(f"{int(x.get('Cores', 0))}:{int(round(mean))}", end=" ")
    print()

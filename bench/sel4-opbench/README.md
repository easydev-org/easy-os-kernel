# seL4 `opbench` — kernel-operation microbenchmarks (parity with easyos mcbench misc)

Mirrors easyos `ktest --cfg mcbench` `MCBENCH misc` (object creation,
CNode Mint/Copy/Delete, finalise, untyped revoke, VSpace teardown, Page_Map,
generic TCB_ReadRegisters invocation, Yield/NBWait, Notification Send) on seL4.

It is added to the sel4bench app tree as a new `opbench` child app plus a
driver-side `opbench_benchmark_new()` (`apps/sel4bench/src/opbench.c`), so it
uses the same sel4benchapp process/JSON/statistics pipeline as `ipc`,
`signal`, `page_mapping`, etc.

## Build (x86_64, MCS, all modules + opbench)

```
# sel4bench-manifest checkout + repo sync as in bench/sel4mcs/README.md
cp -r bench/sel4-opbench/apps/opbench projects/sel4bench/apps/
cp bench/sel4-opbench/apps/sel4bench/src/opbench.c projects/sel4bench/apps/sel4bench/src/
cp bench/sel4-opbench/apps/opbench.h projects/sel4bench/libsel4benchsupport/include/
# apply the three small CMake/registration edits (see bench/sel4-opbench/INTEGRATION.md)
mkdir build_mcs_all && cd build_mcs_all
../griddle --PLATFORM=x86_64 --MCS=ON --RELEASE=ON --SMP=OFF --FASTPATH=ON \
    --IRQUSER=OFF --IPC=ON --SIGNAL=ON --MAPPING=ON --FAULT=ON --SCHED=ON \
    --SYNC=ON --HARDWARE=OFF --VCPU=OFF --OPBENCH=ON
ninja
```

Run:

```
qemu-system-x86_64 -machine q35,accel=kvm -cpu host -smp 1 -m 2G \
  -nographic -no-reboot -kernel images/kernel-x86_64-pc99 \
  -initrd images/sel4benchapp-image-x86_64-pc99
```

The JSON output contains one `Benchmark` entry per op with
`Min/Max/Mean/Median/Stddev` over 64 samples (`OPBENCH_N`), same
`lfence;rdtsc` / `rdtscp;lfence` timing sequence as easyos mcbench misc.

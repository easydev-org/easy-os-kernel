# seL4bench (x86_64/pc99) — **MCS** kernel reference images

Same sel4bench sources and seL4 commit as `bench/sel4/` (seL4
`8ba0f98b6fd20a74b8eae9cf8ce9eee3d91c291d`, sel4bench
`18f9d5f079bc23551eccbdc2202cae95c72c69d7`) but built with
`-DKernelIsMCS=ON`, so the fastpath performs the same per-Call MCS scheduling
context donation, reply-stack (`reply_push`/`reply_pop`) and
`replyTCB`/`replyCanGrant` bookkeeping as easyos. This is the semantically
equivalent single-core reference for easyos; `bench/sel4/` is the non-MCS
reference.

## Build (reproducible)

```
# manifest deps: sel4bench, seL4_libs, sel4_tools, sel4runtime, util_libs,
# projects_libs, sel4_projects_libs, musllibc, nanopb (revisions from
# sel4bench-manifest default.xml)
mkdir build && cd build
cmake .. -G Ninja -DPLATFORM=x86_64 -DMCS=ON -DRELEASE=ON -DSMP=OFF \
          -DFASTPATH=ON -DIRQUSER=OFF -DSCHED=OFF -DSIGNAL=OFF -DMAPPING=OFF \
          -DSYNC=OFF -DFAULT=OFF -DHARDWARE=OFF -DVCPU=OFF
ninja
# -> images/kernel-x86_64-pc99  images/sel4benchapp-image-x86_64-pc99
```

Kernel config: `CONFIG_KERNEL_MCS=1`, `CONFIG_FASTPATH=1`.

## Run

```
qemu-system-x86_64 -machine q35,accel=kvm -cpu host -smp 1 -m 2G \
  -nographic -no-reboot \
  -kernel bench/sel4mcs/kernel-x86_64-pc99 \
  -initrd bench/sel4mcs/sel4benchapp-image-x86_64-pc99
```

Read the `JSON OUTPUT ... END JSON OUTPUT` block; `seL4_Call` /
`seL4_ReplyRecv` with `"Same vspace?": true` are the same-vspace
Call+ReplyRecv round trips in cycles (after subtracting the wrapper overhead
calibrated by sel4bench's `DO_NOP_CALL`).

## Measured (same KVM pod as easyos, `taskset -c 0,2,4,6`)

| run | seL4_Call (True) | seL4_ReplyRecv (True) |
|---|---|---|
| 1 | 690 | 592 |
| 2 | 690 | 591 |
| 3 | 692 | 588 |
| 4 | 692 | 595 |
| 5 | 693 | 602 |
| 6 | 692 | 589 |

Non-MCS `bench/sel4/` for comparison: 691 / 573-577. MCS adds ~15-20 cycles
to ReplyRecv (`reply_pop` / SC return) and keeps Call at ~691.

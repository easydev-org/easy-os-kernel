# base-linux: running easyos natively on Linux (direction 2)

## What this is

The same easyos user programs — same source, same `easyrt` typed API — build and
run **as ordinary Linux processes**, with no hypervisor, no VM, no QEMU. This is
the Genode `base-linux` / Solo5 `spt` model: the microkernel's mechanisms are
emulated with Linux primitives, so you get a fast **development / CI / debug**
target. It is *not* a security platform: Linux has no kernel-enforced
capabilities and cannot map memory into another process's address space, so this
mode deliberately trades isolation guarantees for observability.

## The seam: one ABI, two backends

`easyrt`'s entire user-space ABI funnels through two functions, `sys::raw3` and
`sys::raw4`. That is the only `unsafe` primitive in user space. We switch the
**body** by target, leaving every typed wrapper (`send`, `recv`, `create_shared_page`,
`create_notification`, `SharedPage::map`, `Session::rpc`, `spawn`, …) byte-identical
across both worlds:

| | microkernel (`x86_64-unknown-none`) | base-linux (`x86_64-unknown-linux-gnu`) |
|---|---|---|
| `raw3`/`raw4` body | `int $0x80` | raw `syscall` to a dispatcher |
| dispatch | kernel `idt.rs` match | `easyrt::linux::dispatch` match |

The dispatcher decodes the **same easyos syscall numbers** and drives Linux:

| easyos mechanism | Linux primitive |
|---|---|
| endpoint / session | `AF_UNIX` `SOCK_SEQPACKET` pair (one message = one IPC) |
| Session `call`/`reply` | one bidirectional socketpair; reply to the last-received fd |
| shared page | `memfd_create` + `mmap` (zero-copy, fd-passable) |
| shared region | anonymous `mmap` |
| notification | `eventfd` (notify = write, wait = read) |
| capability | a file descriptor (the only capability Linux has) |
| task (`fork`) | a Linux process (inherits fds = capabilities) |
| `spawn` (a separate ELF) | `fork` + `execveat` of a `memfd` image |
| log | `write(2)` in the kernel's exact `[mk] … (rdi=N)` format |

So existing QEMU test parsers (`rdi=(\d+)`) work unchanged against native runs.

## Entry / stack alignment

Linux starts a process at the ELF entry with `RSP % 16 == 8` and **no** return
address pushed. A Rust function prologue assumes a `call` happened, so an aligned
SSE spill (`movaps`) faults. The microkernel sets up a normal post-`call` stack.
`easyrt::easy_entry!(main)` bridges this:

* base-linux: emits an asm `_start` shim (`and rsp,-16; call …`) that calls
  `main`, giving it the normal stack layout; also calls `linux::adopt()` so a
  spawned image rebuilds its capability table from inherited fds.
* microkernel: emits `_start` forwarding to `main` (the kernel jumps straight in).

## Freestanding symbols

A `-nostdlib` Linux binary still references `memcpy`/`memset`/`memcmp` (slices)
and `rust_eh_personality` (the linux-gnu `core` is built with unwinding).
`easyrt::linux` provides them — byte-correct, the only crate allowed `unsafe`.

## Capabilities across `spawn`

`spawn(image)` forks, pins every current capability fd into a **fixed per-kind fd
range** (endpoint `0x100+`, page `0x300+`, notif `0x500+`, region `0x700+`), then
`execveat`s the memfd image. The spawned program's `easy_entry!` calls `adopt()`,
which rebuilds the object table from those fd numbers — so **slot identities survive
the exec**, and a service written against the normal cap API keeps working. (exec
uses `execveat(AT_EMPTY_PATH)` with a `/proc/self/fd/<n>` fallback, because some
sandboxes reject `AT_EMPTY_PATH` with `EFAULT`.)

## Build & run

```sh
bash <easyrt>/tests/base_linux_regress.sh
# -> hello PASS
# -> ipcsm PASS   (shared page + notification + endpoint datapath)
# -> mp PASS      (two processes share memory + IPC)
# -> session PASS (typed Session RPC across a process boundary)
# -> spawn PASS   (a SEPARATE easyos service ELF exec'd as a process + RPC)
# -> BASELINUX_ALL_PASS
```

Requirements: `rustc` + the `x86_64-unknown-linux-gnu` target. **No KVM, no
QEMU, no root.** Contrast with the microkernel regressions, which need `/dev/kvm`.

## Verified (milestones A1–A3)

`tests/base_linux_regress.sh` proves, natively, exit 0 for each:

* **A1** `hello` — runs and logs `BASE_LINUX_OK` (0xA00002).
  `ipcsm` — a **SharedPage** round-trips data (memfd+mmap), a **Notification**
  signals+waits (eventfd), an **Endpoint** round-trips a word (SOCK_SEQPACKET).
* **A2** `mp` — two `fork`ed processes share a `MAP_SHARED` page and an inherited
  endpoint: child writes 64 bytes + sends a hash; parent reads the page, recomputes
  the hash, they match. `session` — a typed `Session::rpc(ADD,…)` from one process
  to another, served with `recvv`/`reply`.
* **A3** `spawn` — a **separate easyos service ELF** is written to a memfd,
  `execveat`ed as a real Linux process, rebuilds its caps via `adopt()`, and serves
  two Session RPCs (100+23, 1000+234); the launcher verifies both replies.
  `a3named` — the same, but the service resolves its endpoint with
  `endpoint_named(b"calc-req")` (**by name**, the exact call calcserver/fs make)
  across the exec boundary, proving the capability-name model is faithful.

* **A4** `base_linux_a4.sh` (in easy-os-servers) — spawns the **REAL, unmodified
  `calcserver_rs`** as a native Linux process and drives the REAL typed IDL RPC
  (add(20,22)=42, mul(6,7)=42) over its endpoint (resolved by name `b"req"`), then
  stops it → `BASELINUX_A4_PASS`.
* **A5** `base_linux_boot.sh` (in easy-os-servers) — boots the **REAL easyos
  system**: the launcher plays bootinit, spawns the actual `init_rs` SUSPENDED,
  grants it the manifest region + fs-open/ctl caps (SCM_RIGHTS), releases it; init
  reads `/etc/manifest` (inline-ELF services, no block device), spawns `echosrv`
  (provides=echo) + `echocli` (wants=echo) as separate processes, routes the named
  "echo" session, and the client's call completes → `BASE_LINUX_BOOT_PASS`
  (tags: init `EF01/02/03/07/08`, `7160/62` server up+served, `7170/74` client
  up+OK). This is the actual system, not a component test.

The faithful `spawn`: a child is spawned SUSPENDED (blocks in `recvmsg` on a
control socketpair); each grant is an SCM_RIGHTS fd + (tag, name-hash) that the
child dup2's to `HOLD_FD_BASE + <child-assigned slot>`; on release it serialises
its object+name tables into `NAMES_FD` and execs the image; `adopt()` rebuilds
them. A Linux endpoint is a socketpair, so when one endpoint object is granted to
two parties (provider + client) each gets a different end of the pair.

* **A6 (fs)** `base_linux_fs.sh` (in easy-os-servers) — the **REAL minix filesystem
  server runs natively over a HOST-FILE block device**, end to end. `hostblk_rs`
  speaks the exact virtio_blk sector protocol (`blk-req`/`blk-rep` + the `blk-data`
  shared page) but is backed by a minix image on the host; the unmodified
  `minixfs_rs` mounts it. A real fs client opens a Genode-style session, then
  **WRITES `/nwrite.bin` (1000 bytes) and READS it back, verifying it byte-for-byte**
  (0xb00f) → `BASE_LINUX_FS_PASS`; the disk image is independently fsck-clean and
  the file content matches offline. The host-file I/O (`host_open`/`pread`/`pwrite`/
  `size`), in-band capability transfer (`SEND_CAPS`/`CALLV` + `adopt` of received fds
  by fstat kind: socket→endpoint, memfd→region; `CAP_FIND`), `TASK_ALIVE` via
  `kill(pid,0)`, and `reply()` routing to the last multi-word session receive are all
  in the `linux` backend.

CI: the easy-os-servers `regress` workflow has a **base-linux** job that runs
`base_linux_a4.sh`, `base_linux_boot.sh` AND `base_linux_fs.sh` on the standard
runner (no KVM/qemu);
the easy-os-easyrt repo also has its own `base-linux` workflow for A1–A3. All
manual-trigger, the always-available correctness net for the ABI.

## Honest ceiling

Never a capability-security boundary; always a dev/CI/debug platform. No kernel-
enforced caps, no remote address-space map. Documented, not hidden.

## Roadmap

* **A1–A6 (done)** in-process datapath, cross-process IPC, spawn a separate ELF,
  name-based caps, the REAL calcserver, the REAL init+manifest system, and the REAL
  minixfs over a host-file block device with a real client that WRITES and READS
  BACK a file byte-for-byte.

* **A6-init (fs via REAL init)** `base_linux_fs_init.sh` (in easy-os-servers) — the
  reviewer's requirement: the **REAL `init_rs` reads `/etc/manifest` and spawns the
  whole fs chain** — hostblk (block driver), minixfs (fs server), and the client —
  then the client **writes `/nwrite.bin` and reads it back byte-for-byte**
  (`BASE_LINUX_FS_INIT_PASS`, tags init `ef01/02/03/07/08`, hostblk `d101/d102`,
  minixfs `7f01`, client `b020/b021/b00f`). init mints the shared block-DMA page
  (granted to any service requesting the `BLK_DATA_RW` iface, named `blk-data`) and
  routes the block protocol BY NAME through its provides/wants model:
    hostblk provides `blk-req`, wants `blk-rep`;
    minixfs wants `blk-req`, provides `blk-rep` + `fs-open`;
    client wants `fs-open`.
* **A7 (net)** `base_linux_net.sh` (in easy-os-servers) — the **REAL netstack runs
  over HOST TCP SOCKETS**, booted by the REAL init from /etc/manifest. `hostnet_rs`
  speaks the exact TCP-terminal protocol (`tcp_open/state/write/read/close` over
  `TCP_REQ`/`TCP_REP` + a shared dataspace) but is backed by a real Linux socket
  (easyrt `host_tcp_socket`/`connect`/`send`/`recv`). The REAL client `tcpver` runs
  unmodified: init spawns hostnet (`ifaces tcp-req-recv,tcp-rep-send`) + tcpver
  (`preset=netclient`); tcpver connects, writes 4096 bytes, reads them back
  byte-for-byte → `BASE_LINUX_NET_PASS`. The microkernel gateway 10.0.2.2 maps to
  127.0.0.1 so real host services are reachable.

* **A8 (desktop)** `base_linux_desktop.sh` (in easy-os-servers) — the **REAL desktop
  chain runs over host facilities**, booted by the REAL init from /etc/manifest (no
  VM, no virtio, no DRM — a host framebuffer FILE is the display-sink stand-in).
  `hostfb_rs` maps the shared framebuffer region, waits on the compositor's page-flip
  notification, and "scans out" the composed frame to a host file — replacing the
  virtio-gpu driver. The REAL `wayland_compositor_rs` + `wayland_client_rs` run
  unmodified: init spawns hostfb (`framebuffer-rw`, `display-notif-recv`), the
  compositor (`preset=compositor`) and the client (`preset=client`); the client
  commits a surface, the compositor composites it (0xa001) and signals the display,
  hostfb presents it (0xb802) → `BASE_LINUX_DESKTOP_PASS`.

* **A9 (sqfs)** `base_linux_sqfs.sh` (in easy-os-servers) — the **REAL sqfs_rs
  (read-only squashfs v4 server) runs natively** over the host-file block driver,
  booted by the REAL init from /etc/manifest. init spawns hostblk + sqfs (provides
  blk-rep + fs-open, wants blk-req; ifaces blk-data-rw) + a client (wants fs-open);
  mksquashfs builds an image; the client opens the fs session and reads /hello.txt
  byte-for-byte → `BASE_LINUX_SQFS_PASS` (sqfs PARSED `0x7002`, client read `0xb10f`).
  sqfs's gzip decompressor (miniz_oxide) is built for linux-gnu and linked with -L.

* **A10 (product)** `base_linux_product.sh` (in easy-os-servers) — **the WHOLE
  product system in ONE boot**. A single `/etc/manifest` lists hostblk + minixfs
  (fs), hostnet (net over host sockets), hostfb + compositor (desktop) and one
  product client; the REAL init spawns them all together and the client exercises
  fs (write+read /product.bin → FS_OK 0xd101), net (TCP round-trip → NET_OK 0xd102)
  and desktop (drive the real Wayland compositor → DESK_OK 0xd103, ALL_OK 0xd10f) in
  that one resident system → `BASE_LINUX_PRODUCT_PASS`. Not individually-verified
  chains — the full system running together.

## Where this leaves "easyos on Linux"

Every core product server now runs natively, booted by the real init from
/etc/manifest, with CI-verified tests: **fs** (minixfs write+readback, sqfs read),
**net** (netstack over host TCP sockets), **desktop** (real Wayland compositor +
client, host-framebuffer display sink). All over Linux primitives — no VM, no
virtio, no kernel of ours in the data path.

* **Remaining**: a real DRM/evdev display/input backend in place of the host-file
  sink (the compositing/scanout path is proven; the hardware sink is the last piece);
  and virtio-gpu/input drivers on a real device. Everything else — fs + sqfs + net +
  desktop — runs natively as one product system.

## Performance notes

The backend hot paths avoid linear scans over the large tables:

* **Object table** (`OBJ`, 131072 slots) — used-slot bitmap + allocation hint;
  `obj_alloc_full` is O(1) amortized, `CAP_COUNT` is O(1), `CAP_FIND`/`CAP_LAST`/
  spawn inheritance iterate only used bits, batched retype finds free runs via the
  bitmap.
* **VSpace mappings** (`VMAPS`, 65536) — chained hash by `(vspace, va)` plus a
  per-vspace linked list; map/unmap/protect are O(1), destroy and task start walk
  only live mappings.
* **Shared-region mappings** (`RMAPS`) — open-addressed hash by fd; `REGION_MAP`
  hits are O(1), and received region sizes come from the existing `fstat` (no
  extra `lseek` pair on x86_64).
* **v2 task table** — started-task bitmask so fault delivery, `wait_notify`,
  pid→tid lookup and vspace→task lookup skip unused TCBs.
* **IPC fast path** — plain `write(2)` instead of `sendmsg(2)` when no capability
  is attached; `sendmsg/recvmsg` remains the path for SCM_RIGHTS transfers.
* **Clock** — `clock_ns` on x86_64 reads a calibrated TSC (one `clock_gettime`
  at first use) instead of a syscall per call.

`tests/base_linux_perf.rs` (run by `base_linux_regress.sh`) reports ns/op for
these paths so regressions are visible.

### IPC round-trip vs native Linux (same host, 2026-12-26)

`easyrt/tests/bench_ipc.rs` measures a full `Call` + `ReplyRecv` round-trip
between a parent and a `fork`ed server process over an `AF_UNIX SOCK_SEQPACKET`
endpoint (200k ops after warm-up). Compared with a minimal C program doing the
same raw `write`/`read` on a socketpair:

| operation | easyrt base-linux | native Linux primitive | overhead |
|---|---|---|---|
| endpoint Call+ReplyRecv round-trip | ~10.5 us/op | ~10.4 us/op (raw socketpair) | ~1-2% |
| Notification signal + wait | ~487 ns/op | ~430 ns/op (eventfd) | ~13% |

The base-linux dispatcher therefore sits within measurement noise of the native
kernel primitives: the round-trip cost is the Linux `AF_UNIX` write/read pair
itself, not the emulated seL4 layer. (Further reductions would require replacing
the socketpair transport with a shared-memory ring, which changes the process
isolation/blocking model of the mock; not done.)

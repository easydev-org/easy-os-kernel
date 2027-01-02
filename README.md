# rust-microkernel (easyos kernel)

A capability-based microkernel written in `no_std` Rust, targeting three
architectures:

| target | boot platform | accelerator in CI |
|---|---|---|
| x86_64 | `qemu-system-x86_64 -machine microvm` (PVH) | KVM |
| aarch64 | `qemu-system-aarch64 -machine virt,secure=on` | TCG |
| riscv64 | `qemu-system-riscv64 -machine virt` (S-mode kernel) | TCG |

Not POSIX. No libc. No dynamic linking. Statically linked, self-contained.
The kernel's authority model is capabilities, not uid/root/paths.

**Release: `v0.0.1`** — first seL4-aligned, three-architecture milestone.
See [`CHANGELOG.md`](CHANGELOG.md) for the release notes and
[`DEVELOP.md`](DEVELOP.md) for the build/test/architecture guide.

## seL4 alignment

The kernel implements the seL4 ABI and object model: seL4 capability
derivation/revoke (MDB), endpoint/notification IPC, reply objects, MCS
scheduling contexts (budget/period/refill, timeout faults, yield-to),
explicit PageTable/VSpace objects (ring-3 `Page_Map` never allocates
intermediate tables), untyped retype, VCPU/EPT (x86/aarch64) and IOMMU,
and an in-object `Entry`/state layout with no global object registries and
no scheduler task table (a thread handle is the TCB's `tcb_t*`). The
per-architecture invocation decoders live in `src/arch/<arch>/syscall.rs`
(seL4 `src/arch/<arch>/object/*.c`), so the shared decoders contain no
`cfg(target_arch)` branches. Details and the current status:
[`docs/sel4-align.md`](docs/sel4-align.md),
[`docs/KERNEL-ABI.md`](docs/KERNEL-ABI.md),
[`docs/sel4-vs-easyos-comparison.md`](docs/sel4-vs-easyos-comparison.md).

### Regression status (v0.0.1)

| suite | target | result |
|---|---|---|
| `ktest/build.sh` | x86_64 (KVM) | 899 passed / 0 failed |
| `ktest/build.sh` | aarch64 (TCG) | 746 passed / 0 failed |
| `ktest/build.sh` | riscv64 (TCG) | 733 passed / 0 failed |
| coreland `tests/run_qemu_arch.sh` | aarch64 / riscv64 | PASS |
| coreland `tests/issue46_smoke.sh`, `tests/run_qemu.sh` | x86_64 | PASS |

## Build & test (quick start)

```bash
./build.sh                         # x86_64 product kernel -> build/kernel.elf
bash scripts/build-full-arch.sh aarch64 /tmp/kernel-a64.elf
bash scripts/build-full-arch.sh riscv64 /tmp/kernel-rv.elf
bash ktest/build.sh x86_64         # kernel regression suite (also aarch64 / riscv64)
```

Requirements: a `rustc` with the `x86_64-unknown-none`,
`aarch64-unknown-none` and `riscv64-unknown-none` targets, `ld`/`objcopy`,
and QEMU (`qemu-system-x86_64` with `/dev/kvm` for the x86_64 suite,
`qemu-system-aarch64`, `qemu-system-riscv64`). The product kernel is
self-contained: userland arrives at boot via `-initrd` (see
`docs/KERNEL-ABI.md`).

## Historical milestones (single-architecture bring-up, M0–M29)

The table below records the original x86_64 bring-up path; the kernel has
since been reorganised around the seL4 model on all three architectures
(see "seL4 alignment" above).

| Milestone | What | State |
|---|---|---|
| **M0** | PVH boot stub → long mode → seL4 high-half kernel (`PPTR_BASE` direct map, `PPTR_TOP` image, `KDEV_BASE` devices, issue #46) → COM1 serial | ✅ prints `RUST-MK-OK` |
| **M1** | Capability table (mint / derive / revoke) + endpoint message IPC | ✅ 6/6 PASS |
| **M2a** | PVH `hvm_start_info` memory-map parsing | ✅ reports RAM regions |
| **M2b** | Physical frame allocator (bitmap) + kernel heap (`GlobalAlloc`) | ✅ alloc/contig/heap PASS |
| **M2c** | Static ELF loader: load + execute a self-contained non-PIE server; reject dynamic ELF | ✅ exec + reject PASS |
| **M3** | Ring-3 user mode: GDT/TSS, IDT, per-process page tables, `int 0x80` syscall, page-fault isolation | ✅ |
| **M4** | Cooperative scheduler (real context switch), blocking rendezvous IPC, capability transfer over IPC | ✅ |
| **M5** | Preemptive scheduling: 8259 PIC remap + 8254 PIT @100Hz, IRQ0 time-slice preemption | ✅ |
| **M6** | Shared read-only clock page (vDSO-style, no syscall), clock-page capability, task address-space + cap reclamation | ✅ |
| **M7** | User-mode random resource server: client reaches it only via endpoint capabilities, over blocking IPC | ✅ |
| **M8** | First-class kernel objects (endpoint/shared page): create/destroy, object-triggered revocation across all task tables | ✅ |
| **M9** | Capability derivation tree + recursive revoke (seL4 `cteRevoke` semantics) | ✅ |
| **M10** | Declarative capability topology + atomic switch (archived; declarative policy now lives in ring 3: `manifest` + `init_rs`, see `docs/KERNEL-ABI.md`) | ↪ userland |
| **M11** | Two-phase atomic apply + `SYS_TOPO_APPLY` user-space interface (archived with the in-kernel topology module) | ↪ userland |
| **M12** | Shared-page objects bound to physical frames; zero-copy mapping into multiple tasks (`SYS_SHARED_MAP`) | ✅ |
| **M13** | `fs` resource server (ring-3 ramdisk) serving files through the shared-page data plane; IPC carries only request/length | ✅ |
| **M14** | Destroy unmaps a shared page's frame from all address spaces before freeing (no dangling mapping); task exit no longer frees foreign frames | ✅ |
| **M15** | POSIX-shaped, capability-native shell: `ls`/`cat` over capped fs endpoints + shared data page (no POSIX/libc/paths underneath) | ✅ |
| **M16** | Topology generations + one-step rollback (`switch` records a generation, `rollback` re-applies the previous) | ✅ |
| **M17** | virtio-mmio block device driver (legacy v1 layout): find device, set up virtqueue, read a real disk sector | ✅ |
| **M18** | Ring-3 block server: disk exposed as a `Block` capability; client reads sectors through it, zero-copy via shared page | ✅ |
| **M19** | Disk-backed filesystem server: parses an easyfs on-disk format from real disk sectors and serves files over the *same* IPC — a swappable fs server | ✅ |
| **M20** | fs protocol carries metadata: `ls` reads directory names from the on-disk table (not client-side constants); cat returns name too | ✅ |
| **M21** | Multiple FS servers coexist: one client mounts both a disk easyfs and an in-memory memfs, selected purely by capability set | ✅ |
| **M23** | Multi-cap message: a mount server transfers a complete fs handle (data page + req/reply endpoint caps) in one IPC message | ✅ |
| **M24** | Block write path: virtio-blk write; a ring-3 task with a `Block` WRITE cap writes a real disk sector (verified persisted in the image file) | ✅ |
| **M25** | Writable easyfs: a ring-3 task creates a file on disk (superblock + data sector updated); kernel re-reads the image to confirm persistence | ✅ |
| **M26** | Writable cap-native shell: `ls`/`touch`/`cat` over a writable fs server, creating and reading a file from the shell | ✅ |
| **M27/M28** | virtio-net device + ring-3 network server: send an ARP request and receive the ARP reply (RX verified with a socket-netdev peer) | ✅ |
| **M29** | Pure ring-3 virtio-blk driver: kernel has NO virtio in this path — it mints a `Device` capability + maps MMIO; the driver (ring 3) programs the device and does DMA via a shared page | ✅ |

## Layout

```
boot.S        PVH (Xen PHYS32_ENTRY) boot stub: 32-bit entry, sets up page
              tables, enters long mode, forwards hvm_start_info to kmain.
interrupts.S  Uniform ISR stubs (push GPRs, call isr_dispatch, iretq).
link.ld       Loads at 0x100000; .note.Xen first; exposes __kernel_end.
src/main.rs   kmain + product boot (parse PVH, init PMM/heap/IDT/paging, then
              load the bootstrap (init) from a PVH module and run it). Panic handler.
              The archived in-kernel self-test cascade was REMOVED — validation is
              the userspace QEMU regressions (easy-os-servers/tests).
src/serial.rs COM1 (0x3f8) serial driver (polled) + hex/dec helpers.
src/boot.rs   PVH hvm_start_info + memory-map parsing.
src/pmm.rs    Physical frame allocator (bitmap, 4 KiB frames), reserve_range.
src/heap.rs   Bump allocator over contiguous PMM frames (GlobalAlloc).
src/elf.rs    Minimal static ELF64 loader (non-PIE, rejects PT_INTERP/DYNAMIC).
src/gdt.rs    GDT (kernel/user code+data, TSS) for ring-3 transitions.
src/idt.rs    IDT + trap dispatch (#PF, #GP, #DF) + syscall gate (DPL=3).
src/paging.rs Per-process page tables; seL4 x86_64 layout (PPTR_BASE direct map, PPTR_TOP kernel ELF, KDEV_BASE devices in PML4[511]), user VSpace low half private (issue #46).
src/user.rs   Build user address space + `enter_user_iretq` primitive.
src/sched/     Preemptive/cooperative scheduler, per-task kernel stacks +
              context switch, blocking rendezvous IPC with capability transfer.
src/timer.rs  8259 PIC remap + 8254 PIT programming for IRQ0 preemption.
src/clock.rs  Shared read-only clock page (vDSO-style) + mapping into tasks.
src/object.rs First-class kernel objects + lifecycle (create/destroy/revoke).
src/platform.rs Platform description only: the virtio-mmio window fact + slot
              enumeration (reads MAGIC/DEVICE_ID to build a device tree).
(no src/virtio.rs — the kernel contains no device drivers)
src/cap.rs    Capability table: Rights bitmask, Cap, mint/derive/revoke.
testprog/     Host-side helpers for the kernel's own boot path only (mkmanifest.py
              + benchmark scripts). The product kernel embeds NO user programs or
              guest images — userland arrives via `-initrd`. (The old in-kernel
              self-test ELFs and the archived debug build were REMOVED; validation
              is the userspace QEMU regressions.)
build.sh      rustc + link (self-contained): builds build/kernel.elf from src/ +
              asm/ + link.ld only. Optional `run` boots it under KVM.
```

## Build & run

**KVM is required — this project does not run under TCG.** Build anywhere, but
`./build.sh run` refuses to use TCG; run it inside a KVM-enabled sandbox
(`/dev/kvm` present, e.g. a privileged pod with `hostPath: /dev/kvm`).

```bash
cd rust-microkernel
./build.sh          # builds build/kernel.elf (host toolchain, no KVM needed)
./build.sh run      # boots it on qemu -machine microvm,accel=kvm (requires /dev/kvm)
```

Expected console:

```
[mk] Rust microkernel M0 booting on qemu -machine microvm
[mk] long mode + identity map (1 GiB, 2 MiB pages) OK
RUST-MK-OK
[mk] M2a: PVH boot info / memory map
[mk]   RAM regions=...
[mk] M2b: physical page allocator + heap
[mk] CPU: ... PCID=1 INVPCID=1
[mk] SYSCALL=1
[mk]   PIT @100Hz, IRQ0 -> vector 0x20, interrupts enabled
[mk] product boot: loading bootstrap from PVH module
[mk]   bootstrap module paddr=0x... size=...
[mk]   cpio initramfs; locating /init
[mk]   spawned root task init tid=1
[mk]   granted boot archive region to init (size@0)
[mk]   granted root task service endpoint caps
[mk]   syscall#1 log from task 1 (rdi=...)   <- init running; services follow
```

The kernel itself boots, sets up memory/IDT/paging, then loads the bootstrap
(`init`) from the PVH module (`-initrd`) and hands over the system. Everything
above `product boot:` is machine init; everything after is your userland.

## Kernel ABI (v2)

The userspace ABI is **ABI v2** — see [`docs/KERNEL-ABI.md`](docs/KERNEL-ABI.md)
for the 25 core syscalls, the `INVOKE` capability-invocation method tables,
object kinds, rights, and the freeze rules. Object operations are `INVOKE`
methods on a capability (slot + method number), so new functionality is added
by adding methods or writing ring-3 servers, not by growing the syscall table.

## Design notes embedded here

- **Kernel purity boundary.** The kernel holds only *mechanisms*: paging, the
  physical-frame allocator, the heap, GDT/IDT/ring-3 entry, the scheduler,
  blocking IPC + capability transfer, the capability table + object lifecycle,
  the PIT/clock, and `platform` (device *enumeration* only — it reads the
  read-only MAGIC/DEVICE_ID to build a device tree, like ACPI/DT). It contains
  **no device drivers**.
  - Ring-3 drivers obtain a `Device` capability (`SYS_PLATFORM_DEVICE`), map the
    MMIO window with `SYS_DEVICE_MAP` (at a high user VA so every page-table level
    is U/S=1), learn shared pages' physical addresses with `SYS_SHARED_PHYS` for
    DMA rings, then program the device and poll it themselves.
  - **Block** (userland `virtio_blk_rs`): all disk access goes through a ring-3
    driver over IPC (fs servers hold ep60/ep61 + a shared page; `SYS_BLK_*` do not
    exist). **Net** (userland `netstack_rs`): the ring-3 driver initialises the
    device and reads its MAC via the same Device-cap/DMA path. The kernel has
    **zero virtio code** (`virtio.rs` deleted).

- **Boot:** QEMU's PVH loader hands us `hvm_start_info` in `%ebx`; the stub (`.boot`
  at physical 0x100000) stashes it, builds the initial page tables: a 2 MiB low
  identity map (transition only) in PML4[0] and, in PML4[511], the seL4 kernel
  PDPT with a 1 GiB direct-map leaf at PDPT[0] (`PPTR_BASE`) and a 1 GiB kernel
  ELF leaf at PDPT[510] (`PPTR_TOP`); it enters long mode, jumps to the
  high-half entry and passes the pointer to `kmain`. After PMM init `kmain`
  switches to the seL4 kernel root (`PPTR_BASE` direct map for 0..509 GiB,
  `KERNEL_ELF_BASE = PPTR_TOP + 0x100000` at PDPT[510], `KDEV_BASE` 4 KiB device
  page table at PDPT[511], plus the 0x8000 AP trampoline page); the low identity
  map is gone. No GRUB, no multiboot parser needed.
- **Address space (issue #46, seL4-aligned):** constants and layout follow
  `include/plat/pc99/plat/64/plat_mode/machine/hardware.h`:
  `PPTR_BASE = 0xffffff8000000000` (PML4[511], `ptrFromPAddr(pa) = PPTR_BASE + pa`),
  `PPTR_TOP = 0xffffffff80000000`, `KERNEL_ELF_BASE = 0xffffffff80100000`
  (kernel linked there), `KDEV_BASE = 0xffffffffc0000000` (APIC at `PPTR_APIC`,
  IOAPIC at `PPTR_IOAPIC_START`, VT-d units at `PPTR_DRHU_START + i*PAGE`, each a
  4 KiB PTE with PCD|PWT|global|RW and XD=0). All kernel mappings have XD=0
  (matching seL4). Object ids / `Entry.frame` / cap pointers are kernel pointers
  (`pptr`), encoded in capabilities with seL4's `field_ptr` rule (48-bit value,
  bit 47 sign-extended to 64 bits); hardware-boundary fields (PTE, CR3, EPT,
  VMCS, IOMMU) store physical addresses. Every new VSpace copies only
  `copyGlobalMappings` (PML4[510] = per-VSpace metadata / TLB bitmap slot,
  PML4[511] = kernel window); the low half (PML4[0..510]) is private to the
  user, so non-PIE `ET_EXEC` binaries at 0x400000 / 0x401000 load and map
  normally.
- **Memory:** a bitmap PMM (4 KiB frames, up to 4 GiB) over the RAM regions from
  the PVH memmap; a bump heap grows from contiguous PMM runs.
- **Static ELF, no ld.so by design:** the loader rejects `PT_INTERP`/`PT_DYNAMIC`
  outright. Non-PIE images load at their link-time addresses.
- **Ring-3 isolation:** a GDT with user code/data (DPL=3) + a TSS (rsp0 for
  kernel-stack-on-interrupt) and an IST1 for #PF/#DF; per-process page tables put
  the kernel window (supervisor, PML4[510..511]) in the high half and the user
  image (U/S=1) anywhere in the low half.
  `int 0x80` is a DPL=3 gate.
- **Scheduler + IPC (M4, seL4 per-CPU kernel stack model):** one static kernel
  stack per CPU (not per task). Trap entry switches to the CPU stack, saves the
  interrupted user register/FPU context into the TCB (`Task`), runs the
  syscall/IPC/fault logic, then `schedule()` picks the next runnable task and
  `return_to_user()` restores the selected TCB's full register + FPU frame and
  enters user mode. Blocking paths only enqueue/wake tasks and request a
  reschedule; they never switch kernel stacks mid-syscall. Endpoints are
  rendezvous (sender blocks until a receiver arrives and vice-versa); sending
  requires a `SEND` cap and transfers an optional capability into the receiver's
  table (no amplification).
- **Preemption (M5):** the 8259 PIC is remapped so IRQ0 = vector 0x20; the 8254
  PIT fires at 100 Hz. On each tick `sched::preempt()` round-robins user tasks.
  Preemption only happens when the interrupted context was ring 3 (`cs&3==3`),
  so a syscall holding kernel locks is never preempted mid-operation.
- **Shared pages, not IPC, for high-frequency data (M6):** the kernel owns one
  clock frame and updates it on each tick. Every task's address space maps it
  **read-only** at `CLOCK_VA` (512 GiB + 32 MiB) and holds a `READ`-only
  `ClockPage` capability. Reading time is a plain memory load — no syscall, no
  IPC — matching "laptop"/"vDSO" design. This is the vDSO pattern expressed as a
  capability.
- **Reclamation:** when a task exits, its address space (page-table frames +
  user image/stack frames, skipping the shared clock frame and kernel identity
  map) and its capability table are freed from the idle context, proving no leak.
- **First-class objects (M8):** endpoints and shared pages are now real kernel
  objects with a lifecycle (`object::create` / `object::destroy`). Destroying an
  object revokes every capability that references it across *all* task tables —
  the "object lifetime + revoke" half of the capability design, exercised from
  user space via `SYS_INVOKE` (Untyped_Retype / CAP_M_DELETE).
- **Derivation tree + recursive revoke (M9):** every capability records the slot
  it was derived from (`parent`). `CapTable::revoke` collects the whole derivation
  subtree (root + descendants, via fixed-point parent-link expansion) and clears
  it, matching seL4 `cteRevoke`. Revoking a mid-tree cap removes only its own
  subtree, leaving siblings and the root intact.
- **Shared-page zero-copy (M12):** a `SharedPage` object owns one physical frame.
  Any task holding a capability to it maps *that same frame* into its address
  space via `SYS_SHARED_MAP`. Two tasks exchange data by writing/reading the
  shared frame directly — IPC carries only the capability (authorization) and a
  signal, never the data. Destroying the object frees the frame.
- **Filesystem as a service (M13):** a ring-3 ramdisk server serves files over the
  shared-page data plane. A client sends a file id (IPC), the server writes the
  file bytes into the shared frame and replies with the length (IPC); the client
  reads the bytes straight from the shared frame. **No file data crosses IPC** —
  the same pattern `fs`/`net` servers use for bulk transfer.
- **Safe destroy (M14):** destroying a shared-page object first unmaps its frame
  from every task's page tables (and invalidates the TLB), then revokes caps, then
  frees the frame — so no task keeps a dangling mapping to freed memory. Task exit
  likewise only frees frames it owns, never a live object's frame or the clock page.
- **Capability-native shell (M15):** the userspace shell gives a POSIX-shaped UX
  (`easyos>` prompt, `ls`, `cat <n>`) while doing everything through capabilities:
  it talks to an fs server over IPC endpoints it holds caps for and reads file
  bytes from a shared-page object. No POSIX, no libc, no path resolution — the
  familiar shape sits on top of the capability model, not the other way around.
- **Generations + rollback (M16):** `topology::switch(plan)` applies a plan and
  records it as a new generation (a ring of the last `MAX_GENERATIONS` plans).
  `rollback()` re-applies the previous generation's plan — a one-step, atomic undo
  of a topology switch, the NixOS-style "go back a generation" capability.
- **Real block device (M17):** a polled virtio-mmio block driver finds the device
  on the MMIO bus, negotiates features, sets up one virtqueue (legacy v1 layout:
  a single page-aligned desc+avail+used region addressed by `QUEUE_PFN`), issues a
  read request through the ring, and reads sector 0 of a real disk image. (QEMU's
  microvm virtio-mmio reports VERSION=1 and uses the legacy register offsets.)
- **Disk as a capability (M18):** a ring-3 block server holds a `Block`
  capability (and a shared-page cap). A client asks it for a sector over IPC;
  the server issues `SYS_BLK_READ(block_slot, sector, page_slot)`, so the kernel
  performs the virtio transaction on the server's behalf and drops the 512 bytes
  straight into the shared page. The client then reads that page — disk data is
  **never copied through IPC**, only the sector number and a status word are.
- **Swappable filesystem (M19):** the fs server now reads an **easyfs** on-disk
  format (superblock + file table at sector 0, file data at later sectors) from
  the real virtio-blk disk via a `Block` cap, yet serves files over the exact same
  IPC protocol the earlier in-memory server used — the client is byte-for-byte
  unchanged. This shows a filesystem server is just a capability component: swap
  it (ext4, FAT, network fs) and, as long as it holds the same endpoint + page
  caps and speaks the same protocol, clients are unaffected. In this OS multiple
  filesystem servers can even coexist, each behind its own caps.
- **Mount by capability (M21):** two different fs servers run at once — a disk
  easyfs server (needs a `Block` cap) and an in-memory memfs server (needs none).
  A single client mounts **both** simultaneously, addressing each by its own
  endpoint caps + data page; a `mount` request (`-3`) returns the fs type name. No
  global mount table, no VFS singleton: which filesystem you see is decided purely
  by which capabilities you hold.
- **Multi-capability messages (M23):** an IPC message can carry up to
  `MAX_XFER_CAPS` (4) capabilities. A mount server uses this to transfer a whole
  filesystem handle — the shared data page plus the request-SEND and reply-RECV
  endpoint caps — in one message, so a client that started with only mount-server
  access ends up able to talk to the filesystem directly. This is the practical
  form of "dynamic mount by capability transfer".
- **Write path (M24):** the virtio-blk driver now supports writes (a request with
  a guest-provided data descriptor). A ring-3 task holding a `Block` cap with
  WRITE rights calls `SYS_BLK_WRITE(block, sector, page)` to flush a shared page
  to disk; the write is verified by reading the sector back and by the kernel
  re-reading the image file. Writes are gated by the capability's rights, so a
  read-only `Block` cap can never write.
- **Writable filesystem (M25):** the fs server now *creates* files. On a create it
  appends a file-table entry, flushes the updated superblock (sector 0) to disk via
  `SYS_BLK_WRITE`, and writes the file's data sector; `ls` immediately reflects the
  new file and its content reads back correctly. Verified end-to-end: the on-host
  disk image's superblock now reports 4 files and the new file's bytes are on disk.
- **Writable shell (M26):** the capability-native shell now runs `ls`, `touch`
  and `cat` against a writable fs server. Typing `touch notes.txt` creates a file
  on disk, the next `ls` shows it, and `cat` reads it back — all through the same
  capability endpoints + shared data page, no POSIX.
- **Networking as a capability (M27/M28):** a polled virtio-net driver (legacy
  v1 layout, TX + RX queues) lets a ring-3 network server transmit and poll for
  Ethernet frames. A client writes a frame into a shared page and asks the server
  over IPC; the ring-3 netstack server sends it through its device capability (archived M27/M28 ABI v1 name: `SYS_NET_SEND`), gated by a
  `Net` capability. TX is verified via a pcap dump; RX is implemented (buffers
  posted, used-ring polled) and runs safely, though the available QEMU netdev
  setups in CI do not inject a reply frame.
- **RX verified (M28):** RX works end-to-end. `./build.sh run` boots under KVM
  with a socket-netdev peer that injects an ARP reply; the guest's virtio-net RX
  ring receives it and the client verifies it (this required using the legacy
  10-byte virtio-net header, not the modern 12).
- **Declarative configuration is ring-3 policy.** The earlier in-kernel
  declarative topology prototype (M10/M11: `topology::apply`, `SYS_TOPO_APPLY`,
  generations) was archived; the kernel only offers the capability primitives
  (`CAP_COPY/DERIVE/REVOKE`). The declarative layer is now the user-space
  `manifest` crate + `init_rs` (desired state, reconcile loop, generations,
  switch/rollback) and `zonemgr_rs` (per-zone fragments with quotas) — see the
  userland `docs/declarative.md`.
- **Capability = authority.** Slots are per-object handles; `derive` only weakens
  rights (`GRANT` required, no amplification). `revoke` empties the slot.
- **IPC is capability-gated.** Sending requires `SEND`; a read-only derived cap
  cannot send. No global namespace reaches an endpoint.
- **`no_std` + `alloc`.** Only `core` + `alloc` (with our `GlobalAlloc`); no libc.

## Roadmap

- ~~**M2**~~: ✅ physical page allocator, heap, static non-PIE ELF loader.
- ~~**M3**~~: ✅ ring-3 user mode (GDT/TSS/IDT), per-process page tables,
  `int 0x80` syscall, page-fault isolation.
- ~~**M4**~~: ✅ cooperative scheduler (real context switch), blocking rendezvous
  IPC, capability transfer over IPC.
- ~~**M5**~~: ✅ preemptive timer scheduling (PIC remap + PIT IRQ0, ring-3-only
  preemption to avoid kernel re-entrancy).
- ~~**M6**~~: ✅ shared read-only clock page (vDSO-style), clock-page capability,
  address-space + capability reclamation.
- ~~**M7**~~: ✅ user-mode random resource server over capability IPC.
- ~~**M8**~~: ✅ first-class kernel objects with create/destroy + object-triggered
  revocation across task tables.
- ~~**M9**~~: ✅ capability derivation tree + recursive revoke (seL4 `cteRevoke`).
- ~~**M10/M11**~~: ↪ archived; declarative configuration moved to ring 3
  (`manifest` crate + `init_rs` reconcile/generations in easy-os-userland).
- ~~**M12**~~: ✅ shared-page objects bound to physical frames, mapped zero-copy
  into multiple tasks (`SYS_SHARED_MAP`); data never crosses IPC.
- ~~**M13**~~: ✅ `fs` resource server (ring-3 ramdisk) serving files through the
  shared-page data plane; IPC carries only the request id and length.
- ~~**M14**~~: ✅ destroy unmaps a shared page's frame from all address spaces
  before freeing it; task exit no longer frees frames it doesn't own.
- ~~**M15**~~: ✅ POSIX-shaped, capability-native shell (`ls`/`cat`) over capped fs
  endpoints + a shared data page — no POSIX, no libc, no paths underneath.
- ~~**M16**~~: ✅ topology generations + one-step rollback (`switch` records each
  applied plan; `rollback` re-applies the previous generation).
- ~~**M17**~~: ✅ virtio-mmio block device driver — find the device, set up the
  virtqueue, and read a real disk sector (verified against a known disk image).
- ~~**M18**~~: ✅ ring-3 block server — the disk is a `Block` capability; a client
  reads sectors through the server, zero-copy via a shared page (`SYS_BLK_READ`).
- ~~**M19**~~: ✅ disk-backed filesystem server — parses an easyfs on-disk format
  from real disk sectors and serves files over the *same* IPC protocol, proving
  a filesystem server is a swappable capability component (client unchanged).
- ~~**M20**~~: ✅ fs protocol carries metadata — `ls` reads directory names from
  the on-disk file table (not client-side constants); cat also returns the name.
- ~~**M21**~~: ✅ multiple filesystem servers coexist — one client mounts a disk
  easyfs server *and* an in-memory memfs server at once, distinguished purely by
  which capability set (endpoints + data pages) it was granted; a `mount` request
  reports each fs type.
- ~~**M23**~~: ✅ multi-capability IPC message — an IPC message can carry up to 4
  capabilities, and a mount server transfers a complete filesystem handle (data
  page + request-SEND + reply-RECV endpoint caps) in a single message; a client
  that started with only mount access gains and uses a full fs connection.
- ~~**M24**~~: ✅ block write path — virtio-blk write; a ring-3 task holding a
  `Block` WRITE cap writes a real disk sector (`SYS_BLK_WRITE`), reads it back,
  and the kernel independently re-reads the image to confirm persistence.
- ~~**M25**~~: ✅ writable easyfs — a ring-3 task creates a file on disk: the fs
  server appends a superblock entry (flushed to sector 0) and writes the data
  sector; `ls` grows and the content reads back; the kernel re-reads the image to
  confirm the new file persisted.
- ~~**M26**~~: ✅ writable capability-native shell — `ls`/`touch`/`cat` over a
  writable fs server: the shell lists files, `touch` creates one on disk, `ls`
  reflects it, and `cat` reads it back.
- ~~**M27/M28**~~: ✅ virtio-net device + ring-3 network server — TX and RX.
  A client builds an Ethernet ARP frame in a shared page, a `Net` capability lets
  the server transmit it (`SYS_NET_SEND`), and it polls received frames
  (`SYS_NET_RECV`). RX is verified deterministically with a socket-netdev peer
  that injects an ARP reply (`./build.sh run` runs under KVM with that peer), so
  the guest really receives an inbound frame (legacy 10-byte virtio-net header).
- **Next**: virtio-net RX + a real ping/ARP reply; TCP/UDP stack as a server;
  a name-keyed mount table; multi-sector files.

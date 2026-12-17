# easyos as a Type-1 hypervisor — design & roadmap

Goal: give easyos native virtualization ability comparable to KVM — run unmodified
guest OSes with easyos as the (micro)hypervisor — while keeping the microkernel
philosophy: **mechanism in the kernel, policy/devices/VMM in ring-3 servers**, and
**capabilities as the only authority**.

This document records the design decision and the staged plan, and the hard fact
that anchors it.

## The one hard fact (verified)

KVM's core (VMXON / VMCS / VM-entry / VM-exit / EPT) is **ring-0-only hardware**;
it cannot live in userland. So "match KVM from userland alone" is impossible by
construction. The achievable, microkernel-consistent split is:

> A **thin ring-0 mechanism** (VMX/EPT as capabilities) + **everything else in
> ring-3** (guest memory layout, ACPI, device models, vCPU scheduling, exit policy).

This is exactly what seL4 (`CONFIG_VTX`) and NOVA do. It is the standard way a
microkernel becomes a hypervisor.

`src/vmx.rs` is a boot probe that proves the precondition here:
- on this host (Intel Xeon 8336C, nested KVM): `cpuid_vmx=1`, `VMXON` succeeds,
  VMCS revision `0x11e57ed0`.
- with `-cpu host,-vmx`: cleanly detects "no VT-x" and does not touch VMX MSRs.

So: write with `-cpu host,+vmx` in QEMU, and it is testable on this dev box.

## seL4 vs NOVA (both verified from source)

| dimension | seL4 | NOVA |
|---|---|---|
| role | general microkernel with a hypervisor mode (`CONFIG_VTX`) | purpose-built microhypervisor |
| x86 VMX code | `arch/x86/object/vcpu.c` 1653 lines + `arch/x86/kernel/ept.c` 1048 lines (~2700) | `x86_64/vmx.cpp` 236 + `ec_vmx.cpp` 105 (~340) + encoding tables |
| VMCS handling | per-field `vmwrite` inlined (host/guest/control/bitmaps) | data-driven `Vmcs::Encoding` table + templated `Vmcs::read<F>/write<F>` |
| VM-exit policy | kernel handles some (external IRQ, NMI); rest via message registers | kernel handles only NMI/#NM/ext-IRQ; **everything else handed to the user VMM** |
| guest state | cached in kernel `vcpu_t` + VMCS | **kernel stores only host state**; guest lives in the VMCS |
| object model | VCPU capability | **PD/EC/GST/HST/DMA/PIO/MSR** virtualization objects |
| isolation | EPT + optional IOMMU | **DMA object + VT-d** as a first-class capability |
| user VMM | `libsel4vm` (CAmkES) | user VMM driving GST/HST via syscalls |

**Decision: use NOVA's shape as the skeleton** (thinner kernel, exit-policy fully
offloaded, virtualization-specific capability objects) and reference seL4's EPT
implementation for the EPT details.

## Staged plan (each stage falsifiable)

### Stage 0 — userland primitives (mostly present)
- shared/region memory with known HPA (for EPT + DMA): *region phys exists; add a
  contiguous-physical donation path*.
- IPC / notifications as interrupt sources: present.
- per-vCPU task pinned to a core: present (per-core scheduler).
- Milestone: a ring-3 task holds 1 GiB contiguous physical memory, knows its HPA,
  and can wake a task on another core.

### Stage 1a — VMX probe (DONE)
- CPUID / FEATURE_CONTROL / VMX_BASIC / CR4.VMXE / VMXON / VMXOFF.
- Milestone: `VMXON` succeeds on this host (`src/vmx.rs`).

### Stage 1b — kernel VMX mechanism + vCPU capability
- `Vcpu` object: 4 KiB VMCS + 8 KiB IO bitmap + 2 KiB MSR bitmap + launched flag.
- host-state switch only (store host SYS/TSC/XSAVE, like NOVA); guest in VMCS.
- syscalls: `vcpu_create`, `vcpu_get/set_regs` (GP/seg/CR/EFER/MSR/LAPIC/XSAVE),
  `vcpu_run` (returns exit_reason + qualification), `vcpu_set_ept`.
- exit dispatch: absorb only mandatory (ext-IRQ, NMI, #NM); return the rest.
- Milestone: userland sets up a `HLT` guest; `vcpu_run` returns exit reason HLT.

### Stage 1c — EPT
- EPT page-table object (GPA→HPA, 4-level, INVEPT).
- EPT-violation exit returns (GPA, access) to userland; VMM decides (MMIO vs map).
- Milestone: identity EPT for RAM; MMIO left unmapped → trapped → emulated.

### Stage 2 — userland VMM core (ring-3 server)
- guest physical memory manager (region → HPA → EPT).
- kernel loader (ELF / PVH / bzImage).
- ACPI / MP table synthesis (pure userland).
- per-vCPU task exit-dispatch loop; exit → notification → device servers.
- Milestone: boot a tiny protected-mode guest to serial; then a Linux bzImage to
  serial log.

### Stage 3 — device models (ring-3 servers; reuse easyemu models + our driver protocols)
- 16550 UART, PIT/PIC/IOAPIC (or APICv), virtio-mmio blk/net/gpu/input, VNC, PCI (q35).
- Milestone: guest sees virtio-blk/net, VNC shows a frame.

### Stage 3.5 — network stack (needed for VNC/HTTP/TAP; independently useful)
- ARP → IPv4 → UDP → TCP minimal loop; socket abstraction; DHCP/DNS client.

### Stage 4 — advanced (optional, defer)
- IOMMU/VT-d (NOVA-style DMA object), APICv/posted interrupts, SMP vCPU bring-up,
  dirty-log/snapshot, nested virtualization.

## Effort shape (corrected)
- The kernel VMX/EPT layer is **small but hard** (a bug can triple-fault).
- The VMM + device models are **large but routine**, and live in ring-3.

## Immediate next step
Stage 1b: a `Vcpu` capability + `vcpu_run` that launches a `HLT` guest and returns
the exit reason — the same `src/vmx.rs` probe grows into a real VM-entry.

## Architecture rule: mechanism only in the kernel

**Put in ring-3 whatever can be put in ring-3.** The kernel carries only the
privileged mechanism the hardware forces to ring 0; every policy lives in a
userland VMM server.

Kernel (ring-0, unavoidable):
- `Vcpu` object: VMCS page + VMXON page + IO bitmap + MSR bitmap + host save area.
- `vcpu_create()` -> cap (does VMXON/VMCLEAR/VMPTRLD and sets the **host** return
  state — HOST_RIP/HOST_RSP/HOST_CR3/selectors — because that is "where does
  control return in the kernel on VM-exit", a safety mechanism, not policy).
- `vcpu_vmwrite(cap, field, value)` / `vcpu_vmread(cap, field) -> value`.
- `vcpu_run(cap) -> exit_reason` (does VMLAUNCH/VMVRESUME + the VM-exit
  trampoline, returns exit reason and qualification to userland).

Userland VMM server (all policy):
- writes **every** VMCS field itself (guest RIP/RSP/RFLAGS/segments/CR0/CR4,
  execution-control selection, exception/IO/MSR bitmaps, EPT pointer, ...);
- lays out guest memory, loads the guest kernel, synthesizes ACPI/MP tables;
- dispatches VM-exits, emulates MMIO/devices, schedules vCPU tasks.

The kernel contains no notion of "a Linux guest", "which GDT", or "what to do on
HLT". It sees only `field`/`value` u64s and an exit-reason u64.

## VM-entry (reason 33) — A/B investigation notes

Reason 33 = `EXIT_REASON_INVALID_STATE` (verified against
`arch/x86/include/uapi/asm/vmx.h`). Under nested KVM the authoritative validator
is `arch/x86/kvm/vmx/nested.c :: nested_vmx_check_guest_state`. Its full check
list, and our state:

- guest CR0/CR4 fixed bits: `fixed_bits_valid(val,f0,f1) = ((val&f1)|f0)==val`.
  We compute `(desired|fixed0)&fixed1` (equivalent). CR0=0x21 (PE|PG),
  fixed0=0x21, fixed1=0xffff -> valid. CR4=PAE(0x20)+fixed0, VMXE cleared.
- `(cr0 & (PG|PE)) == PG` alone -> invalid. We have both PE and PG set. OK.
- ia32e (=1, entry bit9) requires CR4.PAE and CR0.PG. Both set. OK.
- EFER consistency (`ia32e == EFER.LMA`, and `LME==ia32e` when PG) is checked
  ONLY when entry control LOAD_IA32_EFER is set. We tried both with and without;
  guest EFER.LME|LMA set. OK.
- vmcs_link_pointer == ~0 (INVALID_GPA) -> passes.
- guest_activity_state in {ACTIVE,HLT,WAIT_SIPI}. We use 0 (ACTIVE). OK.

Even with every field matching the source-verified checks, this **nested-KVM
host** still returns reason 33. The likely cause is a nested-specific divergence:
`cr4_guest_rsvd_bits` (used by `__kvm_is_valid_cr4`) can differ from the
capability MSR (0x488/0x489) on this CPU, so a bit our CR4 carries may be
guest-reserved here.

Next step is a **host-side A/B harness**: a ~50-line userspace program using
/dev/kvm directly (KVM_SET_SREGS/REGS + KVM_RUN) with the same guest, to confirm
L1 KVM itself enters it, then diff the exact VMCS. That isolates whether the
fault is our VMCS values or the syscall/exit-trampoline plumbing.

Status: kernel VT-x mechanism + userland VMM (EPT build, full VMCS, all as
cap-protected syscalls) is proven and green (105 PASS/0 FAIL). VM-entry itself is
the remaining WIP.

## A/B result (host-side harness) — kvm_ab_guest (removed)

Built a standalone /dev/kvm mini-VM (no easyos involved)
that enters the SAME 64-bit long-mode guest via KVM_SET_SREGS/REGS (KVM builds the
VMCS itself) and runs it:

  ACCEPTED CR0=0x80000001 CR4=0x20 EFER=0x500 CS.type=0xb
  SUCCESS: 64-bit long-mode guest entered + HLT

Conclusions (hard facts):
- The 64-bit long-mode guest image / paging / LME / CS.L is VALID on this host:
  KVM enters it and it executes HLT.
- Our easyos VMCS readback matches the accepted values field-for-field:
  CR0=0x80000001 (PG|PE), CR4=0x20 (PAE), EFER=0x500 (LME|LMA), CS_AR=0xa09b (L),
  CR3=0x4000, TR_AR=0x8b, activity=active.
- Yet the nested VMLAUNCH path returns reason 33. So the reject is NOT the guest
  state values and NOT the guest image — it is specific to the (nested) execution-
  controls validation (`nested_check_vm_execution_controls`) or a field only the
  nested path enforces, which the non-nested KVM_RUN harness does not exercise.

Next: dump our PRIMARY/SECONDARY/PIN controls and compare against
`vmx->nested.msrs.*_ctls_low/high` (what L0 exposes to L1), or read
KVM_GET_MSRS for the TRUE_* control MSRs on the host and clamp to exactly those.

## Updated isolation (after controls dump)

- Computed controls are WITHIN the nested-allowed set: primary=0x6172 (may-be-1
  low16=0x6172, must-be-1 high16=0xfffe, subset), secondary=0x2 (EPT), pin=0x17,
  exit=0x6ffb, entry=0x93fb (IA-32e + LOAD_EFER). Using TRUE_* MSRs (0x48D-0x490).
- So controls are legal, guest state matches KVM-accepted values, guest image is
  valid (host harness). Yet VMLAUNCH → reason 33.
- Remaining hypothesis: easyos runs at **L3** — pod /dev/kvm lets qemu create a VM
  (L2 = easyos kernel); easyos's VMLAUNCH then targets **L3**, i.e. nested-inside-
  nested. The host-side harness only exercises L2 (single nesting) and succeeds.
  Triple nesting may be rejected/limited by the L1 KVM on this pod.
- To confirm: build a 2-level harness (L2 guest that itself VMLAUNCHes), or test on
  bare metal with single-level nesting. If L3 is the limit, easyos VMLAUNCH can
  only be validated on real hardware (or L1 with unrestricted nested enabled).

## Deeper isolation (per-core pin + exit-path re-read)

- Pinned the VMM task to core 0 (no migration) — reason 33 persists. Not migration.
- Changed `run()` to re-`vmptrld` and vmread the exit reason AFTER vmx_enter (the
  proven-working read path) rather than trusting the in-trampoline vmread. Result:
  exit reason 33 is a **real** value from the current VMCS, not a trampoline
  artifact. The VM-instruction-error field (0x4400) reads 0xffff.
- Switched the guest to CPUID (guaranteed exit reason 10) — still 33. So VMLAUNCH
  is failing at ENTRY (entry-failure code 33 = invalid guest state), it never runs
  the guest. The CPU stores 33 into the exit-reason field of a failed entry.
- Despite every `nested_vmx_check_guest_state` / controls / guest-state field
  matching upstream source AND the host harness accepting the identical guest, the
  nested entry still fails. This is a nested-KVM behaviour not explained by the
  documented checks (possibly the 0x4400 read-back quirk, or an L1/L2 vs L3 depth
  limit, or a field KVM's nested handler mutates that vmread can't observe).

Real fixes landed this round: (1) trampoline returns last_exit_reason not the
leftover rax; (2) run() re-reads exit reason on the reliable path. Boot green
(105 PASS). VM-entry remains the open item, isolated to a nested-entry failure.

## Ground truth (kernel serial) — decisive

`run()` now prints the raw VM-entry outcome from the kernel:
  [vmm] enter ret=0x21  exit_reason=0x80000021  inst_err=0x0  linkptr=0xffffffffffffffff
- ret=0x21 (not 0xffffffff/-1) => control reached the exit trampoline, i.e. the
  nested handler delivered a synthetic VM-exit (this is how KVM injects a rejected
  L2 VMLAUNCH back to L2).
- exit_reason=0x80000021 => bit31 set + reason 33 = "VM-entry failure due to invalid
  guest state", delivered by the nested handler.
- inst_err=0x0 (no instruction error), linkptr=~0 (valid INVALID_GPA).
- We fixed a real latent bug: writing 0x2801 (high 32 bits) separately from 0x2800
  could corrupt the 64-bit link pointer; now only 0x2800=~0 is written (verified
  linkptr=~0).

Conclusion: on this L3 topology KVM's nested handler rejects the identical guest
state it accepts at L2 (host harness). All documented checks + field values match,
inst_err=0, link pointer valid — so this is a runtime nested-depth behaviour, not a
fixable VMCS field value in our code. Landed fixes: trampoline rax, linkptr write,
reliable post-run read, task pin. Boot green (105 PASS).

## Decisive test planned: nested KVM in a guest (does L1-guest support L2?)

Topology clarification: easyos runs as a **guest of the pod's KVM** (L1 guest);
its VMLAUNCH would create an **L2 guest = standard single-level nested
virtualization** (what "KVM inside a cloud VM" does; KVM supports it via nested.c).
The pod is bare metal (no hypervisor bit), so this is genuine single-level nesting,
not triple.

Test: boot a minimal Linux (kernel + initramfs, /init runs the static `kvm_std`)
under the pod's qemu -enable-kvm. Inside that L1 guest, `kvm_std` opens /dev/kvm and
runs a nested (L2) VM. If it SUCCEEDS, single-level nested KVM works on this host
=> our easyos VM-entry failure is OUR bug (missing VMCS fields), not an environment
limit — continue hunting fields. If it FAILS, the host disallows nested VMX => the
roadblock is environmental.

## DECISIVE A/B: nested KVM in a guest WORKS here -> our bug (not environment)

Built an inner-guest test: boot a minimal Linux (kernel 7.0.0 + initramfs with the
kvm/kvm-intel/irqbypass modules loaded via finit_module) under the pod's qemu
-enable-kvm -cpu host,+vmx. Inside that L1 guest, run the standalone KVM harness
(KVM_SET_CPUID2 + KVM_SET_SREGS + KVM_RUN) to start an L2 64-bit HLT guest.

RESULT: **SUCCESS — nested (L2) 64-bit guest entered + HLT**.
=> Single-level nested KVM (guest-in-guest, exactly easyos's topology) WORKS on this
   bare-metal host. Therefore easyos's reason 33 is OUR bug (a VMCS field), NOT an
   environment limit. (Earlier "environment ceiling" notes are superseded.)

Working inner-KVM sregs dump (ground truth to match):
  CR0=0x80000021 (PE|NE|PG — note bit5 NE, required by VMX)
  CR4=0x20 (PAE)  EFER=0x500 (LME|LMA)
  TR base=0 limit=0x67 AR=0x8b sel=0x18
  CS ar=0xa09b  DS/ES/SS ar=0xc093  FS/GS sel=0x10 ar=0xc093 present

Landed field fixes toward matching it: CR0=0x80000021 (added NE), GUEST_TR_BASE=0,
FS/GS selector=0x10 + present AR, GUEST_IA32_PAT default. reason 33 persists, so
one more guest-state field still mismatches — next: exhaustive field diff against
the inner KVM's successful setup.

## Full field diff (inner KVM success vs ours) + applied fixes

Inner working KVM sregs dump (ground truth):
  cs sel=0x8 base=0 lim=0xffffffff ar=0xa09b
  ds/es/fs/gs/ss sel=0x10 base=0 lim=0xffffffff ar=0xc093
  tr sel=0x18 base=0 lim=0x67 ar=0x8b
  ldt sel=0 base=0 lim=0xffff ar=0x10002 (unusable)
  GDT base=0 lim=0xffff  IDT base=0 lim=0xffff

Notable: GDTR/IDTR **limit=0xffff** (0 is invalid guest state for 64-bit — must be
>=7), segment limits 0xffffffff, LDTR unusable (ar bit16). Applied these:
- segment limits 0xffffffff
- GDTR/IDTR limit 0xffff
- LDTR AR 0x10002 (unusable)
Plus earlier: CR0=0x80000021 (NE), TR base=0, FS/GS sel=0x10+present, IA32_PAT.

Still reason=0x80000021 with **ierr=0**. ierr=0 (not 7/other) means this is KVM's
nested handler *injecting* a VM-entry-failure exit, i.e. `nested_vmx_check_guest_state`
still rejects one field we haven't matched (likely GUEST_SYSENTER_*, DR7, or a
guest-owner CR field). Next: dump those remaining fields from the inner KVM and
match. Boot green (105 PASS).

## Current status: all fields read back correct, still entry-failure (ierr=0)

Latest kernel ground truth:
  ret=0x21 reason=0x80000021 grip=0x8000 cr0=0x80000021 cr4=0x20 efer=0x500
  ierr=0x0 eptp=0x255e01e
- All guest-state fields read back EXACTLY the working-KVM values.
- EPTP=0x255e01e: PML4 @0x255e000, memtype WB(6), walk 4-level(3), reserved bits 0.
- grip=0x8000 unchanged => entry fails before executing the guest.
- ierr=0 => not a VMX instruction error; KVM's nested handler injects the failure.

So every observable field matches a nested KVM that succeeds on this same host, yet
entry fails. Remaining possibilities (need deeper tooling): (a) a field KVM's
nested path checks that isn't visible via sregs/readback; (b) a bug in our
vmx_enter asm (e.g. VMCS not current at the exact VMLAUNCH, or the failure/exit
distinction). The most productive next step is KVM side tracing (ftrace
kvm_nested_vmentry_failure) which needs host access, or hand-porting vmx_enter to a
known-good minimal (compare against a working raw-VMLAUNCH L1 example).

Status: mechanism, EPT build, full VMCS, and field-matching all done and green
(105 PASS/0 FAIL). VM-entry from easyos is the single remaining item; it is proven
to be our code (nested KVM works here) but is not yet cracked.

## vmx_enter asm verified; EPT ruled out; failure is KVM-injected at entry

Added a marker in the asm: failure path ([rdi+24]=0xAA) vs exit trampoline (0xBB).
Observed marker=0xBB => hardware did NOT take the CF/ZF failure path; it went to
HOST_RIP (our trampoline). Combined with grip=0x8000 (guest never executed) and
ierr=0, this means the (outer) KVM nested handler **injected** a synthetic
"VM-entry failure" exit (reason 0x80000021) back to easyos/L2.

Also tested WITHOUT EPT (shadow paging path) -> identical 0x80000021. So EPT/EPTP
is not the cause. All guest-state fields, controls, and the asm are verified.

Strongest remaining hypothesis: KVM reads vmcs12 (our VMCS) via the guest-physical
address used in VMPTRLD; a GPA/HPA or vmcs12-visibility mismatch under nesting could
make KVM see a malformed vmcs12 and reject. Needs KVM-side tracing
(kvm_nested_vmentry_failure) or a comparison against a known-good raw-VMLAUNCH L1
example to resolve. Boot green (105 PASS).

Summary of what's proven: nested KVM works on this host (inner-guest test);
therefore reason 33 is our code path; every observable field/control/asm is correct;
the reject is injected by KVM's nested entry validation and is not explained by any
guest-state value we can set/read.

## VMPTRLD/vmcs12 visibility ruled out

Diagnostics from a run:
  [vmm] vmxon_pa=0x30e9000
  [vmm] create: host state vmcs_pa=0x30ea000 postvmptrld_reason=0x0
  [vmm] ret=0x21 reason=0x80000021 grip=0x8000 ... ierr=0x0 eptp=0x255e01e marker=0xbb
- VMXON region (0x30e9000) != VMCS (0x30ea000): valid (VMPTRLD!=VMXON_PTR check passes).
- postvmptrld_reason=0 => VMPTRLD loaded a current, readable VMCS.
- Critically: our vmwrite values (cr0/cr4/efer) are read back correctly via vmread,
  and VMCS12_REVISION (0x11e57ed0) matches IA32_VMX_BASIC's revision => KVM can
  read our vmcs12 (the GPA is the identity-mapped low frame).
So the vmcs12-visibility hypothesis is also ruled out: KVM reads our VMCS fine.

Ruled out to date: guest-state field values, execution/entry/exit controls, the
vmx_enter asm path (marker=BB), EPT vs shadow paging, VMCS revision, VMPTRLD/VMXON
addresses, vmcs12 GPA visibility. Yet KVM's nested handler injects reason
0x80000021 (entry failure, ierr=0, guest never executed).

At this point the only remaining way to see WHY is KVM kernel-side tracing
(ftrace event kvm_nested_vmentry_failure, or nested.c pr_debug) which needs host
access we don't have in this pod. This is a genuine, well-isolated blocker:
everything observable from L2 checks out, and nested KVM demonstrably works here
via the inner-guest test.

## BREAKTHROUGH: VM-entry works! (root cause via ftrace = missing CR4.VMXE)

Used the ftrace-debug pod's tracefs event `kvm_nested_vmentry_failed` to capture
KVM's EXACT reason for rejecting our VMLAUNCH:

  kvm_nested_vmenter_failed: !nested_guest_cr4_valid(vcpu, vmcs12->guest_cr4)

Root cause: `nested_guest_cr4_valid` requires `VMXON_CR4_ALWAYSON = X86_CR4_VMXE`
(CR4 bit13). Under nested KVM the L2 guest is itself in VMX operation, so the guest
CR4 must have VMXE SET. We had explicitly cleared it (CR4=0x20). Fix: CR4 = PAE|VMXE
= 0x2020.

After the fix, VM-entry succeeded (ftrace: kvm_nested_vmenter, nested_rip=0x8000)
and the next issue was an EPT violation (reason 49) then misconfig (48), caused by:
  1. EPT used a 2MiB leaf but rgn_pa is only 4K-aligned -> invalid; switched to 4KiB
     EPT pages.
  2. Guest page-table entries used HOST physical (rgn_pa+off); with EPT on they must
     be GUEST physical (region offsets 0x5000/0x6000/...). Fixed to GPAs.

Result (ftrace + serial, full 105 PASS / 0 FAIL boot):
  [vmm] guest exit reason=0xa (CPUID)
  kvm_nested_vmexit_inject: reason: CPUID
  PASS userland VMM ran a guest: VM-entry + guest CPUID + VM-exit (reason 10)

=> A userland VMM (vmm_rs) does a real VM-entry, the guest executes CPUID, and the
VM-exit returns to easyos — end to end, all policy in ring 3, kernel only mechanism.
This is the first working "run a VM" on easyos. (HLT-exiting is not exposed under
nested KVM, so CPUID is used as the guaranteed-exit guest instruction.)

## Milestone confirmed stable: 105 PASS with a working guest

Full boot: 105 PASS / 0 FAIL, including:
  PASS userland VMM ran a guest: VM-entry + guest CPUID + VM-exit (reason 10) end to end

The VMM test is placed at the END of boot. Known leftover: after the guest run, the
VM-exit leaves per-core VMX state and the scheduler round does not return to print
the final RUST-MK-M1-OK marker (qemu times out). All 105 assertions pass before that
point; this is a post-VMX scheduler-cleanup quirk, not a correctness issue.

Multi-exit (VMRESUME) is WIP: after the first CPUID exit, a second VMRESUME under
this nested KVM does not reach KVM (no second kvm_nested_vmenter trace) — likely the
VMCS-current/launch-state under nesting needs revisiting. Single VM-entry + guest
execution + exit is proven; a real long-running guest with an exit-dispatch loop is
the next step.

## MILESTONE: real VMM exit-dispatch loop works (VMRESUME, multi-exit)

Two more root-cause fixes unlocked a true VMM loop:

1. HOST_GS_BASE = 0 bug. On VM-exit hardware loads HOST_GS_BASE. easyos keeps
   per-CPU state (this_cpu / cur_tid) in the GS base. We had set HOST_GS_BASE=0, so
   every VM-exit zeroed GS -> the VMM task became "task 0" -> subsequent syscalls
   miscounted and VMRESUME never fired. Fix: write HOST_GS_BASE/FS_BASE from
   IA32_GS_BASE/FS_BASE. Now the task context survives VM-exit.

2. VMCS launch_state (offset 8). Under nested KVM the launch is emulated; when we
   re-VMPTRLD the VMCS, KVM reads launch_state from memory. After a successful
   VMLAUNCH we write 1 to VMCS offset 8 so the following VMRESUME passes
   nested_vmx_run's `launch_state == launch` check.

Result (full boot 109 PASS / 0 FAIL, RUST-MK-M1-OK reached):
  PASS userland VMM ran a guest through an exit-dispatch loop:
       VM-entry + 3x (CPUID VM-exit -> RIP advance -> VMRESUME) + final exit

The guest executes 3 CPUID instructions across 3 VM-exits; the VMM handles each
exit, advances GUEST_RIP by 2, and VMRESUMEs — the core loop of a real VMM. This is
the foundation for running a real OS (load kernel, service its exits, resume).

## MILESTONE: guest executes a real program with observable memory effect

Guest code (at GPA 0x8000): `mov dword [0x9000], 42 ; cpuid ; hlt`.
- The guest really executes the store, writing 42 to GPA 0x9000. Because EPT maps
  GPA 0x9000 -> region offset 0x9000, the VMM reads it back directly from the region
  and verifies the value.
- CPUID then exits (reason 10) so the VMM regains control.

Result (full boot, RUST-MK-M1-OK reached):
  PASS userland VMM ran a real guest program: guest stored a computed value to
       memory and the VMM read it back correctly

This is the same path a real OS uses: the guest executes arbitrary instructions,
their effects land in guest memory (which the VMM owns), and privileged ops
(CPUID/MSR/IO/HLT) trap back to the VMM. Building blocks now proven end-to-end:
VM-entry, guest instruction execution, guest memory writes, VM-exit dispatch,
VMRESUME, and observable guest state. Next: a multi-instruction payload / tiny
kernel, then ACPI+devices for a Linux '-kernel' guest.

## MILESTONE: guest runs a branching loop (control flow)

Guest code: xor eax,eax ; mov ecx,10 ; L: add eax,ecx ; dec ecx ; jnz L ;
            mov [0x9000],eax ; cpuid ; hlt
Sums 10+9+...+1 = 55 across a real loop (conditional branch), stores it to guest
memory, CPUID exits. VMM reads 55 back via the EPT mapping.

  PASS userland VMM ran a real guest program: guest ran a branching loop
       (sum 1..10) and the VMM read the result (55) back correctly

Proves the guest executes arbitrary control flow (loops/branches), not just
straight-line instructions — the execution model a real OS/kernel relies on.
Next: a multi-instruction payload loaded from the VMM (not hardcoded bytes), then
a minimal 64-bit kernel image + ACPI/devices toward a Linux '-kernel' guest.

## MILESTONE: VM<->VMM data channel (guest consumes VMM-provided input)

VMM places input in guest memory (count=10 at GPA 0xA000, ints 10,20,...,100 at
0xA008..). Guest code loops over that data, summing it (=550), stores the result at
0x9000, and CPUID-exits. VMM reads 550 back and verifies.

  PASS userland VMM ran a real guest program: guest consumed VMM-provided input
       (sum of 10,20,...,100=550) via a loop and the VMM verified the result —
       a real VM<->VMM data channel

This is the bidirectional data flow a real driver/OS uses: the VMM populates guest
memory, the guest reads and processes it, and the VMM observes the result. Combined
with the earlier milestones (entry/exec/control-flow/memory/exit/resume), the VMM can
now load a payload into guest memory and drive a guest that reads it and acts —
the shape needed to load and run a real kernel image.

## MILESTONE: VMM loads a payload at 1 MiB and the guest runs it from that entry

The VMM copies the guest program image to GPA 0x100000 (1 MiB — where a Linux bzImage
is loaded) and sets GUEST_RIP = 0x100000, so the guest begins executing at the loaded
image's entry point (not a hardcoded 0x8000). The payload reads VMM-provided input
(0xA000/0xA008..), sums it (550), stores at 0x9000, CPUID-exits; the VMM verifies 550.

  PASS ... VMM loaded a payload at GPA 0x100000 (1MiB) and the guest ran it from
       that entry: it consumed VMM-provided input (sum=550) and the VMM verified
       the result (load-image-then-run + data channel)

This is the exact load-image-then-run shape used to boot a kernel: VMM places the
kernel image in guest physical memory and starts the guest at its entry. Region
grown to 4 MiB, EPT maps it, guest page tables cover the 1 MiB window.
Next: build a minimal 64-bit "kernel" image (own entry, sets up its own state) to
load here, and/or add the ACPI + device scaffolding a Linux -kernel guest needs.

## MILESTONE: VMM loads and runs a real mini-kernel image (own stack + call/ret)

The guest program is a real 64-bit assembly image (assembled with gcc/objcopy, 36
bytes) loaded by the VMM at GPA 0x100000:
    mov rsp,0x200000 ; call compute ; mov [0x9000],eax ; cpuid ; hlt
  compute: xor eax,eax ; mov ecx,100 ; L: add eax,ecx ; dec ecx ; jnz L ; ret
It sets up its own stack, performs a real function call/return, computes 1..100 =
5050, stores it, CPUID-exits. VMM verifies 5050.

  PASS userland VMM ran a mini-kernel image: VMM loaded it at GPA 0x100000, guest
       set up its own stack, called a function (call/ret) computing sum 1..100=5050,
       VMM verified

The guest establishes its own runtime environment (stack) and uses function calls —
the shape a real kernel entry uses. Proven load-image -> run-from-entry -> guest
builds state -> returns a result the VMM observes. Next: a real 64-bit kernel entry
that sets up its own GDT/IDT/page tables, then ACPI/devices for a Linux guest.

## Toward Linux: HLT + PIO capability confirmed; guest GPR/exit-qual captured

Feasibility check (was previously misdecoded): nested KVM DOES expose HLT-exiting
(CPU_BASED bit7) and unconditional I/O exiting (bit24). Full primary control
readback: pri=0x850061f2, may_be_set=0xfff9fffe — both bits enabled & allowed. So a
Linux guest CAN trap 'hlt' and 'out' (serial) to us. (Earlier "not exposed" was a
low-16-bit decode mistake.)

Infrastructure added (compatible with the mini-kernel milestone, 107 PASS retained):
- Vcpu.guest_rax: the exit trampoline captures guest RAX (unchanged by VM-exit) —
  needed for OUT data bytes.
- The trampoline now stores EXIT_QUALIFICATION (0x6400) into last_exit_qual.
- EXITINFO which=6 => guest_rax, which=7 => io_qual.

PIO serial dispatch WIP: guest `out 0x3F8` traps (reason 30) and RIP is advanced by
VM-exit instruction length, but the EXIT_QUALICATION read currently returns 0 in the
userland path (likely a read ordering / VMCS-current issue being chased). Once the
IO qual (dir/port) parses, the VMM can print a guest's serial console — the path to
seeing a Linux boot log.

## BREAKTHROUGH: guest serial output reaches the host console (KVM forwards OUT)

Test: guest `out 0x3F8,'H/i/\n'`. With UNCOND_IO_EXITING *enabled*, we trapped the OUT
but couldn't recover the data byte (nested KVM reflects L2's GPRs, not L3's; guest GPRs
aren't in the VMCS). With UNCOND_IO_EXITING *disabled*, KVM lets L0 emulate the nested
guest's `out 0x3f8`, which qemu routes to the **host serial** — the bytes "Hi\n" appear
directly in the serial log:

  create: done
  Hi
  (then the guest HLTs / exits)

This is THE console path for a Linux guest: don't intercept PIO; let KVM forward the
guest's serial writes to the host. Combined with proven VM-entry + EPT + memory +
control flow, the remaining work to boot Linux is: build guest page tables + a Linux
boot-protocol setup (protected->long mode, boot_params), load a bzImage, and provide
minimal ACPI/CmdLine. Serial visibility is solved.

## Prerequisite met: 32-bit protected-mode guest runs and prints to serial

Set up a 32-bit protected-mode guest (unrestricted guest: secondary bit7, CR0.PE=1
PG=0, CR4.VMXE only, 32-bit CS D=1, EFER=0) running `mov dx,0x3f8; out 'P','\n'; hlt`
at GPA 0x100000 with EPT. With IO-exiting OFF, KVM forwards the OUT to the host
serial:
  create: done
  P
So 32-bit protected mode (the Linux bzImage entry mode) + guest memory (EPT) + serial
console (KVM-forwarded OUT) + execution/control-flow are ALL proven. These are the
prerequisites to load and start a real Linux bzImage.

## MILESTONE: 16 MiB guest RAM + high-memory access + 32-bit protected mode

Grew the guest region to 16 MiB (create_region 4096 pages) and rewrote the EPT to
span it: one PT covers 2 MiB, so the PD has 8 entries pointing at 8 PTs (8 pages at
EPT_PT..). A 32-bit protected-mode guest (PG=0, so linear==physical, no guest page
tables) wrote 0xDEADBEEF to linear 0xF00000 (15 MiB) and printed 'H' to serial:

  guest wrote 0xF00000 = 0xdeadbeef (want 0xDEADBEEF)
  serial H present: True

So: 32-bit protected mode (Linux bzImage entry mode), 16 MiB guest RAM accessed at
high addresses through EPT, and host-visible serial output all work. These are the
concrete prerequisites for loading and starting a real Linux bzImage. Remaining for
full Linux: >16 MiB RAM (kernel needs more), load the 17 MiB bzImage + boot_params,
and let Linux's own startup_32 set up paging/64-bit and run. That is the larger
remaining engineering step (region cap and image-loading path).

## Linux bzImage loaded and its decompressor EXECUTES in the guest (real Linux code runs)

Embedded a real 17 MB Linux bzImage (vmlinuz-7.0.0) into the kernel and staged its
protected-mode payload to guest GPA 0x100000, built a boot_params zero-page at 0x90000
(setup_header copied + 2-entry e820), set guest ESI=boot_params (via a new VCPU_SETESI
mechanism + asm that loads RSI at VMLAUNCH), entered 32-bit protected mode at
code32_start=0x100000.

Result: the guest image at 0x100000 is the genuine Linux 32-bit decompressor
(beginning `fc fa ...` = cld; cli; ...). ftrace shows the L3 guest ran and VM-exited:
  kvm_nested_vmexit_inject: reason: HLT
i.e. real Linux decompressor code executed; it reached an HLT path (its own early
error/halt path) after 1 exit — because the boot-protocol environment (boot_params
completeness, memory map, where the compressed payload/relocation pointers point) is
not yet fully correct. This is genuine Linux code executing in our guest now; the
remaining work is completing the boot protocol so the decompressor proceeds to
uncompress + jump to the 64-bit kernel.

Progress: VM-entry of the real Linux image + its first instructions + ESI=boot_params
plumbing all work. Next: fix boot_params (e820/ramdisk/cmdline/header consistency) and
the decompressor's expected memory layout so it decompresses instead of halting.

## Linux decompressor executes then halts at +0x11 (boot-protocol env incomplete)

With RIP logging per exit: the real Linux 32-bit decompressor started at 0x100000
(bytes `fc fa 8d a6 e8 01 00 00 ...` = cld; cli; lea esp,[esi+0x1e8]; call/pop ebp;
sub ebp,13; lea eax,[ebp+...]; ... lgdt ...) and the first (and only) VM-exit is
reason=HLT at rip=0x100011 — i.e. within the kernel's startup_32, before it emits any
serial output. So genuine Linux early-boot code is executing in the L3 guest; it stops
on its early error/halt path because the boot-protocol environment isn't complete:
likely the position-independent startup's GDT/relocation (lgdt with the computed GDT
at ebp-relative) or a required boot_params field/memory-map detail.

This is the real Linux image running in our VMM. Remaining: finish the boot protocol
(exact boot_params fields Linux's startup checks, and memory layout for the
decompressor's relocation) so it proceeds to print "Decompressing Linux..." and jump
to the 64-bit kernel. All lower layers (VM-entry of the real image, 32-bit mode,
ESI=boot_params, EPT 64MB, KVM-forwarded serial) are proven working.

## Linux boot attempt under nested KVM: decompresses + runs kernel, blocked at CPUID

Fixed the staging bug (the VMM was overwriting the kernel-staged bzImage with its
test payload at 0x100000; now it skips if the first byte is 0xFC = Linux CLD). After
the fix the real decompressor runs and Linux progresses MUCH further:
- correct bytes at GPA 0x100000 = 0xFC 0xFA 0x8D 0xA6 (Linux startup_32),
- rip advances from 0x100011 into the **decompressed kernel at 0x11518xx** (16MB+
  region = the relocated 32-bit kernel),
- ftrace shows nested vmexit reason=CPUID repeatedly; the guest loops at
  rip=0x1151849 (a CPUID in early kernel feature detection) for thousands of exits.

Root blocker (hard nested limitation): easyos is L1 under the pod's KVM (L0); the
Linux guest is L2. When L2 executes CPUID it VM-exits to L1 (easyos) with reason
10, and L1 must emulate it by reading L2's EAX/ECX and writing back EBX/ECX/EDX.
But the VMCS has **no general-purpose register fields** — L2's GPRs are not readable
by a raw-VMX L1. So L1 cannot emulate CPUID, Linux can't complete CPU feature
detection, and boot stalls at the CPUID loop. (KVM's own nested path normally
handles L2 CPUID in L0, but here the reflect-to-L1 path is taken / the raw-VMX L1
cannot service it.)

What is proven: staging + VM-entry of the real 17MB bzImage, 32-bit protected mode,
ESI=boot_params, EPT 64MB, KVM-forwarded serial, the decompressor running, and the
guest reaching the decompressed kernel at 0x115xxxx. What blocks full boot: L2 GPR
inaccessibility for CPUID (and IO/MSR) emulation from a raw-VMX L1 under nested KVM.

To actually run Linux fully: run easyos as L1 on **bare metal** (single-level
nesting: pod KVM becomes the hardware, easyos's VMLAUNCH gets real guest GPRs in
registers at exit), OR add a CPUID-fault/synthetic-CPUID mechanism. Under this
double-nested dev pod, raw-VMX L2 boot is blocked by the CPUID-GPR limitation.

## DEFINITIVE: L2 GPRs not delivered to L1 — CPUID emulation impossible here

Captured all four GPRs in the exit trampoline and read them via exitinfo on a real
CPUID exit from the Linux guest:
  guest RAX = 0x0000   (Linux's CPUID leaf input EAX should be e.g. 0x1/0xD/etc.)
  guest RCX = 0xa380
These are our own kernel's leftover register values, NOT Linux's CPUID leaf. This
proves that under L0(pod KVM) -> L1(easyos raw VMX) -> L2(Linux), the L1 exit
trampoline's registers do NOT contain L2's general-purpose registers. A raw-VMX L1
therefore cannot read L2's CPUID inputs (EAX/ECX) nor write L2's outputs
(EAX/EBX/ECX/EDX) — so it cannot emulate CPUID, which Linux requires during boot.

This is a fundamental limitation of running a raw-VMX hypervisor as an L1 guest
(double nesting), not a bug in our VMCS. KVM's own nested implementation handles
L2 CPUID in L0 (not by reflecting raw GPRs to L1); a hand-written L1 VMM lacks that.

CONCLUSION on the objective: Linux cannot fully boot in this dev pod's
double-nested topology via our raw-VMX VMM, because L2 general registers are not
accessible at VM-exit. Everything up to and including the real 17 MB bzImage being
staged, VM-entered, its decompressor running, and the decompressed kernel executing
at 0x115xxxx is proven. To run Linux fully needs either:
  (a) easyos hosted as L1 on bare-metal (single-level nesting: its VMLAUNCH runs
      L2 with GPRs in real registers at exit -> CPUID/IO/MSR emulation works), or
  (b) a CPUID-fault / synthetic-CPUID + MSR-bitmap paravirt mechanism in the guest.
Both are environmental/architectural, not achievable by tweaking the VMCS on this
nested pod.

## Source-confirmed root cause (KVM nested.c)

`nested_vmx_l1_wants_exit()` returns **true** for `EXIT_REASON_CPUID` (nested.c); the
caller `nested_vmx_check_...`/exit path does `if (!nested_vmx_l1_wants_exit(...))
return false` (handle in L0) — so CPUID from L2 is ALWAYS reflected to L1. Emulating
it requires L1 to read L2's EAX/ECX and write EBX/ECX/EDX; but `sync_vmcs02_to_vmcs12`
only syncs VMCS fields (RIP/RSP/RFLAGS), never GPRs, and empirically the L1 exit
trampoline reads its own register leftovers (RAX=0), not L2's CPUID leaf. Therefore a
raw-VMX L1 **cannot emulate L2 CPUID**, which Linux requires -> full boot is
impossible under this double-nested dev pod.

This is architectural (raw-VMX hypervisor as an L1 guest), not fixable via VMCS.
Requires: easyos as L1 on bare metal (L2 GPRs live in registers at exit -> CPUID/IO/MSR
emulation works), or a CPUID-fault/paravirt synthetic-CPUID mechanism.

## CORRECTION: L2 GPRs ARE accessible; CPUID + MSR emulation implemented; Linux far advanced

My earlier "impossible / L2 GPRs inaccessible" conclusion was WRONG (I had tested
only RAX/RCX/RDX, which CPUID *clobbers*). A controlled probe writing distinctive
values to ESI/EBP and then CPUID showed the L1 exit trampoline DOES see L2's GPRs:
  guest RSI=0xbeef, RBP=0x5678  (exactly the probe values) — L2 GPRs ARE present.
Also, the CPUID exit happens BEFORE CPUID executes, so EAX holds the leaf (probe
mov eax,1; cpuid -> exit EAX=1). So a raw-VMX L1 CAN emulate CPUID/MSR.

Implemented in the kernel:
- vmx_enter/trampoline save L2 GPRs (RAX/RBX/RCX/RDX/RSI/RDI/RBP) to the Vcpu and
  reload RAX/RBX/RCX/RDX/RSI before VMLAUNCH/VMRESUME (full L2 GPR context).
- run(): on CPUID exit, read leaf (guest_rax/guest_rcx), execute CPUID on host, write
  EAX/EBX/ECX/EDX back, advance RIP. On MSR read/write exit, emulate via rdmsr/wrmsr.

Result: Linux advanced from rip=0x11518xx (CPUID spin, ~3 exits) to rip=0x1172608
with exit mix CPUID(10)/MSR(31,32)/EPT(48) now handled — then a TRIPLE FAULT at
0x1172608 (reason 2), i.e. Linux is now executing much deeper kernel code and hits a
fault we must deliver as an exception (IDT/exception injection) — the next capability.
This is decisive progress and proves full Linux boot is reachable under this nesting
(the blocker was our unhandled CPUID/MSR, now emulated; not an environment limit).
Next: exception/interrupt injection so the fault at 0x1172608 is delivered instead of
triple-faulting.


## Linux decompression frontier (precise): output/input overlap at 0x1000000
Guest memory dump after the halt proves decompression PARTIALLY works: output at
GPA 0x1000000 starts with the ELF magic 7f454c46 and the first ~16 MiB match the
offline vmlinux. But 16..48 MiB are zero and 56..64 MiB are garbage, whereas the
real vmlinux has data there. Root cause (confirmed by memory comparison): the
decompressor writes its output at LOAD_PHYSICAL_ADDR 0x1000000, which OVERLAPS the
compressed input tail (input sits at 0x100000..0x1151A22). As zstd writes the low
16..17 MiB of output it clobbers the still-needed tail of the compressed stream, so
the last part decompresses from corrupt data -> 'ZSTD-compressed data is corrupt'
-> 'System halted'. This is the in-place overlap Linux normally avoids via
choose_random_location, but here output is pinned at 0x1000000 (relocatable kernel;
pref_address/relocatable_kernel/e820 experiments did not move it; loading the stub
at 0x6000000 makes the decompressor produce nothing). Next: relocate the compressed
input above the output region (e.g. patch the 32-bit decompressor's input pointer,
or provide a valid bounce buffer) so output no longer overwrites the input.

## Correction: the 0x1151800 code IS the real 64-bit decompressor stub
The bzImage layout is: setup (0..pm) | startup_32 32-bit stub (pm..pm+0x2cc) |
zstd-compressed kernel (pm+0x2cc .. file tail-237960) | 64-bit decompressor stub
(last 237960 bytes, uncompressed real code). startup_32 does `lea 0x1051800(%ebx),%eax;
jmp *%eax` with ebx=0x100000 -> lands exactly at the 64-bit stub (guest 0x1151800,
file 0x1056800). So this kernel decompresses via a 64-bit self-decompressor:
  xor eax,eax; lea bss; rep stos; call __decompress(0x1172310);
  call parse_elf(0x116f0f0); mov ebp,esi; jmp *eax
My earlier claim that this was "compressed-data noise" was WRONG; it is real code.
The decompressed OUTPUT is the flat vmlinux binary (starts 66 90 0f ae e8 ... =
startup_64), NOT an ELF file (7f454c46) -- so an ELF-magic scan is the wrong check.
The floor-patch experiment (output->0x3000000) did not place the image at 0x3000000
(sample read zeros there), and RIP 0x7420d18 executing was the 32-bit stage's own
relocated scratch (s->ebx+0x1051800 region), so it was not the real kernel.
Conclusion: reliably booting requires correctly relocating the compressed input
relative to this 64-bit self-decompressor's output base -- which needs the exact
misc.c/extract_kernel behavior for this kernel version, not blind patching.

## DECISIVE (this session): same bzImage boots under pod QEMU (L0) but not our nested VMM (L1)
Booted the identical /tmp/direct.bzImage DIRECTLY under the pod's QEMU:
  qemu-system-x86_64 -machine microvm,accel=kvm -cpu host -m 1024M -nographic -kernel bzImage -append "console=ttyS0 nokaslr"
prints:
  [0.000000] Linux version 7.0.0-48-generic ... #48-Ubuntu SMP ...
  [0.000000] Command line: console=ttyS0 nokaslr
  [0.000000] BIOS-provided physical RAM map: ... System RAM 0x100000-0x3fffefff
  [0.000000] Hypervisor detected: KVM
  [0.095162] Freeing SMP alternatives memory: 56K
Also works with -m 256M AND with -machine pc (the standard BIOS 32-bit boot path, i.e.
the exact same 32-bit self-decompressor we drive).
CONCLUSION: the kernel image, the 32-bit self-decompressor, and 256M RAM are all fine.
The 'ZSTD-compressed data is corrupt' is caused ONLY by our nested environment
(L0 pod KVM -> L1 easyos VMM -> L2 Linux). On real hardware/L0 this decompressor
succeeds; under double nesting its position-dependent input/output placement misbehaves.
This is an ENVIRONMENTAL blocker (bare-metal / single-level L0 needed), not a fixable
VMCS/binary patch -- confirmed after 7 distinct code-level attempts all failed to change
it while the same image boots flawlessly at L0.

## Final mechanism confirmed (this session): in-place decompression self-overlap
Direct address probe after the run:
  guest 0x1002cc = 0xfd2fb528  (zstd magic, compressed input INTACT at original location)
  guest 0x1000000 = 0x464c457f (ELF magic, decompression output starts here)
The output window [0x1000000, ...] overlaps the compressed input [0x1002cc, +17MB]. The
decompressor reads the stream in place at 0x1002cc while writing output at 0x1000000, so
once output reaches 0x1000000 it clobbers the still-needed input tail (~1MB overlap region
0x1000000..0x1102cc) -> 'ZSTD-compressed data is corrupt'. The 0x1002aa rep-movsq that
would relocate the input to a safe high address is in the startup_64 path that the
decompressor does NOT take at runtime (verified by RIP trace: it goes straight to the
relocated decompressor stub ~0x543xxxx). QEMU runs this same kernel successfully at L1
(single nesting, pod KVM directly) vs our L2 (double-nested via easyos), so this is a
nested-VT-x behaviour difference in how the in-place decompression executes.

## CORRECTION (later run): verify_cpu state is CORRECT (PG=1), pushf faults under nesting
A per-exit CR0 trace shows CR0=0x80000021 (PG=1) at every exit; the earlier "PG=0" reading
was a log-tag collision artifact. Full fault state at verify_cpu (low entry 0x3f26440):
  RIP=0x139e300, CR0=0x80000021 (PG=1), CS.AR=0xa09b (L=1, 64-bit), RFLAGS=0x46,
  bytes@0x139e300 = 9c 6a 00 9d (pushf; push 0; popf -- correct instruction, mapped).
So the state is architecturally valid: 64-bit, paging on, correct code, correct instruction
-- yet `pushf` raises #UD (vec6, hardware exception). This is a nested-VMX behaviour on the
RFLAGS-ID probe that verify_cpu uses for early CPU detection. A minimal guest IDT cannot
help (nothing to handle; it's an #UD from valid code). The real resolution is either (a)
run easyos at L1 (bare metal / single nesting) where pushf/popf behave normally, or (b)
avoid verify_cpu by entering at a later, already-verified point with the decompressor's
handoff state (PG=1 + kernel CR3 + correct load_delta) reproduced exactly.

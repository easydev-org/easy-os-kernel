//! `op()` arms for the virt subsystem (moved verbatim from syscall.rs).

use crate::sched;
use crate::error::{ERR_FAILED_LOOKUP, ERR_INVALID_ARGUMENT, ERR_INVALID_CAPABILITY, ERR_INVALID_STATE, ERR_NOT_SUPPORTED, ERR_OUT_OF_MEMORY, ERR_RANGE_ERROR};
use crate::syscall::*;

pub(crate) fn dispatch(tid: usize, code: u64, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64) -> Option<u64> {
    let _ = a4;
    Some(match code {
        OP_VCPU_CREATE => {
            // Pure mechanism: build a Vcpu object (VMXON/VMPTRLD + host return
            // state). All guest policy is the caller's job via vmwrite below.
            match crate::object::create_vcpu() {
                Some(id) => {
                    match  { sched::task_mut_ref(tid).caps.mint(
                        crate::cap::ObjKind::Vcpu(id),
                        crate::cap::Rights::READ | crate::cap::Rights::WRITE | crate::cap::Rights::GRANT, 0) } {
                        Some(slot) => slot as u64,
                        None => { let _ = crate::object::destroy(id); ERR_OUT_OF_MEMORY }
                    }
                }
                None => ERR_OUT_OF_MEMORY,
            }
        }
        OP_VCPU_VMWRITE => {
            let slot = a0 as usize;
            let field = a1 as u32;
            let val = a2;
            match  { sched::task_mut_ref(tid).caps.get(slot) } {
                Some(c) => match c.kind {
                    crate::cap::ObjKind::Vcpu(id) if c.rights.contains(crate::cap::Rights::WRITE) => match crate::object::vcpu_handle(id) {
                        Some(h) if crate::vmm::vmwrite_field(h, field, val) => 0,
                        _ => ERR_INVALID_CAPABILITY,
                    },
                    _ => ERR_INVALID_CAPABILITY,
                },
                None => ERR_INVALID_CAPABILITY,
            }
        }
        OP_VCPU_VMREAD => {
            let slot = a0 as usize;
            let field = a1 as u32;
            match  { sched::task_mut_ref(tid).caps.get(slot) } {
                Some(c) => match c.kind {
                    crate::cap::ObjKind::Vcpu(id) if c.rights.contains(crate::cap::Rights::READ) => match crate::object::vcpu_handle(id) {
                        Some(h) => crate::vmm::vmread_field(h, field).unwrap_or(ERR_FAILED_LOOKUP),
                        None => ERR_INVALID_CAPABILITY,
                    },
                    _ => ERR_INVALID_CAPABILITY,
                },
                None => ERR_INVALID_CAPABILITY,
            }
        }
        OP_VCPU_RUN => {
            let slot = a0 as usize;
            match  { sched::task_mut_ref(tid).caps.get(slot) } {
                Some(c) => match c.kind {
                    crate::cap::ObjKind::Vcpu(id) if c.rights.contains(crate::cap::Rights::WRITE) => match crate::object::vcpu_handle(id) {
                        Some(h) => {
                            // seL4 VCPU_SetTCB: the vCPU runs under its bound
                            // TCB; only that TCB's task (or a caller holding
                            // it) may run it. Unbound vCPUs run in the caller.
                            let bound = crate::vmm::get_tcb(h).unwrap_or(0);
                            if bound != 0 {
                                let bt = crate::object::tcb_bound_tid(bound);
                                if bt > 0 && (bt as usize) != tid && !may_control(tid, bt as usize) {
                                    return Some(ERR_INVALID_CAPABILITY);
                                }
                            }
                            let opt = crate::vmm::run(h);
                            if opt.is_none() { crate::serial::write_str("[mk]   RUN: run()=None\n"); }
                            opt.unwrap_or(ERR_INVALID_STATE)
                        }
                        None => ERR_INVALID_CAPABILITY,
                    },
                    _ => ERR_INVALID_CAPABILITY,
                },
                None => ERR_INVALID_CAPABILITY,
            }
        }
        OP_VCPU_FAULT_GPA => {
            // a0 = Vcpu cap slot -> GPA of the last EPT violation (seL4
            // VCPU_GET_FAULT_GPA). READ right required.
            let slot = a0 as usize;
            match  { sched::task_mut_ref(tid).caps.get(slot) } {
                Some(c) => match c.kind {
                    crate::cap::ObjKind::Vcpu(id) if c.rights.contains(crate::cap::Rights::READ) => {
                        crate::object::vcpu_handle(id).and_then(|h| crate::vmm::fault_gpa(h)).unwrap_or(ERR_FAILED_LOOKUP)
                    }
                    _ => ERR_INVALID_CAPABILITY,
                },
                None => ERR_INVALID_CAPABILITY,
            }
        }
        OP_VCPU_SET_EPT => {
            // a0 = Vcpu cap slot (WRITE), a1 = Ept cap slot (READ). seL4
            // VCPU_SetEPTP: the kernel programs EPTP from a validated Ept object
            // (the VMM never writes EPTP itself).
            let vid = match  { sched::task_mut_ref(tid).caps.get(a0 as usize) } {
                Some(c) if c.rights.contains(crate::cap::Rights::WRITE) => match c.kind {
                    crate::cap::ObjKind::Vcpu(x) => x,
                    _ => return Some(ERR_INVALID_CAPABILITY),
                },
                _ => return Some(ERR_INVALID_CAPABILITY),
            };
            let eid = match  { sched::task_mut_ref(tid).caps.get(a1 as usize) } {
                Some(c) if c.rights.contains(crate::cap::Rights::READ) => match c.kind {
                    crate::cap::ObjKind::Ept(x) => x,
                    _ => return Some(ERR_INVALID_CAPABILITY),
                },
                _ => return Some(ERR_INVALID_CAPABILITY),
            };
            let ept_root = match crate::object::ept_root(eid) { Some(r) => r, None => return Some(ERR_FAILED_LOOKUP) };
            let vh = match crate::object::vcpu_handle(vid) { Some(h) => h, None => return Some(ERR_FAILED_LOOKUP) };
            if crate::vmm::set_eptp(vh, ept_root) { 0 } else { ERR_INVALID_STATE }
        }
        OP_VCPU_GET_EPT => {
            let vid = match  { sched::task_mut_ref(tid).caps.get(a0 as usize) } {
                Some(c) if c.rights.contains(crate::cap::Rights::READ) => match c.kind {
                    crate::cap::ObjKind::Vcpu(x) => x,
                    _ => return Some(ERR_INVALID_CAPABILITY),
                },
                _ => return Some(ERR_INVALID_CAPABILITY),
            };
            crate::object::vcpu_handle(vid)
                .and_then(|h| crate::vmm::get_eptp(h))
                .unwrap_or(ERR_INVALID_CAPABILITY)
        }
        OP_VCPU_SET_TCB => {
            // a0 = Vcpu cap slot (WRITE), a1 = caller's Tcb cap slot (or
            // u64::MAX to unbind). seL4 VCPU_SetTCB: the vCPU runs under the
            // bound TCB; a task that does not own the bound TCB cannot run it.
            let slot = a0 as usize;
            let vid = match  { sched::task_mut_ref(tid).caps.get(slot) } {
                Some(c) if c.rights.contains(crate::cap::Rights::WRITE) => match c.kind {
                    crate::cap::ObjKind::Vcpu(x) => x,
                    _ => return Some(ERR_INVALID_CAPABILITY),
                },
                _ => return Some(ERR_INVALID_CAPABILITY),
            };
            let tcb_id = if a1 == u64::MAX { 0 } else {
                match  { sched::task_mut_ref(tid).caps.get(a1 as usize) } {
                    Some(c) if c.rights.contains(crate::cap::Rights::WRITE) => match c.kind {
                        crate::cap::ObjKind::Tcb(x) => x,
                        _ => return Some(ERR_INVALID_CAPABILITY),
                    },
                    _ => return Some(ERR_INVALID_CAPABILITY),
                }
            };
            match crate::object::vcpu_handle(vid) {
                Some(h) if crate::vmm::set_tcb(h, tcb_id) => 0,
                _ => ERR_INVALID_CAPABILITY,
            }
        }
        OP_VCPU_GET_TCB => {
            let slot = a0 as usize;
            let vid = match  { sched::task_mut_ref(tid).caps.get(slot) } {
                Some(c) if c.rights.contains(crate::cap::Rights::READ) => match c.kind {
                    crate::cap::ObjKind::Vcpu(x) => x,
                    _ => return Some(ERR_INVALID_CAPABILITY),
                },
                _ => return Some(ERR_INVALID_CAPABILITY),
            };
            match crate::object::vcpu_handle(vid).and_then(|h| crate::vmm::get_tcb(h)) {
                Some(0) => ERR_INVALID_CAPABILITY, // unbound
                Some(t) => t,
                None => ERR_INVALID_CAPABILITY,
            }
        }
        OP_VCPU_INJECT_IRQ => {
            // a0 = Vcpu cap slot (WRITE), a1 = vector (0 clears the pending
            // injection). seL4 VCPU_InjectIRQ equivalent.
            let slot = a0 as usize;
            let vid = match  { sched::task_mut_ref(tid).caps.get(slot) } {
                Some(c) if c.rights.contains(crate::cap::Rights::WRITE) => match c.kind {
                    crate::cap::ObjKind::Vcpu(x) => x,
                    _ => return Some(ERR_INVALID_CAPABILITY),
                },
                _ => return Some(ERR_INVALID_CAPABILITY),
            };
            match crate::object::vcpu_handle(vid) {
                Some(h) if crate::vmm::inject_irq(h, a1 as u8) => 0,
                _ => ERR_INVALID_CAPABILITY,
            }
        }
        OP_VCPU_EXITINFO => {
            let slot = a0 as usize;
            let which = a1;
            match  { sched::task_mut_ref(tid).caps.get(slot) } {
                Some(c) => match c.kind {
                    crate::cap::ObjKind::Vcpu(id) if c.rights.contains(crate::cap::Rights::READ) => match crate::object::vcpu_handle(id) {
                        Some(h) => if which == 1 {
                            crate::vmm::exit_reason(h).unwrap_or(ERR_FAILED_LOOKUP)
                        } else if which == 5 {
                            crate::vmm::host_cr3(h).unwrap_or(ERR_FAILED_LOOKUP)
                        } else if which == 6 {
                            crate::vmm::guest_rax(h).unwrap_or(ERR_FAILED_LOOKUP)
                        } else if which == 7 {
                            crate::vmm::io_qual(h).unwrap_or(ERR_FAILED_LOOKUP)
                        } else if which == 8 {
                            crate::vmm::guest_rbx(h).unwrap_or(ERR_FAILED_LOOKUP)
                        } else if which == 9 {
                            crate::vmm::guest_rcx(h).unwrap_or(ERR_FAILED_LOOKUP)
                        } else if which == 10 {
                            crate::vmm::guest_rdx(h).unwrap_or(ERR_FAILED_LOOKUP)
                        } else if which == 11 {
                            crate::vmm::guest_rsi(h).unwrap_or(ERR_FAILED_LOOKUP)
                        } else if which == 12 {
                            crate::vmm::guest_rdi(h).unwrap_or(ERR_FAILED_LOOKUP)
                        } else if which == 13 {
                            crate::vmm::guest_rbp(h).unwrap_or(ERR_FAILED_LOOKUP)
                        } else if which == 20 {
                            crate::vmm::guest_r8(h).unwrap_or(ERR_FAILED_LOOKUP)
                        } else if which == 21 {
                            crate::vmm::guest_r9(h).unwrap_or(ERR_FAILED_LOOKUP)
                        } else if which == 22 {
                            crate::vmm::guest_r10(h).unwrap_or(ERR_FAILED_LOOKUP)
                        } else if which == 23 {
                            crate::vmm::guest_r11(h).unwrap_or(ERR_FAILED_LOOKUP)
                        } else if which == 24 {
                            crate::vmm::guest_r12(h).unwrap_or(ERR_FAILED_LOOKUP)
                        } else if which == 25 {
                            crate::vmm::guest_r13(h).unwrap_or(ERR_FAILED_LOOKUP)
                        } else if which == 30 {
                            crate::vmm::last_cr2(h).unwrap_or(ERR_FAILED_LOOKUP)
                        } else if which == 31 {
                            crate::vmm::last_pgs(h).unwrap_or(ERR_FAILED_LOOKUP)
                        } else if which == 32 {
                            crate::vmm::last_pkgs(h).unwrap_or(ERR_FAILED_LOOKUP)
                        } else {
                            crate::vmm::exit_qual(h).unwrap_or(ERR_FAILED_LOOKUP)
                        },
                        None => ERR_INVALID_CAPABILITY,
                    },
                    _ => ERR_INVALID_CAPABILITY,
                },
                None => ERR_INVALID_CAPABILITY,
            }
        }
        OP_VCPU_CAPMSR => {            // Read-only VMX capability MSRs (IA32_VMX_*). These encode which
            // control bits the CPU supports; the userland VMM needs them to pick
            // valid execution controls. Pure read mechanism — no policy.
            let slot = a0 as usize;
            let msr = a1 as u32;
            let is_cap = matches!(msr, 0x480..=0x490);
            match  { sched::task_mut_ref(tid).caps.get(slot) } {
                Some(c) if is_cap => match c.kind {
                    crate::cap::ObjKind::Vcpu(_) if c.rights.contains(crate::cap::Rights::READ) => crate::vmm::cap_msr(msr),
                    _ => ERR_INVALID_CAPABILITY,
                },
                _ => ERR_INVALID_CAPABILITY,
            }
        }
        OP_VCPU_SETESI => {
            let slot = a0 as usize;
            match  { sched::task_mut_ref(tid).caps.get(slot) } {
                Some(c) => match c.kind {
                    crate::cap::ObjKind::Vcpu(id) if c.rights.contains(crate::cap::Rights::WRITE) => match crate::object::vcpu_handle(id) {
                        Some(h) => { crate::vmm::set_guest_esi(h, a1); 0 }
                        None => ERR_INVALID_CAPABILITY,
                    },
                    _ => ERR_INVALID_CAPABILITY,
                },
                None => ERR_INVALID_CAPABILITY,
            }
        }
        OP_VCPU_GETGPR => {
            let slot = a0 as usize;
            let idx = a1;
            match  { sched::task_mut_ref(tid).caps.get(slot) } {
                Some(c) => match c.kind {
                    crate::cap::ObjKind::Vcpu(id) if c.rights.contains(crate::cap::Rights::READ) => match crate::object::vcpu_handle(id) {
                        Some(h) => crate::vmm::guest_gpr(h, idx).unwrap_or(ERR_FAILED_LOOKUP),
                        None => ERR_INVALID_CAPABILITY,
                    },
                    _ => ERR_INVALID_CAPABILITY,
                },
                None => ERR_INVALID_CAPABILITY,
            }
        }
        OP_VCPU_SETGPR => {
            let slot = a0 as usize;
            let idx = a1;
            match  { sched::task_mut_ref(tid).caps.get(slot) } {
                Some(c) => match c.kind {
                    crate::cap::ObjKind::Vcpu(id) if c.rights.contains(crate::cap::Rights::WRITE) => match crate::object::vcpu_handle(id) {
                        Some(h) => { crate::vmm::set_guest_gpr(h, idx, a2); 0 }
                        None => ERR_INVALID_CAPABILITY,
                    },
                    _ => ERR_INVALID_CAPABILITY,
                },
                None => ERR_INVALID_CAPABILITY,
            }
        }
        OP_MSR => {
            // Host MSR mechanism. rdi=0 => read (rsi=msr); rdi=1 => write (rsi=msr,
            // rdx=value).
            //
            // Reads go through vmm::msr_read, which only services an allowlist of
            // architectural MSRs (others read as 0), so a read cannot #GP the host.
            //
            // Writes are a ring-0 privilege: an arbitrary wrmsr (LSTAR/EFER/
            // APIC_BASE/...) would let any task hijack the kernel or wedge a CPU.
            // The only legitimate writer is a ring-3 VMM emulating guest MSR
            // writes (the syscall/segment-base MSRs of a Vcpu it owns), so a write
            // requires:
            //   (1) the caller holds a WRITE capability to a Vcpu object, and
            //   (2) the MSR is in the guest-emulation allowlist (STAR/LSTAR/CSTAR/
            //       FMASK and FS_BASE/GS_BASE/KERNEL_GS_BASE).
            let msr = a1 as u32;
            // Write value: explicit third argument (a2) when supplied, else the
            // packed msr|value<<32 form used by easyrt msr_write.
            let val = if a2 != 0 { a2 } else { a1 >> 32 };
            if a0 == 1 {
                let allowed = matches!(msr,
                    0xc0000081..=0xc0000084 | 0xc0000100..=0xc0000103);
                let has_vcpu = {
                    let caps = & { sched::task_mut_ref(tid) }.caps;
                    let cap = caps.capacity();
                    let mut found = false;
                    for slot in 0..cap {
                        if let Some(c) = caps.get(slot) {
                            if c.rights.contains(crate::cap::Rights::WRITE) {
                                if let crate::cap::ObjKind::Vcpu(_) = c.kind { found = true; break; }
                            }
                        }
                    }
                    found
                };
                if !allowed || !has_vcpu { return Some(ERR_NOT_SUPPORTED); }
                crate::vmm::msr_write(msr, val);
                0
            } else {
                crate::vmm::msr_read(msr)
            }
        }
        OP_VCPU_TRAPIO => {
            let slot = a0 as usize;
            let port = a1 as u16;
            let trap = a2 != 0;
            match  { sched::task_mut_ref(tid).caps.get(slot) } {
                Some(c) => match c.kind {
                    crate::cap::ObjKind::Vcpu(id) if c.rights.contains(crate::cap::Rights::WRITE) => match crate::object::vcpu_handle(id) {
                        Some(h) => { crate::vmm::trap_io(h, port, trap); 0 }
                        None => ERR_INVALID_CAPABILITY,
                    },
                    _ => ERR_INVALID_CAPABILITY,
                },
                None => ERR_INVALID_CAPABILITY,
            }
        }
        OP_VCPU_MSR_PASSTHRU => {
            let slot = a0 as usize;
            let msr = a1 as u32;
            match  { sched::task_mut_ref(tid).caps.get(slot) } {
                Some(c) => match c.kind {
                    crate::cap::ObjKind::Vcpu(id) if c.rights.contains(crate::cap::Rights::WRITE) => match crate::object::vcpu_handle(id) {
                        Some(h) => { crate::vmm::msr_passthrough(h, msr); 0 }
                        None => ERR_INVALID_CAPABILITY,
                    },
                    _ => ERR_INVALID_CAPABILITY,
                },
                None => ERR_INVALID_CAPABILITY,
            }
        }
        OP_VCPU_SETMSRSHADOW => {
            let slot = a0 as usize;
            match  { sched::task_mut_ref(tid).caps.get(slot) } {
                Some(c) => match c.kind {
                    crate::cap::ObjKind::Vcpu(id) if c.rights.contains(crate::cap::Rights::WRITE) => match crate::object::vcpu_handle(id) {
                        Some(h) => { crate::vmm::set_guest_msr_shadow(h, a1 as u32, a2); 0 }
                        None => ERR_INVALID_CAPABILITY,
                    },
                    _ => ERR_INVALID_CAPABILITY,
                },
                None => ERR_INVALID_CAPABILITY,
            }
        }
        OP_IOMMU_MAP => {
            // a0 = Iommu cap slot (WRITE), a1 = IOVA, a2 = HPA, a3 = size
            // (4096 or 2 MiB, 0 => 4096), a4 = perms bits (0 => RWX).
            let root = match  { sched::task_mut_ref(tid).caps.get(a0 as usize) } {
                Some(c) if c.rights.contains(crate::cap::Rights::WRITE) => match c.kind {
                    crate::cap::ObjKind::Iommu(x) => match crate::object::iommu_root(x) { Some(r) => r, None => return Some(ERR_FAILED_LOOKUP) },
                    _ => return Some(ERR_INVALID_CAPABILITY),
                },
                _ => return Some(ERR_INVALID_CAPABILITY),
            };
            let size = if a3 == 0 { 4096u64 } else { a3 };
            let perms = if a4 == 0 { 7u64 } else { a4 };
            if crate::vmm::iommu_map(root, a1, a2, size, perms) { 0 } else { ERR_INVALID_STATE }
        }
        OP_IOMMU_UNMAP => {
            let root = match  { sched::task_mut_ref(tid).caps.get(a0 as usize) } {
                Some(c) if c.rights.contains(crate::cap::Rights::WRITE) => match c.kind {
                    crate::cap::ObjKind::Iommu(x) => match crate::object::iommu_root(x) { Some(r) => r, None => return Some(ERR_FAILED_LOOKUP) },
                    _ => return Some(ERR_INVALID_CAPABILITY),
                },
                _ => return Some(ERR_INVALID_CAPABILITY),
            };
            if crate::vmm::iommu_unmap(root, a1) { 0 } else { ERR_INVALID_STATE }
        }
        OP_IOMMU_TRANSLATE => {
            // a0 = Iommu cap slot (READ), a1 = IOVA -> HPA | perms<<56 or u64::MAX.
            let root = match  { sched::task_mut_ref(tid).caps.get(a0 as usize) } {
                Some(c) if c.rights.contains(crate::cap::Rights::READ) => match c.kind {
                    crate::cap::ObjKind::Iommu(x) => match crate::object::iommu_root(x) { Some(r) => r, None => return Some(ERR_FAILED_LOOKUP) },
                    _ => return Some(ERR_INVALID_CAPABILITY),
                },
                _ => return Some(ERR_INVALID_CAPABILITY),
            };
            match crate::vmm::iommu_translate(root, a1) {
                Some((hpa, perms)) => (hpa & 0x000f_ffff_ffff_ffff) | ((perms & 7) << 56),
                None => ERR_INVALID_CAPABILITY,
            }
        }
        OP_IOMMU_ATTACH => {
            // a0 = Iommu cap slot (WRITE), a1 = PCI requester id. Builds the
            // VT-d root/context entries pointing at this domain's second-level
            // page table (seL4 IOMMU/DMA-domain attach).
            let root = match  { sched::task_mut_ref(tid).caps.get(a0 as usize) } {
                Some(c) if c.rights.contains(crate::cap::Rights::WRITE) => match c.kind {
                    crate::cap::ObjKind::Iommu(x) => match crate::object::iommu_root(x) { Some(r) => r, None => return Some(ERR_FAILED_LOOKUP) },
                    _ => return Some(ERR_INVALID_CAPABILITY),
                },
                _ => return Some(ERR_INVALID_CAPABILITY),
            };
            if crate::vmm::iommu_attach(root, a1 as u16) { 0 } else { ERR_INVALID_STATE }
        }
        OP_IOMMU_CONTEXT => {
            // a0 = Iommu cap slot (READ), a1 = requester id -> encoded context
            // entry or ERR_FAILED_LOOKUP when the bus/context entry is absent.
            let root = match  { sched::task_mut_ref(tid).caps.get(a0 as usize) } {
                Some(c) if c.rights.contains(crate::cap::Rights::READ) => match c.kind {
                    crate::cap::ObjKind::Iommu(x) => match crate::object::iommu_root(x) { Some(r) => r, None => return Some(ERR_FAILED_LOOKUP) },
                    _ => return Some(ERR_INVALID_CAPABILITY),
                },
                _ => return Some(ERR_INVALID_CAPABILITY),
            };
            match crate::vmm::iommu_context(root, a1 as u16) {
                Some((present, s2, aw)) => (if present { 1u64 } else { 0 }) | (s2 << 1) | (aw << 57),
                None => ERR_INVALID_CAPABILITY,
            }
        }
        OP_IOMMU_PLATFORM => {
            // a0 = Iommu cap slot (WRITE), a1 = optional unit MMIO base override
            // (0 = platform DT/ACPI node). Programs the remapping unit with this
            // domain's root/stream/context table. Returns 1 if a unit was
            // programmed, 0 when no unit exists, u64::MAX on a bad cap.
            let root = match  { sched::task_mut_ref(tid).caps.get(a0 as usize) } {
                Some(c) if c.rights.contains(crate::cap::Rights::WRITE) => match c.kind {
                    crate::cap::ObjKind::Iommu(x) => match crate::object::iommu_root(x) { Some(r) => r, None => return Some(ERR_FAILED_LOOKUP) },
                    _ => return Some(ERR_INVALID_CAPABILITY),
                },
                _ => return Some(ERR_INVALID_CAPABILITY),
            };
            if crate::vmm::iommu_platform_attach_at(root, a1) { 1 } else { 0 }
        }
        OP_EPT_MAP => {
            // a0 = Ept cap slot (WRITE), a1 = gpa, a2 = hpa, a3 = size
            // (4096 or 2 MiB), a4 = perms bucket (bit0=R, bit1=W, bit2=X; 0 = RWX).
            // seL4 EPT_Map: kernel allocates the lower tables, validates
            // alignment and replaces nothing.
            let root = match  { sched::task_mut_ref(tid).caps.get(a0 as usize) } {
                Some(c) if c.rights.contains(crate::cap::Rights::WRITE) => match c.kind {
                    crate::cap::ObjKind::Ept(x) => match crate::object::ept_root(x) { Some(r) => r, None => return Some(ERR_FAILED_LOOKUP) },
                    _ => return Some(ERR_INVALID_CAPABILITY),
                },
                _ => return Some(ERR_INVALID_CAPABILITY),
            };
            let size = if a3 == 0 { 4096u64 } else { a3 };
            let perms = if a4 == 0 { 7u64 } else { a4 };
            if crate::vmm::ept_map(root, a1, a2, size, perms) { 0 } else { ERR_INVALID_STATE }
        }
        OP_EPT_UNMAP => {
            let root = match  { sched::task_mut_ref(tid).caps.get(a0 as usize) } {
                Some(c) if c.rights.contains(crate::cap::Rights::WRITE) => match c.kind {
                    crate::cap::ObjKind::Ept(x) => match crate::object::ept_root(x) { Some(r) => r, None => return Some(ERR_FAILED_LOOKUP) },
                    _ => return Some(ERR_INVALID_CAPABILITY),
                },
                _ => return Some(ERR_INVALID_CAPABILITY),
            };
            if crate::vmm::ept_unmap(root, a1) { 0 } else { ERR_INVALID_STATE }
        }
        OP_EPT_TRANSLATE => {
            // a0 = Ept cap slot (READ), a1 = gpa -> HPA | (perms << 56), or
            // u64::MAX when unmapped.
            let root = match  { sched::task_mut_ref(tid).caps.get(a0 as usize) } {
                Some(c) if c.rights.contains(crate::cap::Rights::READ) => match c.kind {
                    crate::cap::ObjKind::Ept(x) => match crate::object::ept_root(x) { Some(r) => r, None => return Some(ERR_FAILED_LOOKUP) },
                    _ => return Some(ERR_INVALID_CAPABILITY),
                },
                _ => return Some(ERR_INVALID_CAPABILITY),
            };
            match crate::vmm::ept_translate(root, a1) {
                Some((hpa, perms)) => (hpa & 0x000f_ffff_ffff_ffff) | ((perms & 7) << 56),
                None => ERR_INVALID_CAPABILITY,
            }
        }
        OP_PT_LEVEL => {
            // a0 = PageTable cap slot: the level comes from the object's
            // frame-size-encoded tag: we store the level in frame_size bits
            // (0..3); default 3 (PT). Requires READ.
            match  { sched::task_mut_ref(tid).caps.get(a0 as usize) } {
                Some(c) if c.rights.contains(crate::cap::Rights::READ) => match c.kind {
                    crate::cap::ObjKind::PageTable(id) => crate::object::pagetable_level(id).unwrap_or(ERR_FAILED_LOOKUP),
                    _ => ERR_INVALID_CAPABILITY,
                },
                _ => ERR_INVALID_CAPABILITY,
            }
        }
        OP_PT_PHYS => {
            match  { sched::task_mut_ref(tid).caps.get(a0 as usize) } {
                Some(c) if c.rights.contains(crate::cap::Rights::READ) => match c.kind {
                    crate::cap::ObjKind::PageTable(id) => crate::object::pagetable_pa(id).unwrap_or(ERR_FAILED_LOOKUP),
                    _ => ERR_INVALID_CAPABILITY,
                },
                _ => ERR_INVALID_CAPABILITY,
            }
        }
        OP_PT_MAP => {
            // a0 = parent PageTable cap (WRITE), a1 = vaddr, a2 = child
            // PageTable cap slot (READ), a3 = perms (bit0 write, bit1 user).
            let (parent_pa, parent_level) = match  { sched::task_mut_ref(tid).caps.get(a0 as usize) } {
                Some(c) if c.rights.contains(crate::cap::Rights::WRITE) => match c.kind {
                    crate::cap::ObjKind::PageTable(id) => match (crate::object::pagetable_pa(id), crate::object::pagetable_level(id)) {
                        (Some(pa), Some(l)) => (pa, l),
                        _ => return Some(ERR_INVALID_CAPABILITY),
                    },
                    _ => return Some(ERR_INVALID_CAPABILITY),
                },
                _ => return Some(ERR_INVALID_CAPABILITY),
            };
            let child_pa = match  { sched::task_mut_ref(tid).caps.get(a2 as usize) } {
                Some(c) if c.rights.contains(crate::cap::Rights::READ) => match c.kind {
                    crate::cap::ObjKind::PageTable(id) => match crate::object::pagetable_pa(id) { Some(pa) => pa, None => return Some(ERR_FAILED_LOOKUP) },
                    _ => return Some(ERR_INVALID_CAPABILITY),
                },
                _ => return Some(ERR_INVALID_CAPABILITY),
            };
            if parent_level >= crate::pagetable::LEVEL_PT { return Some(ERR_INVALID_ARGUMENT); }
            let slot = match crate::pagetable::slot_index(parent_level, a1) { Some(s) => s, None => return Some(ERR_INVALID_CAPABILITY) };
            if crate::pagetable::read_entry(parent_pa, slot) != 0 { return Some(ERR_INVALID_CAPABILITY); }
            let mut perms = 0u64;
            if a3 & 1 != 0 { perms |= crate::pagetable::ENTRY_USER; } // write bit encoded by caller as 1=user,2=write? keep simple: bit0=user, bit1=write
            let _ = perms;
            let entry = crate::pagetable::table_entry(child_pa, (a3 & 1) << 2);
            crate::pagetable::write_entry(parent_pa, slot, entry);
            0
        }
        OP_PT_UNMAP => {
            let (pa, level) = match  { sched::task_mut_ref(tid).caps.get(a0 as usize) } {
                Some(c) if c.rights.contains(crate::cap::Rights::WRITE) => match c.kind {
                    crate::cap::ObjKind::PageTable(id) => match (crate::object::pagetable_pa(id), crate::object::pagetable_level(id)) {
                        (Some(pa), Some(l)) => (pa, l),
                        _ => return Some(ERR_INVALID_CAPABILITY),
                    },
                    _ => return Some(ERR_INVALID_CAPABILITY),
                },
                _ => return Some(ERR_INVALID_CAPABILITY),
            };
            let slot = match crate::pagetable::slot_index(level, a1) { Some(s) => s, None => return Some(ERR_INVALID_CAPABILITY) };
            let old = crate::pagetable::read_entry(pa, slot);
            crate::pagetable::write_entry(pa, slot, 0);
            if old != 0 { 1 } else { 0 }
        }
        OP_PT_ENTRY => {
            let (pa, level) = match  { sched::task_mut_ref(tid).caps.get(a0 as usize) } {
                Some(c) if c.rights.contains(crate::cap::Rights::READ) => match c.kind {
                    crate::cap::ObjKind::PageTable(id) => match (crate::object::pagetable_pa(id), crate::object::pagetable_level(id)) {
                        (Some(pa), Some(l)) => (pa, l),
                        _ => return Some(ERR_INVALID_CAPABILITY),
                    },
                    _ => return Some(ERR_INVALID_CAPABILITY),
                },
                _ => return Some(ERR_INVALID_CAPABILITY),
            };
            let slot = match crate::pagetable::slot_index(level, a1) { Some(s) => s, None => return Some(ERR_INVALID_CAPABILITY) };
            crate::pagetable::read_entry(pa, slot)
        }
        OP_PT_INSTALL => {
            // a0 = PageTable cap (WRITE, level 3), a1 = vaddr, a2 = Frame cap slot.
            let (pa, level) = match  { sched::task_mut_ref(tid).caps.get(a0 as usize) } {
                Some(c) if c.rights.contains(crate::cap::Rights::WRITE) => match c.kind {
                    crate::cap::ObjKind::PageTable(id) => match (crate::object::pagetable_pa(id), crate::object::pagetable_level(id)) {
                        (Some(pa), Some(l)) => (pa, l),
                        _ => return Some(ERR_INVALID_CAPABILITY),
                    },
                    _ => return Some(ERR_INVALID_CAPABILITY),
                },
                _ => return Some(ERR_INVALID_CAPABILITY),
            };
            if level != crate::pagetable::LEVEL_PT { return Some(ERR_INVALID_ARGUMENT); }
            let (phys, rights) = match  { sched::task_mut_ref(tid).caps.get(a2 as usize) } {
                Some(c) => match c.kind {
                    crate::cap::ObjKind::Frame(id) => match crate::object::frame_info(id) {
                        Some(p) => (p, c.rights),
                        None => return Some(ERR_INVALID_CAPABILITY),
                    },
                    _ => return Some(ERR_INVALID_CAPABILITY),
                },
                None => return Some(ERR_INVALID_CAPABILITY),
            };
            let slot = match crate::pagetable::slot_index(level, a1) { Some(s) => s, None => return Some(ERR_INVALID_CAPABILITY) };
            if crate::pagetable::read_entry(pa, slot) != 0 { return Some(ERR_INVALID_CAPABILITY); }
            let mut perms = crate::pagetable::ENTRY_USER | crate::pagetable::ENTRY_NX;
            if rights.contains(crate::cap::Rights::WRITE) { perms |= crate::pagetable::ENTRY_WRITE; }
            crate::pagetable::write_entry(pa, slot, crate::pagetable::leaf_entry(phys, perms));
            0
        }
        OP_PT_SETLEVEL => {
            // a0 = PageTable cap (WRITE), a1 = level (0..3). The level defines
            // which bits of vaddr index the table (0=root .. 3=PT).
            match  { sched::task_mut_ref(tid).caps.get(a0 as usize) } {
                Some(c) if c.rights.contains(crate::cap::Rights::WRITE) => match c.kind {
                    crate::cap::ObjKind::PageTable(id) => {
                        if a1 > 3 { return Some(ERR_RANGE_ERROR); }
                        if crate::object::pagetable_set_level(id, a1) { 0 } else { ERR_INVALID_STATE }
                    }
                    _ => ERR_INVALID_CAPABILITY,
                },
                _ => ERR_INVALID_CAPABILITY,
            }
        }
        _ => return None,
    })
}

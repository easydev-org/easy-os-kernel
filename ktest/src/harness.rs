//! ktest harness: ABI constants, syscall wrappers, helpers and test state.

#![allow(dead_code)]

// Structured kernel errors: a failure return carries ERR_TAG in the high 32 bits.
pub(crate) const ERR_TAG: u64 = 0xE000_0000_0000_0000;
pub(crate) const ERR_TAG_MASK: u64 = 0xFFFF_FFFF_0000_0000;
pub(crate) const ERR_FAILED_LOOKUP: u64 = ERR_TAG | 4;
pub(crate) const ERR_TIMEOUT: u64 = ERR_TAG | 11;
pub(crate) const ERR_PEER_DIED: u64 = ERR_TAG | 12;
pub(crate) const ERR_INVALID_CAPABILITY: u64 = ERR_TAG | 2;
pub(crate) const ERR_MISSING_CAPABILITY: u64 = ERR_TAG | 3;
pub(crate) const ERR_RANGE_ERROR: u64 = ERR_TAG | 5;
pub(crate) const ERR_ALIGNMENT_ERROR: u64 = ERR_TAG | 6;
pub(crate) const ERR_OUT_OF_MEMORY: u64 = ERR_TAG | 7;
pub(crate) const ERR_REVOKED: u64 = ERR_TAG | 10;
pub(crate) const ERR_INVALID_STATE: u64 = ERR_TAG | 13;
pub(crate) const ERR_DELETE_FIRST: u64 = ERR_TAG | 14;
#[inline]
pub(crate) fn is_err(v: u64) -> bool { (v & ERR_TAG_MASK) == ERR_TAG }


// ---- syscall numbers (ABI v2, mirror of src/syscall.rs) ----
pub(crate) const SYS_LOG: u64 = 1;
pub(crate) const SYS_EXIT: u64 = 2;
pub(crate) const SYS_YIELD: u64 = 3;
pub(crate) const SYS_SLEEP: u64 = 4;
pub(crate) const SYS_SEND: u64 = 5;
pub(crate) const SYS_CALL: u64 = 7;
pub(crate) const SYS_REPLY: u64 = 8;
pub(crate) const SYS_REPLY_RECV: u64 = 9;
pub(crate) const SYS_SENDV: u64 = 10;
pub(crate) const SYS_RECVV: u64 = 11;
pub(crate) const SYS_RECVV_NB: u64 = 12;
pub(crate) const SYS_CALL_TIMEOUT: u64 = 13;
pub(crate) const SYS_NOTIFY: u64 = 15;
pub(crate) const SYS_WAIT_NOTIFY: u64 = 16;
pub(crate) const SYS_NOTIFY_TRY: u64 = 17;
pub(crate) const SYS_SELF: u64 = 18;
pub(crate) const SYS_INVOKE: u64 = 19;
pub(crate) const SYS_CONSOLE_PUT: u64 = 21;
pub(crate) const SYS_WAIT: u64 = 23;
pub(crate) const SYS_SEND_CAPS: u64 = 24;
pub(crate) const SYS_CALLV: u64 = 25;
pub(crate) const SYS_REPLY_RECV_REGS: u64 = 26;

pub(crate) const INVOKE_ROOT: u64 = 0xffff_ffff;
pub(crate) const VCPU_FAULT_GPA: u32 = 22;
pub(crate) const TCB_SET_DOMAIN: u32 = 76;
pub(crate) const VCPU_SET_TCB: u32 = 23;
pub(crate) const VCPU_GET_TCB: u32 = 24;
pub(crate) const VCPU_INJECT_IRQ: u32 = 25;
pub(crate) const VCPU_SET_EPT: u32 = 26;
pub(crate) const VCPU_GET_EPT: u32 = 27;
pub(crate) const EPT_MAP: u32 = 10;
pub(crate) const EPT_UNMAP: u32 = 11;
pub(crate) const EPT_TRANSLATE: u32 = 12;
pub(crate) const RT_EPT: u64 = 10;
pub(crate) const RT_IOMMU: u64 = 11;
pub(crate) const RT_PAGETABLE: u64 = 12;
pub(crate) const PT_LEVEL: u32 = 10;
pub(crate) const PT_PHYS: u32 = 11;
pub(crate) const PT_MAP: u32 = 12;
pub(crate) const PT_UNMAP: u32 = 13;
pub(crate) const PT_ENTRY: u32 = 14;
pub(crate) const PT_INSTALL: u32 = 15;
pub(crate) const PT_SETLEVEL: u32 = 16;
pub(crate) const IOMMU_MAP: u32 = 10;
pub(crate) const IOMMU_UNMAP: u32 = 11;
pub(crate) const IOMMU_TRANSLATE: u32 = 12;
pub(crate) const IOMMU_ATTACH: u32 = 13;
pub(crate) const IOMMU_CONTEXT: u32 = 14;
pub(crate) const IOMMU_PLATFORM: u32 = 15;
pub(crate) const TCB_GET_DOMAIN: u32 = 77;
pub(crate) const SCHED_DOMAIN_SCHEDULE: u32 = 203;

// Capability methods
pub(crate) const CAP_COPY: u32 = 0x1001;
pub(crate) const CAP_DERIVE: u32 = 0x1003;
pub(crate) const CAP_REVOKE: u32 = 0x1004;
pub(crate) const CAP_FIND: u32 = 0x1005;
pub(crate) const CAP_OBJID: u32 = 0x1007;
pub(crate) const CAP_LAST: u32 = 0x1008;
pub(crate) const CAP_COUNT: u32 = 0x1009;
pub(crate) const CAP_REPLY: u32 = 0x100a;
pub(crate) const CAP_MOVE: u32 = 0x100b;
pub(crate) const CAP_MUTATE: u32 = 0x100c;
pub(crate) const CAP_DELETE: u32 = 0x100e;
pub(crate) const CAP_ROTATE: u32 = 0x100d;
pub(crate) const CAP_KIND: u32 = 0x1010;
pub(crate) const CAP_KIND_IRQ: u32 = 0x1010;
pub(crate) const CNODE_COPY: u32 = 10;
pub(crate) const CNODE_MINT: u32 = 11;
pub(crate) const CNODE_GET: u32 = 12;
pub(crate) const CNODE_DELETE: u32 = 13;
pub(crate) const CNODE_REVOKE: u32 = 14;
pub(crate) const CNODE_MOVE: u32 = 15;
pub(crate) const CNODE_ROTATE: u32 = 16;
pub(crate) const CNODE_MUTATE: u32 = 17;
pub(crate) const CNODE_SET_GUARD: u32 = 18;
pub(crate) const UNTYPED_RETYPE_INTO: u32 = 14;
pub(crate) const TCB_PARENT_COMPAT: u32 = 79;

// Root methods
pub(crate) const OBJ_MSR: u32 = 43;
pub(crate) const TCB_SET_PRIORITY: u32 = 61;
pub(crate) const TCB_SET_SCHED_CONTEXT: u32 = 62;
pub(crate) const TCB_TICKS_RUN: u32 = 63;
pub(crate) const TCB_DISABLE_FPU: u32 = 64;
pub(crate) const TCB_SET_AFFINITY: u32 = 65;
pub(crate) const TCB_CPU_COUNT: u32 = 66;
pub(crate) const TCB_CORE_ID: u32 = 67;
pub(crate) const TCB_SAVE_CALLER: u32 = 68;
pub(crate) const TCB_SET_FAULT_ENDPOINT: u32 = 69;
pub(crate) const TCB_SET_TIMEOUT_ENDPOINT: u32 = 70;
pub(crate) const TCB_SC_REMAINING: u32 = 71;
pub(crate) const TCB_SET_MCP: u32 = 72;
pub(crate) const TCB_GET_MCP: u32 = 73;
pub(crate) const IRQ_GET: u32 = 74;
pub(crate) const EP_NB_SEND: u32 = 10;
pub(crate) const EP_CANCEL_BADGED_SENDS: u32 = 11;
pub(crate) const EP_YIELD_TO: u32 = 12;
pub(crate) const NOTIF_BIND_TCB: u32 = 11;
pub(crate) const IRQ_BIND_NOTIFICATION: u32 = 10;
pub(crate) const IRQ_UNBIND: u32 = 11;
pub(crate) const TCB_THREAD_CREATE: u32 = 100;
pub(crate) const TCB_THREAD_PARK: u32 = 101;
pub(crate) const TCB_THREAD_UNPARK: u32 = 102;
pub(crate) const TCB_TASK_CREATE: u32 = 103;
pub(crate) const TCB_SPAWN_SUSPEND: u32 = 104;
pub(crate) const TCB_TASK_START: u32 = 105;
pub(crate) const TCB_TASK_ALIVE: u32 = 106;
pub(crate) const TCB_TASK_STATE: u32 = 107;
pub(crate) const TCB_TASK_KILL: u32 = 108;
pub(crate) const TCB_TASK_RESUME: u32 = 109;
pub(crate) const TCB_FAULT_INFO: u32 = 27;
pub(crate) const TCB_MAP_INTO: u32 = 34;
pub(crate) const TCB_SPAWN: u32 = 35;
pub(crate) const TCB_CREATE: u32 = 50;
pub(crate) const TCB_SET_TLS: u32 = 53;
pub(crate) const TCB_RESUME: u32 = 54;
pub(crate) const TCB_SET_SPACE: u32 = 55;
pub(crate) const TCB_READ_REGS: u32 = 56;
pub(crate) const TCB_WRITE_REGS: u32 = 57;
pub(crate) const TCB_GET_TLS: u32 = 58;
pub(crate) const TCB_TASK_EXIT_CODE: u32 = 59;
pub(crate) const TCB_SET_DELEGATE: u32 = 75;
pub(crate) const UNTYPED_CREATE: u32 = 12;
pub(crate) const REGION_CREATE: u32 = 201;
pub(crate) const DEVICE_PLATFORM: u32 = 202;
pub(crate) const VCPU_CREATE: u32 = 200;

// Object methods
pub(crate) const UNTYPED_RETYPE: u32 = 10;
pub(crate) const UNTYPED_SPLIT: u32 = 11;
pub(crate) const UNTYPED_REVOKE: u32 = 13;
pub(crate) const VSPACE_MAP: u32 = 10;
pub(crate) const VSPACE_UNMAP: u32 = 11;
pub(crate) const VSPACE_PROTECT: u32 = 12;
pub(crate) const VSPACE_UNMAP_FRAME: u32 = 13;
pub(crate) const VSPACE_SPLIT: u32 = 14;
pub(crate) const VSPACE_MAP_RANGE: u32 = 15;
pub(crate) const VSPACE_UNMAP_RANGE: u32 = 16;
pub(crate) const VSPACE_PROTECT_RANGE: u32 = 17;
pub(crate) const VSPACE_PT_AT: u32 = 18;
pub(crate) const VSPACE_PT_CAP: u32 = 19;
pub(crate) const VSPACE_EXPLICIT: u32 = 20;
pub(crate) const VSPACE_ATTACH_PT: u32 = 21;
pub(crate) const FRAME_MAP: u32 = 10;
pub(crate) const FRAME_UNMAP: u32 = 11;
pub(crate) const PAGE_MAP: u32 = 10;
pub(crate) const PAGE_PHYS: u32 = 11;
pub(crate) const REGION_MAP: u32 = 10;
pub(crate) const REGION_PHYS: u32 = 11;
pub(crate) const REGION_FRAME: u32 = 12;
pub(crate) const REGION_PAGES: u32 = 13;
pub(crate) const TCB_CONFIGURE: u32 = 10;
pub(crate) const TCB_BIND_RUN: u32 = 11;
pub(crate) const TCB_CREATE_THREAD: u32 = 12;
pub(crate) const TCB_SUSPEND: u32 = 13;
pub(crate) const TCB_CAP_SET_TLS: u32 = 14;
pub(crate) const TCB_CAP_SET_PRIORITY: u32 = 15;
pub(crate) const TCB_CAP_KILL: u32 = 16;
pub(crate) const TCB_CAP_START: u32 = 17;
pub(crate) const TCB_CAP_FAULT_EP: u32 = 18;
pub(crate) const TCB_CAP_TIMEOUT_EP: u32 = 19;
pub(crate) const TCB_CAP_SUSPEND: u32 = 20;
pub(crate) const TCB_CAP_GET_TLS: u32 = 21;
pub(crate) const TCB_CAP_GET_PRIORITY: u32 = 22;
pub(crate) const TCB_CAP_GET_AFFINITY: u32 = 23;
pub(crate) const TCB_CAP_SET_AFFINITY: u32 = 24;
pub(crate) const TCB_CAP_SET_SPACE: u32 = 25;
pub(crate) const TCB_CAP_SET_TRAP_FRAME: u32 = 26;
pub(crate) const TCB_CAP_SET_HANDLER: u32 = 27;
pub(crate) const TCB_CAP_READ_REGS: u32 = 28;
pub(crate) const TCB_CAP_WRITE_REGS: u32 = 29;
pub(crate) const TCB_CAP_SAVE_CALLER: u32 = 30;
pub(crate) const TCB_CAP_RESUME: u32 = 31;
pub(crate) const TCB_CAP_TID: u32 = 32;
pub(crate) const TCB_CAP_GET_SPACE: u32 = 33;
pub(crate) const TCB_CAP_IPC_BUF: u32 = 36;
pub(crate) const IRQCONTROL_M_GET: u32 = 10;
pub(crate) const CNODE_SET_SIZE: u32 = 19;
pub(crate) const SC_CONFIGURE: u32 = 10;
pub(crate) const SC_BIND: u32 = 11;
pub(crate) const SC_UNBIND: u32 = 12;
pub(crate) const SC_ADD_REFILL: u32 = 13;
pub(crate) const DEVICE_MAP: u32 = 10;
pub(crate) const DEVICE_IRQ: u32 = 12;
pub(crate) const VCPU_VMWRITE: u32 = 11;
pub(crate) const VCPU_VMREAD: u32 = 12;
pub(crate) const VCPU_RUN: u32 = 13;
pub(crate) const VCPU_EXITINFO: u32 = 14;
pub(crate) const VCPU_CAPMSR: u32 = 15;
pub(crate) const VCPU_SETESI: u32 = 16;
pub(crate) const VCPU_GETGPR: u32 = 17;
pub(crate) const VCPU_SETGPR: u32 = 18;
pub(crate) const VCPU_TRAPIO: u32 = 19;
pub(crate) const VCPU_MSR_PASSTHRU: u32 = 20;
pub(crate) const VCPU_SETMSRSHADOW: u32 = 21;

// Object kinds (all kernel objects are retyped from untyped)
pub(crate) const OT_ENDPOINT: u64 = 0;
pub(crate) const OT_SHAREDPAGE: u64 = 1;
pub(crate) const OT_NOTIFICATION: u64 = 5;
pub(crate) const OT_FRAME: u64 = 6;
pub(crate) const OT_VSPACE: u64 = 7;
pub(crate) const OT_REPLY: u64 = 8;
pub(crate) const OT_CNODE: u64 = 9;
pub(crate) const OT_IRQHANDLER: u64 = 10;

// Untyped retype types (seL4 Untyped_Retype)
pub(crate) const RT_FRAME: u64 = 0;
pub(crate) const RT_TCB: u64 = 1;
pub(crate) const RT_SC: u64 = 2;
pub(crate) const RT_VSPACE: u64 = 3;
pub(crate) const RT_ENDPOINT: u64 = 4;
pub(crate) const RT_NOTIFICATION: u64 = 5;
pub(crate) const RT_REPLY: u64 = 6;
pub(crate) const RT_CNODE: u64 = 7;
pub(crate) const RT_SHAREDPAGE: u64 = 8;
pub(crate) const RT_IRQHANDLER: u64 = 9;

// Rights
// seL4 4-bit CapRights: Read(1) Write(2) Grant(4) GrantReply(8). On endpoints
// and notifications Read = receive/wait and Write = send/notify.
pub(crate) const R_READ: u64 = 1;
pub(crate) const R_WRITE: u64 = 2;
pub(crate) const R_GRANT: u64 = 4;
pub(crate) const R_GRANT_REPLY: u64 = 8;
pub(crate) const R_SEND: u64 = R_WRITE;
pub(crate) const R_RECV: u64 = R_READ;
pub(crate) const R_EXEC: u64 = 8; // map::EXEC (VSPACE_MAP permission bit)
pub(crate) const ALL_RIGHTS: u64 = 31;

pub(crate) const FRAME_SIZE_4K: u64 = 4096;
pub(crate) const FRAME_SIZE_2M: u64 = 0x20_0000;

// Trap-frame page layout (mirrors kernel src/sched.rs TF_*)
// seL4 fault-endpoint message kinds (word 0 of the fault Call message).
pub(crate) const TF_EVENT_FAULT: u64 = 1;   // VM fault / user exception
pub(crate) const TF_EVENT_SYSCALL: u64 = 3; // delegated syscall

pub(crate) const TASK_UNUSED: u64 = 0;
pub(crate) const TASK_RUNNABLE: u64 = 1;
pub(crate) const TASK_BLOCKED: u64 = 2;
pub(crate) const TASK_DEAD: u64 = 3;
pub(crate) const TASK_FAULTED: u64 = 4;
pub(crate) const TASK_SUSPENDED: u64 = 5;

#[cfg(target_arch = "x86_64")]
pub(crate) mod arch {
    pub const CLOCK_VA: u64 = 0x80_2000_0000;
    pub const TF_RET: usize = 14; // rax
    pub const TF_ARG0: usize = 9; // rdi
    pub const TF_ARG1: usize = 10; // rsi
    pub const TF_PC: usize = 17;
    pub const TEST_VA: u64 = 0x80_4000_0000;
    pub const UNMAPPED_VA: u64 = 0x80_6000_0000;
    pub const CODE_VA: u64 = 0x80_1000_0000;
    pub const STACK_TOP: u64 = 0x80_0020_0000;
    pub const DATA_VA: u64 = 0x80_5000_0000;
    pub const STARTUP_VA: u64 = 0x86_0000_0000;
    /// A VA in a PML4 slot (idx 224) that no other test mapping touches, so a
    /// 2 MiB Frame mapped here creates a FRESH PML4/PDPT/PD chain (issue #20).
    pub const FRESH_HUGE_VA: u64 = 0x7000_0000_0000;
}
#[cfg(target_arch = "aarch64")]
pub(crate) mod arch {
    pub const CLOCK_VA: u64 = 0x80_2000_0000;
    pub const TF_RET: usize = 0; // x0
    pub const TF_ARG0: usize = 0;
    pub const TF_ARG1: usize = 1;
    pub const TF_PC: usize = 31;
    pub const TEST_VA: u64 = 0x80_4000_0000;
    pub const UNMAPPED_VA: u64 = 0x80_6000_0000;
    pub const CODE_VA: u64 = 0x80_1000_0000;
    pub const STACK_TOP: u64 = 0x80_0020_0000;
    pub const DATA_VA: u64 = 0x80_5000_0000;
    pub const STARTUP_VA: u64 = 0x86_0000_0000;
}
#[cfg(target_arch = "riscv64")]
pub(crate) mod arch {
    pub const CLOCK_VA: u64 = 0x23_0000_0000;
    pub const TF_RET: usize = 9; // a0
    pub const TF_ARG0: usize = 9;
    pub const TF_ARG1: usize = 10;
    pub const TF_PC: usize = 31; // mepc
    pub const TEST_VA: u64 = 0x20_4000_0000;
    pub const UNMAPPED_VA: u64 = 0x20_6000_0000;
    pub const CODE_VA: u64 = 0x20_1000_0000;
    pub const STACK_TOP: u64 = 0x20_0020_0000;
    pub const DATA_VA: u64 = 0x20_5000_0000;
    pub const STARTUP_VA: u64 = 0x2C_0000_0000;
}

// Raw syscall primitives (per arch) ----------------------------------------
#[inline]
pub(crate) unsafe fn raw5(n: u64, a: u64, b: u64, c: u64, d: u64, e: u64) -> u64 {
    #[cfg(target_arch = "x86_64")]
    {
        let r: u64;
        core::arch::asm!(
            "int $0x80",
            inlateout("rax") n => r,
            in("rdi") a, in("rsi") b, in("rdx") c, in("r10") d, in("r8") e,
            lateout("rcx") _, lateout("r11") _,
            options(nostack),
        );
        r
    }
    #[cfg(target_arch = "aarch64")]
    {
        let mut x0 = a;
        core::arch::asm!(
            "svc #0",
            inout("x0") x0,
            in("x1") b, in("x2") c, in("x3") d, in("x4") e, in("x8") n,
            options(nostack),
        );
        x0
    }
    #[cfg(target_arch = "riscv64")]
    {
        let mut a0 = a;
        core::arch::asm!(
            "ecall",
            inout("a0") a0,
            in("a1") b, in("a2") c, in("a3") d, in("a4") e, in("a7") n,
            options(nostack),
        );
        a0
    }
}
#[inline]
pub(crate) unsafe fn raw6(n: u64, a: u64, b: u64, c: u64, d: u64, e: u64, f: u64) -> u64 {
    #[cfg(target_arch = "x86_64")]
    {
        let r: u64;
        core::arch::asm!(
            "int $0x80",
            inlateout("rax") n => r,
            in("rdi") a, in("rsi") b, in("rdx") c, in("r10") d, in("r8") e, in("r9") f,
            lateout("rcx") _, lateout("r11") _,
            options(nostack),
        );
        r
    }
    #[cfg(target_arch = "aarch64")]
    {
        let mut x0 = a;
        core::arch::asm!(
            "svc #0",
            inout("x0") x0,
            in("x1") b, in("x2") c, in("x3") d, in("x4") e, in("x5") f, in("x8") n,
            options(nostack),
        );
        x0
    }
    #[cfg(target_arch = "riscv64")]
    {
        let mut a0 = a;
        core::arch::asm!(
            "ecall",
            inout("a0") a0,
            in("a1") b, in("a2") c, in("a3") d, in("a4") e, in("a5") f, in("a7") n,
            options(nostack),
        );
        a0
    }
}
#[inline]
pub(crate) unsafe fn sys0(n: u64) -> u64 { raw5(n, 0, 0, 0, 0, 0) }
#[inline]
pub(crate) unsafe fn sys1(n: u64, a: u64) -> u64 { raw5(n, a, 0, 0, 0, 0) }
#[inline]
pub(crate) unsafe fn sys2(n: u64, a: u64, b: u64) -> u64 { raw5(n, a, b, 0, 0, 0) }
#[inline]
pub(crate) unsafe fn sys3(n: u64, a: u64, b: u64, c: u64) -> u64 { raw5(n, a, b, c, 0, 0) }
#[inline]
pub(crate) unsafe fn sys4(n: u64, a: u64, b: u64, c: u64, d: u64) -> u64 { raw5(n, a, b, c, d, 0) }

#[inline]
pub(crate) const fn inv(slot: u64, method: u32) -> u64 {
    (slot & 0xffff_ffff) | ((method as u64) << 32)
}
/// Boot-granted capability slots (fixed by the kernel boot ABI, see boot_task).
pub(crate) const ROOT_SLOT: u64 = 1;
pub(crate) const BOOT_UNTYPED_SLOT: u64 = 2;
/// Kernel-root methods are invoked on the Root capability granted at boot
/// (slot 1); there is no magic root slot in the ABI.
#[inline]
pub(crate) const fn inv_root(method: u32) -> u64 {
    inv(ROOT_SLOT, method)
}
#[inline]
pub(crate) unsafe fn invoke0(a0: u64) -> u64 { raw5(SYS_INVOKE, a0, 0, 0, 0, 0) }
#[inline]
pub(crate) unsafe fn invoke1(a0: u64, a1: u64) -> u64 { raw5(SYS_INVOKE, a0, a1, 0, 0, 0) }
#[inline]
pub(crate) unsafe fn invoke2(a0: u64, a1: u64, a2: u64) -> u64 { raw5(SYS_INVOKE, a0, a1, a2, 0, 0) }
#[inline]
pub(crate) unsafe fn invoke3(a0: u64, a1: u64, a2: u64, a3: u64) -> u64 {
    raw5(SYS_INVOKE, a0, a1, a2, a3, 0)
}
#[inline]
pub(crate) unsafe fn invoke4(a0: u64, a1: u64, a2: u64, a3: u64, a4: u64) -> u64 {
    raw5(SYS_INVOKE, a0, a1, a2, a3, a4)
}
#[inline]
pub(crate) unsafe fn invoke5(a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> u64 {
    raw6(SYS_INVOKE, a0, a1, a2, a3, a4, a5)
}

/// seL4 model: every task has a Tcb capability. Kernel-created tasks get
/// their own Tcb capability at slot 60 (SELF_TCB) and the creator receives a
/// Tcb capability for the task at slot TID_TCB_BASE + tid (the factory
/// invocations return the scheduler tid). There is no Root capability.
pub(crate) const SELF_TCB: u64 = 60;
pub(crate) const SELF_CNODE: u64 = 61;
pub(crate) const IRQCONTROL_SLOT: u64 = 1;
pub(crate) const TID_TCB_BASE: u64 = 3800;
#[inline]
pub(crate) fn tcb_slot(tid: u64) -> u64 { TID_TCB_BASE + tid }

/// seL4 CNode index word: index in the low 32 bits, depth in the high 32.
#[inline]
pub(crate) const fn cptr(index: u64, depth: u32) -> u64 { index | ((depth as u64) << 32) }

/// CNode_Copy/Mint into the CSpace of task `tid`: resolve its CSpace root via
/// TCB_GetCSpace (seL4 TCB_GetCSpace) and invoke CNode_Mint on that CNode.
/// `dest` = u64::MAX lets the kernel pick a free slot. Returns 0 or ERR_*.
pub(crate) unsafe fn cap_copy_to(tid: u64, src_slot: u64, rights: u64, badge: u64, dest: u64) -> u64 {
    let cn = invoke0(inv(tcb_slot(tid), TCB_CAP_GET_SPACE));
    if is_err(cn) { return ERR_FAILED_LOOKUP; }
    let target = if dest == u64::MAX { first_free_after(cn, 62) } else { dest };
    let r = invoke5(inv(cn, CNODE_MINT), target, SELF_CNODE, src_slot, rights, badge);
    let _ = invoke1(inv(SELF_CNODE, CNODE_DELETE), cn);
    if is_err(r) { r } else { target }
}
/// Copy a capability within the caller's own CSpace (CNode_Mint on the root).
/// Returns the destination slot (or ERR_*).
pub(crate) unsafe fn cap_copy(src_slot: u64, rights: u64, badge: u64, dest: u64) -> u64 {
    let target = if dest == u64::MAX { first_free_after(SELF_CNODE, 62) } else { dest };
    let r = invoke5(inv(SELF_CNODE, CNODE_MINT), target, SELF_CNODE, src_slot, rights, badge);
    if is_err(r) { r } else { target }
}
pub(crate) unsafe fn first_free_after(cn: u64, start: u64) -> u64 {
    let mut s = start;
    while s < 4096 {
        if is_err(invoke1(inv(cn, CNODE_GET), s)) { return s; }
        s += 1;
    }
    u64::MAX
}
/// The slot of the most recently received/created capability: scan our CSpace
/// for the highest non-reserved slot that is occupied.
pub(crate) unsafe fn last_minted_slot() -> u64 {
    let mut s = 0u64;
    let mut last = u64::MAX;
    while s < 4096 {
        if !is_err(invoke1(inv(SELF_CNODE, CNODE_GET), s)) { last = s; }
        s += 1;
    }
    last
}
/// Remove a capability from the caller's own CSpace without destroying the
/// object (seL4 CNode_Delete on the CSpace root).
pub(crate) unsafe fn cap_release(slot: u64) {
    let _ = invoke1(inv(SELF_CNODE, CNODE_DELETE), slot);
}

/// Per-thread IPC buffer (seL4): mapped by the kernel at IPC_BUF_VA (own
/// VSpace) or IPC_BUF_VA + tid*0x1000 (shared-VSpace threads). Word layout:
/// [0] msgInfo, [2..10] MR0..MR7, [14..22] extraCaps CPtrs, [22] recv badge.
pub(crate) const IPC_BUF_VA: u64 = 0x80_3000_0000;
pub(crate) const IPC_W_MSGINFO: usize = 0;
pub(crate) const IPC_W_MR0: usize = 2;
pub(crate) const IPC_W_CAPS: usize = 14;
pub(crate) const IPC_W_BADGE: usize = 22;
pub(crate) const MSG_WORDS: usize = 8;

/// The calling thread's IPC buffer base address.
#[inline]
pub(crate) unsafe fn ipc_buf() -> u64 {
    // Own Tcb cap -> bound task's IPC buffer VA (own VSpace or shared).
    invoke0(inv(SELF_TCB, TCB_CAP_IPC_BUF))
}
#[inline]
pub(crate) unsafe fn ipc_msg_info_write(label: u64, length: u64, extra_caps: u64) {
    let p = ipc_buf() as *mut u64;
    *p.add(IPC_W_MSGINFO) = ((label & 0xffff_ffff_ffff) << 16) | ((extra_caps & 0x1f) << 7) | (length & 0x7f);
}
#[inline]
pub(crate) unsafe fn ipc_mr_write(idx: usize, v: u64) {
    let p = ipc_buf() as *mut u64;
    *p.add(IPC_W_MR0 + idx) = v;
}
#[inline]
pub(crate) unsafe fn ipc_mr_read(idx: usize) -> u64 {
    let p = ipc_buf() as *const u64;
    *p.add(IPC_W_MR0 + idx)
}
#[inline]
pub(crate) unsafe fn ipc_cap_write(idx: usize, slot: u64) {
    let p = ipc_buf() as *mut u64;
    *p.add(IPC_W_CAPS + idx) = slot;
}
#[inline]
pub(crate) unsafe fn ipc_badge() -> u64 {
    let p = ipc_buf() as *const u64;
    *p.add(IPC_W_BADGE)
}
/// Load a message into the calling thread's IPC buffer (label + MRs + extra
/// caps) for a Send/Call.
pub(crate) unsafe fn ipc_set_msg(label: u64, words: &[u64], caps: &[u64]) {
    let n = words.len().min(MSG_WORDS);
    let nc = caps.len().min(8);
    for i in 0..n { ipc_mr_write(i, words[i]); }
    for i in 0..nc { ipc_cap_write(i, caps[i]); }
    ipc_msg_info_write(label, n as u64, nc as u64);
}
/// seL4 Send: send the message currently in the IPC buffer on endpoint CPtr `ep`.
#[inline]
pub(crate) unsafe fn send_msg(ep: u64) -> u64 {
    raw5(SYS_SEND, ep, 0, 0, 0, 0)
}
/// seL4 Call: send the IPC-buffer message on endpoint CPtr `ep`, then read the
/// reply into the IPC buffer. Returns 0 or ERR_*.
#[inline]
pub(crate) unsafe fn call_msg(ep: u64) -> u64 {
    raw5(SYS_CALL, ep, 0, 0, 0, 0)
}
/// seL4 Call with a timeout (ticks).
#[inline]
pub(crate) unsafe fn call_timeout_msg(ep: u64, ticks: u64) -> u64 {
    raw5(SYS_CALL_TIMEOUT, ep, ticks, 0, 0, 0)
}
/// seL4 Recv: receive on endpoint CPtr `ep` into the IPC buffer.
#[inline]
pub(crate) unsafe fn recv_msg(ep: u64) -> u64 {
    raw5(SYS_RECVV, ep, 0, 0, 0, 0)
}
/// seL4 Reply: reply with the IPC-buffer message to the last caller.
#[inline]
pub(crate) unsafe fn reply_msg() -> u64 {
    raw5(SYS_REPLY, 0, 0, 0, 0, 0)
}

/// Single-word Send on endpoint CPtr `ep` (seL4 Send via the IPC buffer).
#[inline]
pub(crate) unsafe fn send1(ep: u64, word: u64) -> u64 {
    ipc_set_msg(0, &[word], &[]);
    send_msg(ep)
}
/// Single-word Reply to the last caller (seL4 Reply via the IPC buffer).
#[inline]
pub(crate) unsafe fn reply1(word: u64) -> u64 {
    ipc_set_msg(0, &[word], &[]);
    reply_msg()
}
/// Single-word Call on endpoint CPtr `ep`; returns MR0 of the reply (or ERR).
#[inline]
pub(crate) unsafe fn call1(ep: u64, word: u64) -> u64 {
    ipc_set_msg(0, &[word], &[]);
    let r = call_msg(ep);
    if is_err(r) { r } else { ipc_mr_read(0) }
}
/// Single-word Call with timeout ticks; returns MR0 of the reply (or ERR).
#[inline]
pub(crate) unsafe fn call_timeout1(ep: u64, word: u64, ticks: u64) -> u64 {
    ipc_set_msg(0, &[word], &[]);
    let r = call_timeout_msg(ep, ticks);
    if is_err(r) { r } else { ipc_mr_read(0) }
}
/// Multi-word Send (label + MRs) on endpoint CPtr `ep`.
#[inline]
pub(crate) unsafe fn send_words(ep: u64, label: u64, words: &[u64]) -> u64 {
    ipc_set_msg(label, words, &[]);
    send_msg(ep)
}
/// Multi-word Send with extra capability CPtrs.
#[inline]
pub(crate) unsafe fn send_words_caps(ep: u64, label: u64, words: &[u64], caps: &[u64]) -> u64 {
    ipc_set_msg(label, words, caps);
    send_msg(ep)
}
/// Non-blocking receive attempt (returns 0 or 1).
#[inline]
pub(crate) unsafe fn recv_nb(ep: u64) -> u64 {
    raw5(SYS_RECVV_NB, ep, 0, 0, 0, 0)
}
/// Multi-word Recv returning (count, badge) and MRs into out.
#[inline]
pub(crate) unsafe fn recv_badge(ep: u64, out: &mut [u64]) -> (usize, u64) {
    let r = recv_msg(ep);
    if is_err(r) { return (0, r); }
    let p = ipc_buf() as *const u64;
    let mi = *p.add(IPC_W_MSGINFO);
    let n = ((mi & 0x7f) as usize).min(out.len()).min(MSG_WORDS);
    for i in 0..n { out[i] = *p.add(IPC_W_MR0 + i); }
    (n, *p.add(IPC_W_BADGE))
}
/// Multi-word Recv into the IPC buffer: returns (label, MRs copied into out).
#[inline]
pub(crate) unsafe fn recv_words(ep: u64, out: &mut [u64]) -> (u64, usize) {
    let r = recv_msg(ep);
    if is_err(r) { return (ERR_FAILED_LOOKUP, 0); }
    let p = ipc_buf() as *const u64;
    let mi = *p.add(IPC_W_MSGINFO);
    let n = ((mi & 0x7f) as usize).min(out.len()).min(MSG_WORDS);
    for i in 0..n { out[i] = *p.add(IPC_W_MR0 + i); }
    ((mi >> 16) & 0xffff_ffff_ffff, n)
}

/// Receive into a caller array + optional badge out-pointer (seL4 Recv; the
/// message is delivered into the IPC buffer and copied out here).
#[inline]
pub(crate) unsafe fn recv_into(ep: u64, out: &mut [u64], badge: Option<&mut u64>) -> usize {
    let r = recv_msg(ep);
    if is_err(r) { return usize::MAX; }
    let p = ipc_buf() as *const u64;
    let mi = *p.add(IPC_W_MSGINFO);
    let n = ((mi & 0x7f) as usize).min(out.len()).min(MSG_WORDS);
    for i in 0..n { out[i] = *p.add(IPC_W_MR0 + i); }
    if let Some(b) = badge { *b = *p.add(IPC_W_BADGE); }
    n
}
/// Non-blocking receive into a caller array (returns 0 if no message).
#[inline]
pub(crate) unsafe fn recv_nb_into(ep: u64, out: &mut [u64], badge: Option<&mut u64>) -> usize {
    let r = recv_nb(ep);
    if is_err(r) { return usize::MAX; }
    if r == 0 { return 0; }
    let p = ipc_buf() as *const u64;
    let mi = *p.add(IPC_W_MSGINFO);
    let n = ((mi & 0x7f) as usize).min(out.len()).min(MSG_WORDS);
    for i in 0..n { out[i] = *p.add(IPC_W_MR0 + i); }
    if let Some(b) = badge { *b = *p.add(IPC_W_BADGE); }
    n
}
/// seL4 NBSend on endpoint CPtr `ep` with one word (returns 0 delivered / 1 not).
#[inline]
pub(crate) unsafe fn nbsend1(ep: u64, word: u64) -> u64 {
    ipc_set_msg(0, &[word], &[]);
    invoke0(inv(ep, EP_NB_SEND))
}
/// seL4 NBSend with one word + one extra capability CPtr.
#[inline]
pub(crate) unsafe fn nbsend1_cap(ep: u64, word: u64, cap: u64) -> u64 {
    ipc_set_msg(0, &[word], &[cap]);
    invoke0(inv(ep, EP_NB_SEND))
}

/// Blocking single-word receive on endpoint CPtr `ep` (seL4 Recv into the IPC
/// buffer; returns MR0, or ERR_* on failure).
#[inline]
pub(crate) unsafe fn recv1(ep: u64) -> u64 {
    let r = recv_msg(ep);
    if is_err(r) { r } else { ipc_mr_read(0) }
}

/// Blocking single-word receive that also returns the sender's message badge.
#[inline]
pub(crate) unsafe fn recv1_badge(ep: u64, badge: &mut u64) -> u64 {
    let r = recv_msg(ep);
    *badge = if is_err(r) { 0 } else { ipc_badge() };
    if is_err(r) { r } else { ipc_mr_read(0) }
}

pub(crate) unsafe fn put_str(s: &str) {
    for &b in s.as_bytes() { sys1(SYS_CONSOLE_PUT, b as u64); }
}
pub(crate) unsafe fn put_hex(mut v: u64) {
    put_str("0x");
    let mut started = false;
    let mut shift = 60i32;
    while shift >= 0 {
        let nib = ((v >> shift) & 0xf) as u8;
        if nib != 0 { started = true; }
        if started || shift == 0 {
            let c = if nib < 10 { b'0' + nib } else { b'a' + nib - 10 };
            sys1(SYS_CONSOLE_PUT, c as u64);
        }
        shift -= 4;
    }
}
pub(crate) unsafe fn exit(code: u64) -> ! {
    sys1(SYS_EXIT, code);
    loop {}
}

pub(crate) static mut FAILED: usize = 0;
pub(crate) static mut CHECKS: usize = 0;

pub(crate) unsafe fn check(cond: bool, name: &str) {
    CHECKS += 1;
    if cond {
        put_str("KTEST PASS ");
        put_str(name);
        put_str("\n");
    } else {
        put_str("KTEST FAIL ");
        put_str(name);
        put_str("\n");
        FAILED += 1;
    }
}

/// Shared word between our threads (same address space).
pub(crate) static mut SHARED_WORD: u64 = 0;
pub(crate) static mut SHARED_BUF: [u64; 16] = [0; 16];
pub(crate) static mut RECV_BUF: [u64; 16] = [0; 16];
pub(crate) static mut CAP_SLOTS: [u64; 16] = [0; 16];
pub(crate) static mut REG_BUF: [u64; 64] = [0; 64];
pub(crate) static mut BATCH_SLOTS: [u64; 64] = [0; 64];

/// Unique-page allocation over the boot untyped (slot 2 root / slot 5 child).
/// `alloc_untyped` returns a child Untyped cap for a power-of-two-friendly
/// size-aligned range; `obj_create` retypes many objects from one cached arena
/// cap so 200+ objects do not burn a cap slot each.
pub(crate) static mut UT_NEXT_PAGE: u64 = 0; // pages consumed from the boot untyped base
pub(crate) const UT_SLOT_ROOT: u64 = 2;
pub(crate) const UT_SLOT_CHILD: u64 = 5;
pub(crate) unsafe fn boot_untyped_slot() -> u64 {
    if sys0(SYS_SELF) == 1 { UT_SLOT_ROOT } else { UT_SLOT_CHILD }
}
pub(crate) unsafe fn boot_untyped_range() -> (u64, u64) {
    let base = *((arch::STARTUP_VA + 16) as *const u64);
    let total = *((arch::STARTUP_VA + 24) as *const u64);
    (base, total)
}
/// Split an `pages`-page child Untyped out of the boot untyped, aligned to its
/// size (so 2 MiB Frames can be retyped from it when `pages == 512`).
pub(crate) unsafe fn alloc_untyped(pages: u64) -> u64 {
    if pages == 0 { return ERR_FAILED_LOOKUP; }
    let (base, total) = boot_untyped_range();
    let bytes = pages * FRAME_SIZE_4K;
    let mut abs = base + UT_NEXT_PAGE * FRAME_SIZE_4K;
    if pages.is_power_of_two() && bytes <= 0x40_0000 {
        abs = (abs + bytes - 1) & !(bytes - 1);
    }
    let off = abs - base;
    if off + bytes > total { return ERR_FAILED_LOOKUP; }
    let c = invoke2(inv(boot_untyped_slot(), UNTYPED_SPLIT), off, pages);
    if is_err(c) { return ERR_FAILED_LOOKUP; }
    UT_NEXT_PAGE = (off + bytes) / FRAME_SIZE_4K;
    c
}

/// Arena for obj_create: one 1024-page child Untyped, objects retyped inside.
pub(crate) static mut OBJ_ARENA: u64 = ERR_FAILED_LOOKUP;
pub(crate) static mut OBJ_ARENA_OFF: u64 = 0; // pages used inside the arena
pub(crate) static mut OBJ_ARENA_OWNER: u64 = 0; // tid that owns the arena cap slot

/// Create an object from untyped memory (seL4 Untyped_Retype) and then narrow
/// the retyped capability to the requested rights with CAP_MUTATE.
/// The destination slot is chosen deterministically from a per-thread cursor
/// (the kernel CNode accepts an explicit node_offset).
pub(crate) static mut OBJ_SLOT_NEXT: u64 = 70;
/// seL4 Untyped_Retype into the caller's CSpace at an explicit destination
/// slot (node_offset = dest). size_bits = log2 frame/object size (12 = 4K).
pub(crate) unsafe fn retype_at(ut: u64, off: u64, ty: u64, size_bits: u32, dest: u64, count: u64) -> u64 {
    let r = invoke5(inv(ut, UNTYPED_RETYPE), ty | ((size_bits as u64) << 32), u64::MAX, 0,
                   dest, count | (off << 32));
    if is_err(r) { r } else { dest }
}
/// seL4 Untyped_Retype with a kernel-chosen destination slot (node_offset =
/// u64::MAX). Returns the destination slot.
pub(crate) unsafe fn retype(ut: u64, off: u64, ty: u64, size_bits: u32, count: u64) -> u64 {
    // Reserve a free slot ourselves so the return value is deterministic.
    let mut dest = OBJ_SLOT_NEXT;
    while dest < 4000 {
        if is_err(invoke1(inv(SELF_CNODE, CNODE_GET), dest)) { break; }
        dest += 1;
    }
    if dest >= 4000 { return ERR_FAILED_LOOKUP; }
    let r = invoke5(inv(ut, UNTYPED_RETYPE), ty | ((size_bits as u64) << 32), u64::MAX, 0,
                   dest, count | (off << 32));
    if is_err(r) { return r; }
    OBJ_SLOT_NEXT = dest + count;
    dest
}

pub(crate) unsafe fn obj_create(ty: u64, rights: u64) -> u64 {
    let rt = match ty {
        OT_ENDPOINT => RT_ENDPOINT,
        OT_SHAREDPAGE => RT_SHAREDPAGE,
        OT_NOTIFICATION => RT_NOTIFICATION,
        OT_FRAME => RT_FRAME,
        OT_VSPACE => RT_VSPACE,
        OT_REPLY => RT_REPLY,
        OT_CNODE => RT_CNODE,
        OT_IRQHANDLER => RT_IRQHANDLER,
        _ => return ERR_FAILED_LOOKUP,
    };
    let me_tid = sys0(SYS_SELF);
    // Capability tables are per thread: an arena cap minted in one thread is
    // not in another thread's table, so each thread needs its own arena.
    if is_err(OBJ_ARENA) || OBJ_ARENA_OWNER != me_tid || OBJ_ARENA_OFF >= 512 {
        OBJ_ARENA = alloc_untyped(512);
        OBJ_ARENA_OWNER = me_tid;
        if is_err(OBJ_ARENA) { return ERR_FAILED_LOOKUP; }
        OBJ_ARENA_OFF = 0;
        OBJ_SLOT_NEXT = 70;
    }
    // Find a free destination slot in our own CSpace root CNode.
    let mut dest = OBJ_SLOT_NEXT;
    while dest < 4000 {
        if is_err(invoke1(inv(SELF_CNODE, CNODE_GET), dest)) { break; }
        dest += 1;
    }
    if dest >= 4000 { return ERR_FAILED_LOOKUP; }
    let untyped_off = OBJ_ARENA_OFF * FRAME_SIZE_4K;
    let ret = invoke5(inv(OBJ_ARENA, UNTYPED_RETYPE), rt | (12u64 << 32), u64::MAX, 0,
                      dest, 1 | (untyped_off << 32));
    if is_err(ret) { return ERR_FAILED_LOOKUP; }
    OBJ_ARENA_OFF += 1;
    OBJ_SLOT_NEXT = dest + 1;
    if rights != 0 && invoke2(inv(dest, CAP_MUTATE), rights, u64::MAX) != 0 {
        return ERR_FAILED_LOOKUP;
    }
    dest
}
pub(crate) unsafe fn cap_count() -> u64 { invoke0(inv(SELF_TCB, CAP_COUNT)) }
pub(crate) unsafe fn thread_state(tid: u64) -> u64 {
    invoke0(inv(tcb_slot(tid), TCB_TASK_STATE))
}
pub(crate) unsafe fn thread_park() { invoke0(inv(SELF_TCB, TCB_THREAD_PARK)); }
pub(crate) unsafe fn thread_unpark(tid: u64) -> u64 {
    invoke0(inv(tcb_slot(tid), TCB_THREAD_UNPARK))
}
/// Wait for a notification event with a bounded non-blocking poll loop.
pub(crate) unsafe fn wait_event(nslot: u64) -> bool {
    let mut tries = 0u64;
    loop {
        let b = sys1(SYS_NOTIFY_TRY, nslot);
        if b != 0 { return true; }
        sys0(SYS_YIELD);
        tries += 1;
        if tries > 500000 { return false; }
    }
}
pub(crate) unsafe fn wait_blocked(tid: u64) -> bool {
    let mut tries = 0u64;
    while thread_state(tid) != TASK_BLOCKED && tries < 5000 {
        sys0(SYS_YIELD);
        tries += 1;
    }
    thread_state(tid) == TASK_BLOCKED
}

/// Create a thread with its own stack from a static pool.
pub(crate) static mut STACK_POOL: [u8; 16 * 16384] = [0; 16 * 16384];
pub(crate) static mut STACK_NEXT: usize = 0;

pub(crate) unsafe fn new_thread(entry: u64) -> u64 {
    let idx = STACK_NEXT & 15;
    STACK_NEXT += 1;
    let base = (&raw mut STACK_POOL) as u64 + (idx as u64) * 16384;
    let top = base + 16384 - 16;
    let tid = invoke3(inv(SELF_TCB, TCB_THREAD_CREATE), entry, top, 0);
    if !is_err(tid) && tid != 0 {
        // Give the child a copy of the boot untyped capability (seL4: memory
        // authority is delegated explicitly, never ambient). It lands at slot 5.
        let _ = cap_copy_to(tid, BOOT_UNTYPED_SLOT, R_READ | R_WRITE | R_GRANT, 0, UT_SLOT_CHILD);
    }
    tid
}

pub(crate) const fn fnv1a(name: &[u8]) -> u64 {
    let mut h: u64 = 0x811c9dc5;
    let mut i = 0;
    while i < name.len() {
        h = ((h ^ (name[i] as u64)) & 0xffff_ffff).wrapping_mul(0x01000193) & 0xffff_ffff;
        i += 1;
    }
    h
}

// ---- thread entry points --------------------------------------------------

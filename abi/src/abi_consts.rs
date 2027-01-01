// seL4-compatible userspace/kernel ABI constants.
//
// Every constant here mirrors the upstream seL4 definitions:
//   * system call numbers      — libsel4/include/api/syscall.xml
//   * invocation labels        — libsel4/include/interfaces/*.xml (generated)
//   * error codes              — libsel4/include/sel4/errors.h
//   * MessageInfo / IPCBuffer  — libsel4/mode_include/64/sel4/shared_types.bf
//   * object types             — libsel4/include/sel4/objecttype.h + arch
//   * BootInfo / initial slots — libsel4/include/sel4/bootinfo_types.h
//   * kernel constants         — libsel4/*/sel4/*/constants.h

// ---- System call numbers (MCS API; negative as in seL4) --------------------
pub const SYS_CALL: i64 = -1;
pub const SYS_REPLY_RECV: i64 = -2;
pub const SYS_NBSEND_RECV: i64 = -3;
pub const SYS_NBSEND_WAIT: i64 = -4;
pub const SYS_SEND: i64 = -5;
pub const SYS_NBSEND: i64 = -6;
pub const SYS_RECV: i64 = -7;
pub const SYS_NB_RECV: i64 = -8;
pub const SYS_WAIT: i64 = -9;
pub const SYS_NB_WAIT: i64 = -10;
pub const SYS_YIELD: i64 = -11;
pub const SYS_DEBUG_PUT_CHAR: i64 = -12;
pub const SYS_DEBUG_DUMP_SCHEDULER: i64 = -13;
pub const SYS_DEBUG_HALT: i64 = -14;
pub const SYS_DEBUG_CAP_IDENTIFY: i64 = -15;
pub const SYS_DEBUG_SNAPSHOT: i64 = -16;
pub const SYS_DEBUG_NAME_THREAD: i64 = -17;
pub const SYS_DEBUG_SEND_IPI: i64 = -18;
pub const SYS_DEBUG_GET_THREAD_AFFINITY: i64 = -19;
pub const SYS_DEBUG_RUN: i64 = -20;
pub const SYS_BENCHMARK_FLUSH_CACHES: i64 = -21;
pub const SYS_BENCHMARK_RESET_LOG: i64 = -22;
pub const SYS_BENCHMARK_FINALIZE_LOG: i64 = -23;
pub const SYS_BENCHMARK_SET_LOG_BUFFER: i64 = -24;
pub const SYS_BENCHMARK_NULL_SYSCALL: i64 = -25;
pub const SYS_BENCHMARK_GET_THREAD_UTILISATION: i64 = -26;
pub const SYS_BENCHMARK_RESET_THREAD_UTILISATION: i64 = -27;
pub const SYS_BENCHMARK_DUMP_ALL_THREADS_UTILISATION: i64 = -28;
pub const SYS_BENCHMARK_RESET_ALL_THREADS_UTILISATION: i64 = -29;
pub const SYS_X86_DANGEROUS_WRMSR: i64 = -30;
pub const SYS_X86_DANGEROUS_RDMSR: i64 = -31;
pub const SYS_VM_ENTER: i64 = -32;
pub const SYS_SET_TLS_BASE: i64 = -33;

/// Range of the API syscalls (excludes debug/benchmark decorators): SYSCALL_MIN..SYSCALL_MAX.
pub const SYSCALL_MAX: i64 = -1;
pub const SYSCALL_MIN: i64 = -11;

// ---- Error codes (seL4_Error, libsel4/include/sel4/errors.h) ---------------
pub const SE_NO_ERROR: u64 = 0;
pub const SE_INVALID_ARGUMENT: u64 = 1;
pub const SE_INVALID_CAPABILITY: u64 = 2;
pub const SE_ILLEGAL_OPERATION: u64 = 3;
pub const SE_RANGE_ERROR: u64 = 4;
pub const SE_ALIGNMENT_ERROR: u64 = 5;
pub const SE_FAILED_LOOKUP: u64 = 6;
pub const SE_TRUNCATED_MESSAGE: u64 = 7;
pub const SE_DELETE_FIRST: u64 = 8;
pub const SE_REVOKE_FIRST: u64 = 9;
pub const SE_NOT_ENOUGH_MEMORY: u64 = 10;

/// Lookup failure codes (seL4_LookupFailureType).
pub const LUF_NO_FAILURE: u64 = 0;
pub const LUF_INVALID_ROOT: u64 = 1;
pub const LUF_MISSING_CAPABILITY: u64 = 2;
pub const LUF_DEPTH_MISMATCH: u64 = 3;
pub const LUF_GUARD_MISMATCH: u64 = 4;

// ---- MessageInfo (libsel4/mode_include/64/sel4/shared_types.bf) ------------
pub const MSG_LENGTH_BITS: u32 = 7;
pub const MSG_EXTRA_CAP_BITS: u32 = 2;
pub const MSG_MAX_LENGTH: usize = 120;
pub const MSG_MAX_EXTRA_CAPS: usize = 3;
pub const MSG_MAX_EXTRA_CAPS_WORDS: usize = 3;

#[inline]
pub const fn mi_new(label: u64, caps_unwrapped: u64, extra_caps: u64, length: u64) -> u64 {
    ((label & 0xf_ffff_ffff_ffff) << 12)
        | ((caps_unwrapped & 0x7) << 9)
        | ((extra_caps & 0x3) << 7)
        | (length & 0x7f)
}
#[inline]
pub const fn mi_label(mi: u64) -> u64 { (mi >> 12) & 0xf_ffff_ffff_ffff }
#[inline]
pub const fn mi_caps_unwrapped(mi: u64) -> u64 { (mi >> 9) & 0x7 }
#[inline]
pub const fn mi_extra_caps(mi: u64) -> u64 { (mi >> 7) & 0x3 }
#[inline]
pub const fn mi_length(mi: u64) -> u64 { mi & 0x7f }
#[inline]
pub const fn mi_set_length(mi: u64, len: u64) -> u64 { (mi & !0x7f) | (len & 0x7f) }
#[inline]
pub const fn mi_set_extra_caps(mi: u64, n: u64) -> u64 { (mi & !(0x3 << 7)) | ((n & 0x3) << 7) }
#[inline]
pub const fn mi_set_caps_unwrapped(mi: u64, n: u64) -> u64 { (mi & !(0x7 << 9)) | ((n & 0x7) << 9) }
/// seL4 messageInfoFromWord: clamp the length to seL4_MsgMaxLength.
#[inline]
pub const fn mi_from_word(w: u64) -> u64 {
    if mi_length(w) > MSG_MAX_LENGTH as u64 { mi_set_length(w, MSG_MAX_LENGTH as u64) } else { w }
}

// ---- Cap rights (seL4_CapRights, 4 bits) -----------------------------------
pub const CAP_RIGHT_WRITE: u64 = 1 << 0;
pub const CAP_RIGHT_READ: u64 = 1 << 1;
pub const CAP_RIGHT_GRANT: u64 = 1 << 2;
pub const CAP_RIGHT_GRANT_REPLY: u64 = 1 << 3;

// ---- IPC buffer layout (seL4_IPCBuffer) ------------------------------------
// tag | msg[120] | userData | caps_or_badges[3] | receiveCNode | receiveIndex | receiveDepth
pub const IPC_BUF_WORDS: usize = 128; // 2^seL4_IPCBufferSizeBits (1024 B / 8)
pub const IPC_BUF_SIZE_BITS: u32 = 10; // 1024 bytes on x86_64/aarch64/riscv64
pub const IPC_BUF_BYTES: usize = 1 << IPC_BUF_SIZE_BITS;
pub const IPC_W_TAG: usize = 0;
pub const IPC_W_MSG: usize = 1; // msg[0..120]
pub const IPC_W_USER_DATA: usize = 1 + MSG_MAX_LENGTH; // 121
pub const IPC_W_CAPS: usize = 1 + MSG_MAX_LENGTH + 1; // 122, caps_or_badges[0..3]
pub const IPC_W_RECEIVE_CNODE: usize = 1 + MSG_MAX_LENGTH + 1 + MSG_MAX_EXTRA_CAPS; // 125
pub const IPC_W_RECEIVE_INDEX: usize = IPC_W_RECEIVE_CNODE + 1; // 126
pub const IPC_W_RECEIVE_DEPTH: usize = IPC_W_RECEIVE_CNODE + 2; // 127

// ---- Object types (seL4_ObjectType / arch types) --------------------------
pub const OT_UNTYPED: u64 = 0;
pub const OT_TCB: u64 = 1;
pub const OT_ENDPOINT: u64 = 2;
pub const OT_NOTIFICATION: u64 = 3;
pub const OT_CAP_TABLE: u64 = 4;
pub const OT_SCHED_CONTEXT: u64 = 5;
pub const OT_REPLY: u64 = 6;
pub const OT_NON_ARCH_COUNT: u64 = 7;

// x86_64: PDPT, PML4, HugePage, 4K, LargePage, PageTable, PageDirectory,
// IOPageTable, VCPU, EPTPML4, EPTPDPT, EPTPD, EPTPT
#[cfg(target_arch = "x86_64")]
pub const OT_X86_PDPT: u64 = OT_NON_ARCH_COUNT;
#[cfg(target_arch = "x86_64")]
pub const OT_X64_PML4: u64 = OT_NON_ARCH_COUNT + 1;
#[cfg(target_arch = "x86_64")]
pub const OT_X64_HUGE_PAGE: u64 = OT_NON_ARCH_COUNT + 2;
#[cfg(target_arch = "x86_64")]
pub const OT_X86_4K: u64 = OT_NON_ARCH_COUNT + 3;
#[cfg(target_arch = "x86_64")]
pub const OT_X86_LARGE_PAGE: u64 = OT_NON_ARCH_COUNT + 4;
#[cfg(target_arch = "x86_64")]
pub const OT_X86_PAGE_TABLE: u64 = OT_NON_ARCH_COUNT + 5;
#[cfg(target_arch = "x86_64")]
pub const OT_X86_PAGE_DIRECTORY: u64 = OT_NON_ARCH_COUNT + 6;
#[cfg(target_arch = "x86_64")]
pub const OT_X86_IO_PAGE_TABLE: u64 = OT_NON_ARCH_COUNT + 7;
#[cfg(target_arch = "x86_64")]
pub const OT_X86_VCPU: u64 = OT_NON_ARCH_COUNT + 8;
#[cfg(target_arch = "x86_64")]
pub const OT_X86_EPT_PML4: u64 = OT_NON_ARCH_COUNT + 9;
#[cfg(target_arch = "x86_64")]
pub const OT_X86_EPT_PDPT: u64 = OT_NON_ARCH_COUNT + 10;
#[cfg(target_arch = "x86_64")]
pub const OT_X86_EPT_PD: u64 = OT_NON_ARCH_COUNT + 11;
#[cfg(target_arch = "x86_64")]
pub const OT_X86_EPT_PT: u64 = OT_NON_ARCH_COUNT + 12;
#[cfg(target_arch = "x86_64")]
pub const OT_OBJECT_TYPE_COUNT: u64 = OT_NON_ARCH_COUNT + 13;

// aarch64: HugePage, VSpace, SmallPage, LargePage, PageTable, VCPU
#[cfg(target_arch = "aarch64")]
pub const OT_ARM_HUGE_PAGE: u64 = OT_NON_ARCH_COUNT;
#[cfg(target_arch = "aarch64")]
pub const OT_ARM_VSPACE: u64 = OT_NON_ARCH_COUNT + 1;
#[cfg(target_arch = "aarch64")]
pub const OT_ARM_SMALL_PAGE: u64 = OT_NON_ARCH_COUNT + 2;
#[cfg(target_arch = "aarch64")]
pub const OT_ARM_LARGE_PAGE: u64 = OT_NON_ARCH_COUNT + 3;
#[cfg(target_arch = "aarch64")]
pub const OT_ARM_PAGE_TABLE: u64 = OT_NON_ARCH_COUNT + 4;
#[cfg(target_arch = "aarch64")]
pub const OT_ARM_VCPU: u64 = OT_NON_ARCH_COUNT + 5;
/// easyos aarch64 extension: stage-2 root object (the aarch64 analogue of the
/// x86 EPT PML4). seL4 aarch64 uses the VSpace object itself (stage-2 page
/// table format) as the stage-2 root; easyos keeps stage-1 VSpaces for user
/// tasks and a separate stage-2 object for guests, so non-VCPU tasks are
/// unaffected.
#[cfg(target_arch = "aarch64")]
pub const OT_ARM_STAGE2: u64 = OT_NON_ARCH_COUNT + 6;
#[cfg(target_arch = "aarch64")]
pub const OT_OBJECT_TYPE_COUNT: u64 = OT_NON_ARCH_COUNT + 7;

// riscv64: GigaPage, 4K, MegaPage, PageTable
#[cfg(target_arch = "riscv64")]
pub const OT_RISCV_GIGA_PAGE: u64 = OT_NON_ARCH_COUNT;
#[cfg(target_arch = "riscv64")]
pub const OT_RISCV_4K_PAGE: u64 = OT_NON_ARCH_COUNT + 1;
#[cfg(target_arch = "riscv64")]
pub const OT_RISCV_MEGA_PAGE: u64 = OT_NON_ARCH_COUNT + 2;
#[cfg(target_arch = "riscv64")]
pub const OT_RISCV_PAGE_TABLE: u64 = OT_NON_ARCH_COUNT + 3;
#[cfg(target_arch = "riscv64")]
pub const OT_OBJECT_TYPE_COUNT: u64 = OT_NON_ARCH_COUNT + 4;

// ---- Object sizes (seL4 constants.h) ---------------------------------------
pub const SLOT_BITS: u32 = 5;
pub const PAGE_BITS: u32 = 12;
pub const LARGE_PAGE_BITS: u32 = 21;
pub const HUGE_PAGE_BITS: u32 = 30;
pub const ENDPOINT_BITS: u32 = 4;
pub const NOTIFICATION_BITS: u32 = 6;
pub const REPLY_BITS: u32 = 5;
pub const PAGE_TABLE_BITS: u32 = 12;
pub const VSPACE_BITS: u32 = 12;
pub const MIN_SCHED_CONTEXT_BITS: u32 = 7;
pub const MIN_UNTYPED_BITS: u32 = 4;
pub const ASID_POOL_BITS: u32 = 12;
pub const ASID_POOL_INDEX_BITS: u32 = 9;
pub const NUM_ASID_POOLS_BITS: u32 = 3;
#[cfg(target_arch = "x86_64")]
pub const TCB_BITS: u32 = 12;
#[cfg(target_arch = "aarch64")]
pub const TCB_BITS: u32 = 11;
#[cfg(target_arch = "riscv64")]
pub const TCB_BITS: u32 = 11;
#[cfg(target_arch = "x86_64")]
pub const MAX_UNTYPED_BITS: u32 = 47;
#[cfg(target_arch = "aarch64")]
pub const MAX_UNTYPED_BITS: u32 = 47;
#[cfg(target_arch = "riscv64")]
pub const MAX_UNTYPED_BITS: u32 = 38;
pub const IPCBUF_SIZE_BITS: u32 = IPC_BUF_SIZE_BITS;
pub const NUM_PRIORITIES: u32 = 256;
pub const MAX_PRIO: u8 = 255;
pub const NUM_DOMAINS: u32 = 16; // seL4 CONFIG_NUM_DOMAINS (configurable; 16 keeps multi-domain tests)
pub const NUM_DOMAIN_SCHEDULES: usize = 16; // seL4 CONFIG_NUM_DOMAIN_SCHEDULES
/// DomainScheduleConfigure entry packing (seL4 object/domain.h): domain in the
/// top 8 bits, duration in the low 56 bits.
pub const DSCHED_DOMAIN_SHIFT: u32 = 56;
pub const DSCHED_MAX_DURATION: u64 = u64::MAX >> 8;
pub const MAX_NUM_BOOTINFO_UNTYPED_CAPS: usize = 230;
pub const ROOT_CNODE_SIZE_BITS: u32 = 12; // 4096 slots
pub const RETYPE_FAN_OUT_LIMIT: u64 = 256;

// ---- BootInfo initial CSpace slots (seL4_RootCNodeCapSlots) ----------------
pub const CAP_NULL: usize = 0;
pub const CAP_INIT_THREAD_TCB: usize = 1;
pub const CAP_INIT_THREAD_CNODE: usize = 2;
pub const CAP_INIT_THREAD_VSPACE: usize = 3;
pub const CAP_IRQ_CONTROL: usize = 4;
pub const CAP_ASID_CONTROL: usize = 5;
pub const CAP_INIT_THREAD_ASID_POOL: usize = 6;
pub const CAP_IO_PORT_CONTROL: usize = 7;
pub const CAP_IO_SPACE: usize = 8;
pub const CAP_BOOTINFO_FRAME: usize = 9;
pub const CAP_INIT_THREAD_IPCBUFFER: usize = 10;
pub const CAP_DOMAIN: usize = 11;
pub const CAP_SMMU_SID_CONTROL: usize = 12;
pub const CAP_SMMU_CB_CONTROL: usize = 13;
pub const CAP_INIT_THREAD_SC: usize = 14;
pub const CAP_SMC: usize = 15;
pub const NUM_INITIAL_CAPS: usize = 16;

// ---- BootInfo structure layout (u64 words on 64-bit) ----------------------
// seL4_BootInfo (libsel4/include/sel4/bootinfo_types.h):
//   extraLen, nodeID, numNodes, numIOPTLevels, ipcBuffer,
//   empty{start,end}, sharedFrames{start,end}, userImageFrames{start,end},
//   userImagePaging{start,end}, ioSpaceCaps{start,end}, extraBIPages{start,end},
//   initThreadCNodeSizeBits, initThreadDomain,
//   schedcontrol{start,end}, untyped{start,end},
//   untypedList[50] each {paddr, sizeBits|isDevice<<8, padding}
pub const BI_EXTRA_LEN: usize = 0;
pub const BI_NODE_ID: usize = 1;
pub const BI_NUM_NODES: usize = 2;
pub const BI_NUM_IOPT_LEVELS: usize = 3;
pub const BI_IPC_BUFFER: usize = 4;
pub const BI_EMPTY: usize = 5; // start, end
pub const BI_SHARED_FRAMES: usize = 7;
pub const BI_USER_IMAGE_FRAMES: usize = 9;
pub const BI_USER_IMAGE_PAGING: usize = 11;
pub const BI_IO_SPACE_CAPS: usize = 13;
pub const BI_EXTRA_BI_PAGES: usize = 15;
pub const BI_INIT_THREAD_CNODE_SIZE_BITS: usize = 17;
pub const BI_INIT_THREAD_DOMAIN: usize = 18;
pub const BI_SCHEDCONTROL: usize = 19;
pub const BI_UNTYPED: usize = 21;
pub const BI_UNTYPED_LIST: usize = 23; // 50 entries * 2 words
/// seL4: `untypedList` is the LAST field of seL4_BootInfo. Extra root-task
/// information travels in extra BootInfo pages referenced by `extraLen` and
/// `extraBIPages`: chunks start at `bootinfo + 4096`, each with a header
/// `{ id, len }` (seL4_BootInfoHeader), exactly as in seL4.
pub const BI_WORDS: usize = BI_UNTYPED_LIST + MAX_NUM_BOOTINFO_UNTYPED_CAPS * 2;
/// seL4 `vm_attributes` word bits (low 3 bits, architecture specific):
///   x86_64:  x86PWTBit=bit0, x86PCDBit=bit1, x86PATBit=bit2; user PTEs have
///            no execute-never attribute (xd=0).
///   aarch64: armPageCacheable=bit0, armParityEnabled=bit1, armExecuteNever=bit2
///            (Default = 0x3).
///   riscv64: riscvExecuteNever=bit0.
#[cfg(target_arch = "x86_64")]
pub mod vm_attr {
    pub const X86_PWT: u64 = 1 << 0;
    pub const X86_PCD: u64 = 1 << 1;
    pub const X86_PAT: u64 = 1 << 2;
    pub const EXECUTE_NEVER: u64 = 0;
}
#[cfg(target_arch = "aarch64")]
pub mod vm_attr {
    pub const CACHEABLE: u64 = 1 << 0;
    pub const PARITY: u64 = 1 << 1;
    pub const EXECUTE_NEVER: u64 = 1 << 2;
    pub const DEFAULT: u64 = CACHEABLE | PARITY;
}
#[cfg(target_arch = "riscv64")]
pub mod vm_attr {
    pub const EXECUTE_NEVER: u64 = 1 << 0;
}
#[allow(unused_imports)]
pub use vm_attr::EXECUTE_NEVER as VM_ATTR_EXECUTE_NEVER;
pub const BI_EXTRA_OFFSET: usize = 4096;
pub const BOOTINFO_HEADER_BYTES: usize = 16;

// ---- Build configuration mirrored from seL4 config.cmake ------------------
// This kernel enables CONFIG_VTX and CONFIG_IOMMU (the VTX/IOMMU invocation
// labels and object types below are numbered as with both options on, and
// CONFIG_X86_64_VTX_64BIT_GUESTS for the MSR virtualization invocations).
pub const CONFIG_VTX: bool = true;
pub const CONFIG_IOMMU: bool = true;
pub const CONFIG_X86_64_VTX_64BIT_GUESTS: bool = true;
// CONFIG_ALLOW_SMC_CALLS is false in the reference configuration: the aarch64
// ARMSMCCall invocation label (43) exists in the numbering, but there is no
// SMC capability object; invoking it returns IllegalOperation (as seL4 does
// when the option is disabled and the label is unknown).
pub const CONFIG_ALLOW_SMC_CALLS: bool = false;

// ---- Invocation labels (generated from seL4 XML; MCS, SMP, VTX, IOMMU) -----
include!("abi_invocation.rs");

// ---- Debug / fault message layouts -----------------------------------------
// seL4_FaultType tag values (MCS): Null=0, CapFault=1, UnknownSyscall=2,
// UserException=3, Timeout=5, VMFault=6.
pub const FAULT_NULL: u64 = 0;
pub const FAULT_CAP: u64 = 1;
pub const FAULT_UNKNOWN_SYSCALL: u64 = 2;
pub const FAULT_USER_EXCEPTION: u64 = 3;
pub const FAULT_TIMEOUT: u64 = 5;
pub const FAULT_VM: u64 = 6;
// aarch64 hypervisor fault types (seL4 arch/arm shared_types.bf).
pub const FAULT_VGIC_MAINTENANCE: u64 = 7;
pub const FAULT_VCPU_FAULT: u64 = 8;
pub const FAULT_VPPI_EVENT: u64 = 9;
// MR indices for the aarch64 VCPU faults.
pub const VGICMAINT_IDX: usize = 0;
pub const VCPUFAULT_HSR: usize = 0;
pub const VPPIEVENT_IRQ: usize = 0;

// seL4_TCBFlag bits (libsel4/include/sel4/constants.h)
pub const TCB_FLAG_FPU_DISABLED: u64 = 0x1;
pub const TCB_FLAG_MASK: u64 = TCB_FLAG_FPU_DISABLED;

// ---- easyos extension ABI (not part of seL4; see src/extension/) ----------
// All of these are compiled out under `--cfg easyos_strict_sel4`; downstream
// lators (unixulator, darwulator, andrulator) use these constants/wrappers
// instead of hard-coding the extension numbers.
/// easyos extension TCB flag (TCB_SetFlags): every `syscall` instruction of
/// the thread is delivered to its fault endpoint as a seL4 UnknownSyscall
/// fault carrying the full register context (regs::SYSCALL_MSG_CTX), instead
/// of being dispatched as a seL4 syscall. Outside seL4's TCB_FLAG_MASK.
pub const TCB_FLAG_SYSCALL_DELEGATE: u64 = 1 << 16;
/// easyos extension syscall (outside seL4's -1..-33 space): arm a one-shot
/// timer on the Notification cap in the cap register after MR0 microseconds
/// (0 cancels); the timer signals the notification with the cap's badge.
pub const SYS_EXT_NTFN_TIMEOUT: i64 = -1000;
/// Maximum simultaneously armed notification timers (kernel table cap).
pub const MAX_EXT_TIMERS: usize = 256;

// MCS scheduling-context limits (seL4 include/kernel/sporadic.h).
/// Minimum budget in timer ticks (2 * WCET); one tick is the granularity here.
pub const MIN_BUDGET_TICKS: u64 = 1;
/// Maximum period in microseconds (seL4 MAX_PERIOD_US default).
pub const MAX_PERIOD_US: u64 = 1u64 << 40;

// seL4_SchedContextFlag bits
pub const SCHEDCONTEXT_NO_FLAG: u64 = 0x0;
pub const SCHEDCONTEXT_SPORADIC: u64 = 0x1;

// seL4_CapFault_Msg word indices
pub const CAPFAULT_IP: usize = 0;
pub const CAPFAULT_ADDR: usize = 1;
pub const CAPFAULT_IN_RECV_PHASE: usize = 2;
pub const CAPFAULT_LOOKUP_FAILURE_TYPE: usize = 3;
pub const CAPFAULT_BITS_LEFT: usize = 4;
pub const CAPFAULT_DEPTH_MISMATCH_BITS_FOUND: usize = 5;
pub const CAPFAULT_GUARD_MISMATCH_GUARD_FOUND: usize = 5;
pub const CAPFAULT_GUARD_MISMATCH_BITS_FOUND: usize = 6;

// seL4_VMFault_Msg word indices
pub const VMFAULT_IP: usize = 0;
pub const VMFAULT_ADDR: usize = 1;
pub const VMFAULT_PREFETCH_FAULT: usize = 2;
pub const VMFAULT_FSR: usize = 3;

// seL4_UserException_Msg
pub const USEREXCEPTION_FAULTIP: usize = 0;
pub const USEREXCEPTION_SP: usize = 1;
pub const USEREXCEPTION_FLAGS: usize = 2;
pub const USEREXCEPTION_NUMBER: usize = 3;
pub const USEREXCEPTION_CODE: usize = 4;

// seL4_Timeout_Msg
pub const TIMEOUT_DATA: usize = 0;
pub const TIMEOUT_CONSUMED: usize = 1;

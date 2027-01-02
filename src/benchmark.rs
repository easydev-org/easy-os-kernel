//! seL4 `CONFIG_BENCHMARK_TRACK_KERNEL_ENTRIES` kernel-entry tracking.
//!
//! Mirrors upstream seL4 (include/benchmark/benchmark_track.h,
//! src/benchmark/benchmark_track.c, include/kernel/traps.h):
//!
//!   * `ksKernelEntry` is the `kernel_entry_t` word of the current kernel
//!     entry (path, and for a syscall: syscall_no / cap_type / is_fastpath /
//!     invocation_tag — see libsel4/include/sel4/benchmark_track_types.h);
//!   * `ksEnter` is the timestamp at kernel entry (`c_entry_hook`);
//!   * `c_exit_hook` appends `{ start_time, duration, entry }` to the user log
//!     buffer when one is installed;
//!   * SysBenchmarkSetLogBuffer maps the user's 2 MiB Frame as the log buffer,
//!     SysBenchmarkResetLog clears the index, SysBenchmarkFinalizeLog returns
//!     the final index in the cap register (seL4 src/benchmark/benchmark.c).
//!
//! This is a seL4 feature (not an easyos extension): the syscall numbers and
//! the record layout follow seL4 exactly.
#![allow(dead_code)]

/// `kernel_entry_t` path values (seL4 libsel4 benchmark_track_types.h).
pub const ENTRY_UNKNOWN: u64 = 0;
pub const ENTRY_INTERRUPT: u64 = 1;
pub const ENTRY_UNKNOWN_SYSCALL: u64 = 2;
pub const ENTRY_USER_LEVEL_FAULT: u64 = 3;
pub const ENTRY_DEBUG_FAULT: u64 = 4;
pub const ENTRY_VM_FAULT: u64 = 5;
pub const ENTRY_SYSCALL: u64 = 6;
#[cfg(target_arch = "aarch64")]
pub const ENTRY_VCPU_FAULT: u64 = 7;
#[cfg(target_arch = "x86_64")]
pub const ENTRY_VM_EXIT: u64 = 7;

/// seL4 `seL4_LogBufferSize` = 1 << seL4_LargePageBits = 2 MiB, and the
/// record is `benchmark_track_kernel_entry_t` = 16 bytes
/// (`uint64_t start_time; uint32_t duration; kernel_entry_t entry`).
pub const LOG_BUFFER_BYTES: u64 = 1 << crate::abi::LARGE_PAGE_BITS;
pub const LOG_ENTRY_BYTES: u64 = 16;
pub const MAX_LOG_SIZE: u64 = LOG_BUFFER_BYTES / LOG_ENTRY_BYTES;

static mut KS_KERNEL_ENTRY: u64 = 0;
static mut KS_ENTER: u64 = 0;
static mut KS_USER_LOG_BUFFER: u64 = 0; // physical address of the 2 MiB log frame
static mut KS_LOG_INDEX: u64 = 0;
static mut KS_LOG_INDEX_FINALIZED: u64 = 0;

/// seL4 `ksKernelEntry`: current entry word (bit layout below).
#[inline(always)]
pub fn kernel_entry() -> u64 { unsafe { KS_KERNEL_ENTRY } }
#[inline(always)]
pub fn set_kernel_entry(v: u64) { unsafe { KS_KERNEL_ENTRY = v; } }

/// Build a `kernel_entry_t` syscall word: path(3) | syscall_no(4) << 3 |
/// cap_type(5) << 7 | is_fastpath(1) << 12 | invocation_tag(19) << 13.
#[inline]
pub fn syscall_entry_word(syscall_no: u64, cap_type: u64, is_fastpath: bool, invocation_tag: u64) -> u64 {
    (ENTRY_SYSCALL & 0x7)
        | ((syscall_no & 0xf) << 3)
        | ((cap_type & 0x1f) << 7)
        | ((is_fastpath as u64) << 12)
        | ((invocation_tag & 0x7ffff) << 13)
}

/// seL4 `c_entry_hook`: record the kernel entry timestamp.
#[inline(always)]
pub fn entry_hook() {
    unsafe { KS_ENTER = crate::arch::counter(); }
}

/// seL4 `c_exit_hook` (CONFIG_BENCHMARK_TRACK_KERNEL_ENTRIES):
/// `benchmark_track_exit` appends `{start_time, duration, entry}` to the log.
/// The log buffer is reached through the physical direct map (seL4 maps it at
/// KS_LOG_PPTR in the kernel window; we write via ptrFromPAddr).
#[inline(always)]
pub fn exit_hook() {
    unsafe {
        let buf = KS_USER_LOG_BUFFER;
        if buf == 0 { return; }
        let idx = KS_LOG_INDEX;
        if idx >= MAX_LOG_SIZE { return; }
        let exit = crate::arch::counter();
        let duration = exit.wrapping_sub(KS_ENTER) as u32;
        let rec = crate::arch::pa_to_va(buf) + idx * LOG_ENTRY_BYTES;
        core::ptr::write_volatile(rec as *mut u64, KS_ENTER);
        core::ptr::write_volatile((rec + 8) as *mut u32, duration);
        core::ptr::write_volatile((rec + 12) as *mut u32, (KS_KERNEL_ENTRY & 0xffff_ffff) as u32);
        KS_LOG_INDEX = idx + 1;
    }
}

/// seL4 `handle_SysBenchmarkSetLogBuffer` / `benchmark_arch_map_logBuffer`:
/// validate the Frame cap (must be a Large frame, seL4 X86_LargePage /
/// ARMLargePage / RISCV_Mega_Page == 2 MiB) and install its physical address
/// as the log buffer. Returns true on success.
pub fn set_log_buffer(cap: &crate::cap::Cap) -> bool {
    if cap.cap_type() != crate::cap::captype::FRAME { return false; }
    // seL4 requires a LargePage (2 MiB) frame and rejects device frames.
    if cap.frame_size() != 1 || cap.frame_is_device() { return false; }
    let pa = crate::arch::va_to_pa(cap.frame_base());
    if pa == 0 || pa & (LOG_BUFFER_BYTES - 1) != 0 { return false; }
    unsafe { KS_USER_LOG_BUFFER = pa; }
    true
}

/// seL4 `handle_SysBenchmarkResetLog`: reset the log index.
pub fn reset_log() {
    unsafe { KS_LOG_INDEX = 0; }
}

/// seL4 `handle_SysBenchmarkFinalizeLog`: return the finalized index.
pub fn finalize_log() -> u64 {
    unsafe { KS_LOG_INDEX_FINALIZED = KS_LOG_INDEX; KS_LOG_INDEX_FINALIZED }
}

pub fn log_index() -> u64 { unsafe { KS_LOG_INDEX } }
pub fn has_log_buffer() -> bool { unsafe { KS_USER_LOG_BUFFER != 0 } }

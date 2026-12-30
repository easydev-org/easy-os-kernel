//! Physical frame allocator (bitmap over all RAM, 4 KiB frames).
//!
//! The bitmap is DYNAMIC: sized at boot to cover the actual physical RAM extent
//! (rounded up to a page), and stored in a reserved area carved from the first
//! RAM region just above the kernel image. There is no compile-time 4 GiB ceiling
//! — the allocator manages however much RAM the host provides (bounded only by
//! the host's real memory and the kernel's identity-mapped VA space).
#![allow(dead_code)]

use crate::serial;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use crate::sync::SyncCell;

pub const FRAME_SIZE: usize = 4096;

struct Bitmap {
    /// Pointer to the byte bitmap (one bit per frame; bit=1 => in use). Points at
    /// a reserved area above the kernel image, `bitmap_bytes` long.
    bits: *mut u8,
    /// Number of frames the bitmap can describe (== number of bits).
    cap_frames: usize,
    total: usize,   // frames ever marked free at least once
    free: usize,    // currently free frames
}

/// Highest managed physical address (exclusive). The identity map must cover this.
/// Written once in `init`; read-only afterwards.
static RAM_TOP: AtomicU64 = AtomicU64::new(0);

/// Boot memory map: the RAM ranges reported by the bootloader (e820 / PVH
/// memmap / DTB memory nodes). Used by the boot allocator to exclude RAM from
/// device untyped carving (seL4 `create_untypeds` iterates the real memory map).
pub const MAX_RAM_RANGES: usize = 16;
static RAM_RANGES: SyncCell<[(u64, u64); MAX_RAM_RANGES]> = SyncCell::new([(0, 0); MAX_RAM_RANGES]);
static RAM_RANGE_N: SyncCell<usize> = SyncCell::new(0);

pub fn ram_top() -> u64 { RAM_TOP.load(Ordering::Relaxed) }

/// Fill `out` with the recorded RAM `(base, size)` ranges; returns the count.
pub fn ram_ranges(out: &mut [(u64, u64); MAX_RAM_RANGES]) -> usize {
    let n = unsafe { *RAM_RANGE_N.get() };
    let r = unsafe { &*RAM_RANGES.get() };
    for i in 0..n.min(out.len()) { out[i] = r[i]; }
    n
}

/// True when `[base, base+size)` overlaps any RAM range.
pub fn overlaps_ram(base: u64, size: u64) -> bool {
    let n = unsafe { *RAM_RANGE_N.get() };
    let r = unsafe { &*RAM_RANGES.get() };
    let end = base.saturating_add(size);
    for i in 0..n {
        let (rb, rs) = r[i];
        let re = rb.saturating_add(rs);
        if base < re && rb < end { return true; }
    }
    false
}

/// PMM bitmap: all access is serialized by `LOCK` (or before SMP starts).
static BITMAP: SyncCell<Bitmap> = SyncCell::new(Bitmap { bits: core::ptr::null_mut(), cap_frames: 0, total: 0, free: 0 });

/// Rotating allocation cursor: the frame index to start the next alloc_frame scan
/// from. Without it, alloc_frame scanned from frame 0 on every call, so allocating N
/// frames (e.g. init's 1 GiB guest region = 262144 frames) was O(N*cap_frames) — a
/// multi-billion-bit-test hang under TCG. Starting each scan where the last ended
/// makes a bulk allocation O(cap_frames) total.
/// Protected by `LOCK`.
static ALLOC_CURSOR: SyncCell<usize> = SyncCell::new(0);

static LOCK: AtomicBool = AtomicBool::new(false);

fn lock() {
    while LOCK.compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed).is_err() {
        core::hint::spin_loop();
    }
}
fn unlock() {
    LOCK.store(false, Ordering::Release);
}

// ---- kernel static pool for internal metadata ----
//
// A small pool of free frames reserved at boot for the kernel's own metadata
// (TCB structs, kernel stacks, page-table tables). Allocating these from a
// contiguous static pool makes kernel metadata allocation independent of PMM
// fragmentation and keeps a fixed reserve for the kernel (the seL4 static-pool
// analogue). When the pool is exhausted the caller falls back to the general
// PMM allocator, so capacity is not reduced.

const KPOOL_FRAMES: usize = 1024; // 4 MiB of internal metadata frames
/// KPOOL state: protected by `LOCK` (kpool_index's base/end are written once
/// in init_kernel_pool before the pool is used, then read-only).
static KPOOL: SyncCell<[u64; KPOOL_FRAMES]> = SyncCell::new([0; KPOOL_FRAMES]);
static KPOOL_N: SyncCell<usize> = SyncCell::new(0);
static KPOOL_BASE: AtomicU64 = AtomicU64::new(0);
static KPOOL_END: AtomicU64 = AtomicU64::new(0);
/// 1 = frame is currently allocated out of the pool (set on alloc, cleared on
/// free). Makes return-to-pool idempotent: a double free cannot enqueue the
/// same frame twice and hand it to two owners.
/// Protected by `LOCK`.
static KPOOL_USED: SyncCell<[bool; KPOOL_FRAMES]> = SyncCell::new([false; KPOOL_FRAMES]);

#[inline]
fn kpool_index(addr: u64) -> Option<usize> {
    let b = KPOOL_BASE.load(Ordering::Relaxed);
    let e = KPOOL_END.load(Ordering::Relaxed);
    if b == 0 || addr < b || addr >= e { return None; }
    let i = ((addr - b) / FRAME_SIZE as u64) as usize;
    if i < KPOOL_FRAMES { Some(i) } else { None }
}

/// Reserve `frames` contiguous frames at boot as the kernel metadata pool.
/// Called once after pmm::init (before any user memory is handed out).
pub fn init_kernel_pool(frames: usize) {
    let n = frames.min(KPOOL_FRAMES);
    if n == 0 { return; }
    if let Some(base) = alloc_contiguous(n) {
        KPOOL_BASE.store(base, Ordering::Relaxed);
        KPOOL_END.store(base + (n as u64) * FRAME_SIZE as u64, Ordering::Relaxed);
        unsafe {
            *KPOOL_N.get() = n;
            let pool = &mut *KPOOL.get();
            for i in 0..n {
                pool[i] = base + (i as u64) * FRAME_SIZE as u64;
            }
        }
    }
}

/// Allocate one frame from the kernel metadata pool (LIFO), or None when empty.
pub fn alloc_meta_frame() -> Option<u64> {
    lock();
    let r = unsafe {
        let n = *KPOOL_N.get();
        if n == 0 {
            None
        } else {
            *KPOOL_N.get() = n - 1;
            let a = (*KPOOL.get())[n - 1];
            if let Some(i) = kpool_index(a) { (*KPOOL_USED.get())[i] = true; }
            Some(a)
        }
    };
    unlock();
    r
}

/// Free a frame that was allocated as kernel metadata: return it to the pool
/// when it is one of the pool's frames (so pool capacity is recycled), else
/// return it to the PMM. Frames still sitting in the pool are ignored (they
/// are never handed out twice).
pub fn free_meta_or_frame(addr: u64) {
    // Only frames that were actually allocated out of the pool may be returned
    // to it (the KPOOL_USED bit is set on allocation and cleared on return, so
    // a double free is ignored instead of enqueuing the frame twice).
    if let Some(i) = kpool_index(addr) {
        lock();
        let mut returned = false;
        unsafe {
            let n = *KPOOL_N.get();
            if (*KPOOL_USED.get())[i] && n < KPOOL_FRAMES {
                (*KPOOL_USED.get())[i] = false;
                (*KPOOL.get())[n] = addr;
                *KPOOL_N.get() = n + 1;
                returned = true;
            }
        }
        unlock();
        if returned { return; }
    }
    free_frame(addr);
}

/// Allocate `n` contiguous frames, preferring the kernel metadata pool when a
/// contiguous run is available there, else the general PMM allocator.
pub fn alloc_meta_contiguous(n: usize) -> Option<u64> {
    if n == 0 { return None; }
    if n == 1 { return alloc_meta_frame().or_else(alloc_frame); }
    // Scan the pool for a contiguous run of `n` frames.
    lock();
    let mut found = None;
    unsafe {
        let mut run = 0usize;
        let mut start = 0usize;
        let mut prev = 0u64;
        let pool = &mut *KPOOL.get();
        let used = &mut *KPOOL_USED.get();
        let len = *KPOOL_N.get();
        for i in 0..len {
            let a = pool[i];
            if run > 0 && a == prev + FRAME_SIZE as u64 {
                run += 1;
            } else {
                run = 1;
                start = i;
            }
            prev = a;
            if run == n {
                let base = pool[start];
                for k in 0..n {
                    if let Some(ki) = kpool_index(pool[start + k]) { used[ki] = true; }
                }
                // Remove the n entries [start, start+n) by shifting the tail down
                // (keeps the remaining pool entries intact and unique).
                let mut dst = start;
                let mut src = start + n;
                while src < len {
                    pool[dst] = pool[src];
                    dst += 1;
                    src += 1;
                }
                *KPOOL_N.get() = len - n;
                found = Some(base);
                break;
            }
        }
    }
    unlock();
    found.or_else(|| alloc_contiguous(n))
}

/// Number of bitmap bytes needed to describe `frames` frames.
const fn bitmap_bytes_for(frames: usize) -> usize { (frames + 7) / 8 }

#[inline]
fn bit_get(f: usize) -> bool {
    unsafe { let b = *( (*BITMAP.get()).bits.add(f / 8)); (b >> (f % 8)) & 1 != 0 }
}
#[inline]
fn bit_set(f: usize) {
    unsafe { let b = (*BITMAP.get()).bits.add(f / 8); *b |= 1 << (f % 8) }
}
#[inline]
fn bit_clear(f: usize) {
    unsafe { let b = (*BITMAP.get()).bits.add(f / 8); *b &= !(1 << (f % 8)) }
}

/// Mark all frames used, then free the RAM regions that lie at or above
/// `reserved_end` (the end of the kernel image + reserved bitmap area).
/// Physical intervals reserved out of the PMM free list (e.g. ACPI tables at
/// the top of RAM on QEMU microvm, which the firmware places inside the last
/// RAM region). Recorded before `init()` scans RAM; frames in these ranges are
/// never handed out and never become boot untypeds.
static RESERVED_RANGES: SyncCell<[(u64, u64); 8]> = SyncCell::new([(0, 0); 8]);
static RESERVED_N: AtomicU64 = AtomicU64::new(0);

/// Record `[addr, addr+len)` (page rounded) as kernel-reserved ACPI/platform
/// memory. Must be called before `pmm::init`.
pub fn reserve_platform_range(addr: u64, len: u64) {
    if len == 0 { return; }
    let start = addr & !(FRAME_SIZE as u64 - 1);
    let end = (addr + len + FRAME_SIZE as u64 - 1) & !(FRAME_SIZE as u64 - 1);
    let n = RESERVED_N.load(Ordering::Relaxed) as usize;
    unsafe {
        if n < 8 {
            (*RESERVED_RANGES.get())[n] = (start, end);
            RESERVED_N.store((n + 1) as u64, Ordering::Relaxed);
        }
    }
}

#[inline]
fn is_reserved(addr: u64, len: u64) -> bool {
    let n = RESERVED_N.load(Ordering::Relaxed) as usize;
    let start = addr & !(FRAME_SIZE as u64 - 1);
    let end = (addr + len + FRAME_SIZE as u64 - 1) & !(FRAME_SIZE as u64 - 1);
    unsafe {
        for i in 0..n {
            let (a, b) = (*RESERVED_RANGES.get())[i];
            if start < b && end > a { return true; }
        }
    }
    false
}

pub fn init(start_info: u64) {
    // Pass 1: find the highest physical byte of RAM to size the bitmap.
    let mut max_addr: u64 = 0;
    crate::boot::for_each_ram(start_info, |addr, size| {
        let end = addr.saturating_add(size);
        if end > max_addr { max_addr = end; }
    });
    // frames needed to describe all RAM (round up).
    let need_frames = ((max_addr + FRAME_SIZE as u64 - 1) / FRAME_SIZE as u64) as usize;

    // Pass 2: reserve the bitmap storage just above the kernel image (identity-
    // mapped, below RAM: the kernel image is at 0x100000 in the first RAM region).
    let reserved_end = kernel_end();
    let bb = bitmap_bytes_for(need_frames);
    let bb_pages = ((bb + FRAME_SIZE - 1) / FRAME_SIZE) as u64;
    // Bitmap lives at [reserved_end, reserved_end + bb_pages*FRAME_SIZE).
    let bits_ptr = reserved_end as *mut u8;
    let new_reserved_end = reserved_end + bb_pages * FRAME_SIZE as u64;

    unsafe {
        // Zero the bitmap region (all bits 0 = free representation we toggle later;
        // we start by marking everything USED, so fill 0xff).
        for i in 0..(bb_pages as usize * FRAME_SIZE) {
            *bits_ptr.add(i) = 0xff;
        }
        let bm = &mut *BITMAP.get();
        bm.bits = bits_ptr;
        bm.cap_frames = need_frames;
        bm.total = 0;
        bm.free = 0;
    }

    lock();
    crate::boot::for_each_ram(start_info, |addr, size| {
        unsafe {
            let ri = *RAM_RANGE_N.get();
            if ri < MAX_RAM_RANGES {
                (*RAM_RANGES.get())[ri] = (addr, size);
                *RAM_RANGE_N.get() = ri + 1;
            }
        }
        let begin = core::cmp::max(addr, new_reserved_end);
        let end = addr.saturating_add(size);
        if end <= begin {
            return;
        }
        let first = ((begin + FRAME_SIZE as u64 - 1) / FRAME_SIZE as u64) as usize;
        let last = ((end / FRAME_SIZE as u64) as usize).min(unsafe { (*BITMAP.get()).cap_frames });
        let top_bytes = (last as u64) * FRAME_SIZE as u64;
        if top_bytes > RAM_TOP.load(Ordering::Relaxed) {
            RAM_TOP.store(top_bytes, Ordering::Relaxed);
        }
        for f in first..last {
            if bit_get(f) {
                let fa = (f as u64) * FRAME_SIZE as u64;
                if is_reserved(fa, FRAME_SIZE as u64) { continue; }
                bit_clear(f);
                unsafe {
                    let bm = &mut *BITMAP.get();
                    bm.total += 1;
                    bm.free += 1;
                }
            }
        }
    });
    unlock();
}

/// Allocate one frame; returns its physical address (== pointer under identity map).
pub fn alloc_frame() -> Option<u64> {
    lock();
    let mut found = None;
    unsafe {
        if (*BITMAP.get()).free > 0 {
            let cap = (*BITMAP.get()).cap_frames;
            if cap > 0 {
                let start = *ALLOC_CURSOR.get() % cap;
                // Scan from the cursor forward (wrapping once) to the first free frame.
                let mut i = 0usize;
                while i < cap {
                    let f = { let x = start + i; if x >= cap { x - cap } else { x } };
                    if bit_get(f) == false {
                        bit_set(f);
                        (*BITMAP.get()).free -= 1;
                        found = Some((f * FRAME_SIZE) as u64);
                        *ALLOC_CURSOR.get() = f + 1;
                        break;
                    }
                    i += 1;
                }
            }
        }
    }
    unlock();
    found
}

/// Allocate `n` physically contiguous frames; returns the base physical address.
pub fn alloc_contiguous(n: usize) -> Option<u64> {
    if n == 0 {
        return None;
    }
    lock();
    let mut result = None;
    unsafe {
        if (*BITMAP.get()).free >= n {
            let mut run = 0usize;
            let mut start = 0usize;
            for f in 0..(*BITMAP.get()).cap_frames {
                if !bit_get(f) {
                    if run == 0 { start = f; }
                    run += 1;
                    if run == n {
                        for g in start..start + n { bit_set(g); }
                        (*BITMAP.get()).free -= n;
                        result = Some((start * FRAME_SIZE) as u64);
                        break;
                    }
                } else {
                    run = 0;
                }
            }
        }
    }
    unlock();
    result
}

/// Allocate `n` physically contiguous frames whose base is aligned to
/// `align_bytes` (a power of two, >= FRAME_SIZE). Used for large/huge Frame
/// objects (2 MiB, 1 GiB): the hardware requires the leaf's physical base to be
/// aligned to the page size. Returns the base physical address.
#[allow(dead_code)]
pub fn alloc_contiguous_aligned(n: usize, align_bytes: u64) -> Option<u64> {
    if n == 0 || align_bytes == 0 || !align_bytes.is_power_of_two() {
        return None;
    }
    let align_frames = core::cmp::max(1usize, (align_bytes / FRAME_SIZE as u64) as usize);
    lock();
    let mut result = None;
    unsafe {
        if (*BITMAP.get()).free >= n {
            let mut run = 0usize;
            let mut start = 0usize;
            for f in 0..(*BITMAP.get()).cap_frames {
                // Only start a run on an alignment boundary.
                if run == 0 && f % align_frames != 0 {
                    continue;
                }
                if !bit_get(f) {
                    if run == 0 { start = f; }
                    run += 1;
                    if run == n {
                        for g in start..start + n { bit_set(g); }
                        (*BITMAP.get()).free -= n;
                        result = Some((start * FRAME_SIZE) as u64);
                        break;
                    }
                } else {
                    run = 0;
                }
            }
        }
    }
    unlock();
    result
}

/// All boot untyped ranges handed to the root task (set by
/// `object::create_boot_untyped`). Frames inside any of them are owned by an
/// untyped and retyped through its bitmap; the kernel must never return them to
/// the PMM free pool (audit 2.4: was a single overwritten range).
const MAX_BOOT_UNTYPED_RANGES: usize = 256;
static BOOT_UNTYPED_RANGES: SyncCell<[(u64, u64); MAX_BOOT_UNTYPED_RANGES]> =
    SyncCell::new([(0, 0); MAX_BOOT_UNTYPED_RANGES]);
static BOOT_UNTYPED_N: SyncCell<usize> = SyncCell::new(0);

pub fn set_boot_untyped_range(base: u64, len: u64) {
    if base == 0 || len == 0 { return; }
    let n = unsafe { *BOOT_UNTYPED_N.get() };
    let hi_new = base.saturating_add(len);
    // Overwrite an identical range (re-created).
    for i in 0..n {
        let (lo, hi) = unsafe { (*BOOT_UNTYPED_RANGES.get())[i] };
        if lo == base && hi == hi_new { return; }
    }
    if n < MAX_BOOT_UNTYPED_RANGES {
        unsafe {
            // Keep the table sorted by base so `in_boot_untyped` can binary
            // search (issue #39: it was a linear scan per VSpace leaf).
            let ranges = &mut *BOOT_UNTYPED_RANGES.get();
            let mut pos = n;
            while pos > 0 && ranges[pos - 1].0 > base {
                ranges[pos] = ranges[pos - 1];
                pos -= 1;
            }
            ranges[pos] = (base, hi_new);
            *BOOT_UNTYPED_N.get() = n + 1;
        }
    }
}

/// True when `addr` lies inside the kernel metadata pool (frames reserved
/// for kernel-created objects: boot CNodes, TCBs, SchedContexts, page tables).
pub fn in_kernel_meta(addr: u64) -> bool {
    kpool_index(addr).is_some()
}

pub fn in_boot_untyped(addr: u64) -> bool {
    let n = unsafe { *BOOT_UNTYPED_N.get() };
    let ranges = unsafe { &*BOOT_UNTYPED_RANGES.get() };
    let mut lo = 0usize;
    let mut hi = n;
    while lo < hi {
        let mid = (lo + hi) / 2;
        let (b, e) = ranges[mid];
        if addr < b { hi = mid; }
        else if addr >= e { lo = mid + 1; }
        else { return true; }
    }
    false
}

/// Return a batch of frames to the PMM under a single lock acquisition
/// (issue #39: `free_user_space` called `free_frame` per leaf, taking the PMM
/// lock each time). Frames that are boot-untyped/kernel-meta/out of range are
/// skipped exactly as in `free_frame`.
pub fn free_frame_batch(addrs: &[u64]) {
    if addrs.is_empty() { return; }
    lock();
    unsafe {
        let cap = (*BITMAP.get()).cap_frames;
        let kend = kernel_end();
        for &addr in addrs {
            let f = (addr as usize) / FRAME_SIZE;
            if f >= cap || addr < kend { continue; }
            if in_boot_untyped(addr) { continue; }
            if kpool_index(addr).is_some() { continue; }
            if bit_get(f) {
                bit_clear(f);
                (*BITMAP.get()).free += 1;
            }
        }
    }
    unlock();
}

pub fn free_frame(addr: u64) {
    let f = (addr as usize) / FRAME_SIZE;
    if f >= unsafe { (*BITMAP.get()).cap_frames } || addr < kernel_end() { return; }
    if in_boot_untyped(addr) { return; }
    // Any frame inside the kernel metadata pool's range is managed by the pool
    // (it is either sitting in the pool or allocated out of it and returned via
    // free_meta_or_frame); the PMM must never hand it out again.
    if kpool_index(addr).is_some() { return; }
    lock();
    if bit_get(f) {
        bit_clear(f);
        unsafe { (*BITMAP.get()).free += 1 };
    }
    unlock();
}

/// Collect up to `out.len()` maximal contiguous runs of free frames (each at
/// least `min_frames` long) across the whole PMM bitmap. seL4 create_untypeds
/// iterates every free region of the boot memory map, not just the largest one.
pub fn free_runs(out: &mut [(u64, usize)], min_frames: usize) -> usize {
    lock();
    let mut n = 0usize;
    let (mut run_len, mut run_start) = (0usize, 0usize);
    unsafe {
        let cap = (*BITMAP.get()).cap_frames;
        for f in 0..=cap {
            let free = f < cap && !bit_get(f);
            if free {
                if run_len == 0 { run_start = f; }
                run_len += 1;
            } else if run_len > 0 {
                if run_len >= min_frames && n < out.len() {
                    out[n] = ((run_start * FRAME_SIZE) as u64, run_len);
                    n += 1;
                }
                run_len = 0;
            }
        }
    }
    unlock();
    n
}

/// Largest contiguous run of free frames: (base physical address, frame count).
/// Used by the boot path to hand bulk memory to the root task as Untyped.
pub fn largest_free_run() -> Option<(u64, usize)> {
    lock();
    let mut best = (0usize, 0usize, 0usize); // (start, len, running)
    let (mut run_len, mut run_start) = (0usize, 0usize);
    unsafe {
        let cap = (*BITMAP.get()).cap_frames;
        for f in 0..cap {
            if !bit_get(f) {
                if run_len == 0 { run_start = f; }
                run_len += 1;
                if run_len > best.1 { best = (run_start, run_len, 0); }
            } else {
                run_len = 0;
            }
        }
    }
    unlock();
    if best.1 == 0 { None } else { Some(((best.0 * FRAME_SIZE) as u64, best.1)) }
}

/// Claim `count` frames starting at frame index `first` (mark used, account).
/// Refuses if any frame in the range is not free. Returns false otherwise.
/// Reserve an arbitrary physical range `[addr, addr+len)` from the PMM (used
/// for boot payload modules that must not appear in the RAM untypeds).
pub fn reserve_range(addr: u64, len: u64) -> bool {
    if len == 0 { return false; }
    let lo = (addr / FRAME_SIZE as u64) as usize;
    let hi = ((addr + len + FRAME_SIZE as u64 - 1) / FRAME_SIZE as u64) as usize;
    lock();
    let ok = unsafe {
        let cap = (*BITMAP.get()).cap_frames;
        if hi > cap { false } else {
            for f in lo..hi {
                if !bit_get(f) { bit_set(f); (*BITMAP.get()).free -= 1; }
            }
            true
        }
    };
    unlock();
    ok
}

pub fn take_run(first: usize, count: usize) -> bool {
    lock();
    let mut ok = true;
    unsafe {
        let cap = (*BITMAP.get()).cap_frames;
        if first + count > cap { ok = false; }
        if ok {
            for f in first..first + count {
                if bit_get(f) { ok = false; break; }
            }
        }
        if ok {
            for f in first..first + count { bit_set(f); }
            (*BITMAP.get()).free -= count;
        }
    }
    unlock();
    ok
}

pub fn stats() -> (usize, usize) {
    unsafe { let b = &*BITMAP.get(); (b.free, b.total) }
}

pub fn report() {
    let (free, total) = stats();
    serial::write_str("[mk]   PMM free=");
    serial::write_u32(free as u32);
    serial::write_str(" / total=");
    serial::write_u32(total as u32);
    serial::write_str(" frames (");
    serial::write_u32((free * FRAME_SIZE / 1024) as u32);
    serial::write_str(" KiB free, cap_frames=");
    serial::write_u32(unsafe { (*BITMAP.get()).cap_frames } as u32);
    serial::write_str(")\n");
}

extern "C" {
    static __kernel_end: u8;
}
fn kernel_end() -> u64 {
    unsafe { &__kernel_end as *const u8 as u64 }
}

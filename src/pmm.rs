//! Physical frame allocator (bitmap over all RAM, 4 KiB frames).
//!
//! The bitmap is DYNAMIC: sized at boot to cover the actual physical RAM extent
//! (rounded up to a page), and stored in a reserved area carved from the first
//! RAM region just above the kernel image. There is no compile-time 4 GiB ceiling
//! — the allocator manages however much RAM the host provides (bounded only by
//! the host's real memory and the kernel's identity-mapped VA space).

use crate::serial;
use core::sync::atomic::{AtomicBool, Ordering};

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
static mut RAM_TOP: u64 = 0;

pub fn ram_top() -> u64 { unsafe { RAM_TOP } }

static mut BITMAP: Bitmap = Bitmap { bits: core::ptr::null_mut(), cap_frames: 0, total: 0, free: 0 };

/// Rotating allocation cursor: the frame index to start the next alloc_frame scan
/// from. Without it, alloc_frame scanned from frame 0 on every call, so allocating N
/// frames (e.g. init's 1 GiB guest region = 262144 frames) was O(N*cap_frames) — a
/// multi-billion-bit-test hang under TCG. Starting each scan where the last ended
/// makes a bulk allocation O(cap_frames) total.
static mut ALLOC_CURSOR: usize = 0;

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
static mut KPOOL: [u64; KPOOL_FRAMES] = [0; KPOOL_FRAMES];
static mut KPOOL_N: usize = 0;
static mut KPOOL_BASE: u64 = 0;
static mut KPOOL_END: u64 = 0;
/// 1 = frame is currently allocated out of the pool (set on alloc, cleared on
/// free). Makes return-to-pool idempotent: a double free cannot enqueue the
/// same frame twice and hand it to two owners.
static mut KPOOL_USED: [bool; KPOOL_FRAMES] = [false; KPOOL_FRAMES];

#[inline]
fn kpool_index(addr: u64) -> Option<usize> {
    unsafe {
        let (b, e) = (KPOOL_BASE, KPOOL_END);
        if b == 0 || addr < b || addr >= e { return None; }
        let i = ((addr - b) / FRAME_SIZE as u64) as usize;
        if i < KPOOL_FRAMES { Some(i) } else { None }
    }
}

/// Reserve `frames` contiguous frames at boot as the kernel metadata pool.
/// Called once after pmm::init (before any user memory is handed out).
pub fn init_kernel_pool(frames: usize) {
    let n = frames.min(KPOOL_FRAMES);
    if n == 0 { return; }
    if let Some(base) = alloc_contiguous(n) {
        unsafe {
            KPOOL_BASE = base;
            KPOOL_END = base + (n as u64) * FRAME_SIZE as u64;
            KPOOL_N = n;
            for i in 0..n {
                KPOOL[i] = base + (i as u64) * FRAME_SIZE as u64;
            }
        }
    }
}

/// Number of frames still available in the kernel metadata pool.
pub fn kernel_pool_free() -> usize { unsafe { KPOOL_N } }

/// True if `addr` is one of the frames currently sitting in the pool.
pub fn in_kernel_pool(addr: u64) -> bool {
    unsafe {
        for i in 0..KPOOL_N {
            if KPOOL[i] == addr { return true; }
        }
    }
    false
}

/// Allocate one frame from the kernel metadata pool (LIFO), or None when empty.
pub fn alloc_meta_frame() -> Option<u64> {
    lock();
    let r = unsafe {
        if KPOOL_N == 0 {
            None
        } else {
            KPOOL_N -= 1;
            let a = KPOOL[KPOOL_N];
            if let Some(i) = kpool_index(a) { KPOOL_USED[i] = true; }
            Some(a)
        }
    };
    unlock();
    r
}

/// Return a frame to the kernel metadata pool if it is one of the pool's
/// frames; returns true when it was reclaimed (otherwise the caller frees it
/// back to the PMM).
pub fn free_meta_frame(addr: u64) -> bool {
    lock();
    let mut reclaimed = false;
    unsafe {
        if KPOOL_N < KPOOL_FRAMES {
            for i in 0..KPOOL_N {
                if KPOOL[i] == addr { reclaimed = false; break; }
            }
            if !reclaimed && KPOOL_N < KPOOL_FRAMES {
                KPOOL[KPOOL_N] = addr;
                KPOOL_N += 1;
                reclaimed = true;
            }
        }
    }
    unlock();
    reclaimed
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
            if KPOOL_USED[i] && KPOOL_N < KPOOL_FRAMES {
                KPOOL_USED[i] = false;
                KPOOL[KPOOL_N] = addr;
                KPOOL_N += 1;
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
        for i in 0..KPOOL_N {
            let a = KPOOL[i];
            if run > 0 && a == prev + FRAME_SIZE as u64 {
                run += 1;
            } else {
                run = 1;
                start = i;
            }
            prev = a;
            if run == n {
                let base = KPOOL[start];
                for k in 0..n {
                    if let Some(ki) = kpool_index(KPOOL[start + k]) { KPOOL_USED[ki] = true; }
                }
                // Remove the n entries [start, start+n) by shifting the tail down
                // (keeps the remaining pool entries intact and unique).
                let mut dst = start;
                let mut src = start + n;
                while src < KPOOL_N {
                    KPOOL[dst] = KPOOL[src];
                    dst += 1;
                    src += 1;
                }
                KPOOL_N -= n;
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
    unsafe { let b = *(BITMAP.bits.add(f / 8)); (b >> (f % 8)) & 1 != 0 }
}
#[inline]
fn bit_set(f: usize) {
    unsafe { let b = BITMAP.bits.add(f / 8); *b |= 1 << (f % 8) }
}
#[inline]
fn bit_clear(f: usize) {
    unsafe { let b = BITMAP.bits.add(f / 8); *b &= !(1 << (f % 8)) }
}

/// Mark all frames used, then free the RAM regions that lie at or above
/// `reserved_end` (the end of the kernel image + reserved bitmap area).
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
        BITMAP.bits = bits_ptr;
        BITMAP.cap_frames = need_frames;
        BITMAP.total = 0;
        BITMAP.free = 0;
    }

    lock();
    crate::boot::for_each_ram(start_info, |addr, size| {
        let begin = core::cmp::max(addr, new_reserved_end);
        let end = addr.saturating_add(size);
        if end <= begin {
            return;
        }
        let first = ((begin + FRAME_SIZE as u64 - 1) / FRAME_SIZE as u64) as usize;
        let last = ((end / FRAME_SIZE as u64) as usize).min(unsafe { BITMAP.cap_frames });
        let top_bytes = (last as u64) * FRAME_SIZE as u64;
        if top_bytes > (unsafe { RAM_TOP }) {
            unsafe { RAM_TOP = top_bytes; }
        }
        for f in first..last {
            if bit_get(f) {
                bit_clear(f);
                unsafe {
                    BITMAP.total += 1;
                    BITMAP.free += 1;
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
        if BITMAP.free > 0 {
            let cap = BITMAP.cap_frames;
            if cap > 0 {
                let start = ALLOC_CURSOR % cap;
                // Scan from the cursor forward (wrapping once) to the first free frame.
                let mut i = 0usize;
                while i < cap {
                    let f = { let x = start + i; if x >= cap { x - cap } else { x } };
                    if bit_get(f) == false {
                        bit_set(f);
                        BITMAP.free -= 1;
                        found = Some((f * FRAME_SIZE) as u64);
                        ALLOC_CURSOR = f + 1;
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
        if BITMAP.free >= n {
            let mut run = 0usize;
            let mut start = 0usize;
            for f in 0..BITMAP.cap_frames {
                if !bit_get(f) {
                    if run == 0 { start = f; }
                    run += 1;
                    if run == n {
                        for g in start..start + n { bit_set(g); }
                        BITMAP.free -= n;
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
pub fn alloc_contiguous_aligned(n: usize, align_bytes: u64) -> Option<u64> {
    if n == 0 || align_bytes == 0 || !align_bytes.is_power_of_two() {
        return None;
    }
    let align_frames = core::cmp::max(1usize, (align_bytes / FRAME_SIZE as u64) as usize);
    lock();
    let mut result = None;
    unsafe {
        if BITMAP.free >= n {
            let mut run = 0usize;
            let mut start = 0usize;
            for f in 0..BITMAP.cap_frames {
                // Only start a run on an alignment boundary.
                if run == 0 && f % align_frames != 0 {
                    continue;
                }
                if !bit_get(f) {
                    if run == 0 { start = f; }
                    run += 1;
                    if run == n {
                        for g in start..start + n { bit_set(g); }
                        BITMAP.free -= n;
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

/// Mark an absolute [start, end) physical range as used.
pub fn reserve_range(start: u64, end: u64) {
    if end <= start { return; }
    let first = (start / FRAME_SIZE as u64) as usize;
    let last = ((end + FRAME_SIZE as u64 - 1) / FRAME_SIZE as u64) as usize;
    lock();
    let cap = unsafe { BITMAP.cap_frames };
    for f in first..last.min(cap) {
        if !bit_get(f) {
            bit_set(f);
            unsafe { if BITMAP.free > 0 { BITMAP.free -= 1; } }
        }
    }
    unlock();
}

/// The boot untyped handed to the root task (set by object::create_boot_untyped).
/// Frames inside it are owned by that untyped and are retyped through its
/// bitmap; the kernel must never return them to the PMM free pool.
static mut BOOT_UNTYPED_RANGE: (u64, u64) = (0, 0);

pub fn set_boot_untyped_range(base: u64, len: u64) {
    unsafe { BOOT_UNTYPED_RANGE = (base, base.saturating_add(len)); }
}

pub fn in_boot_untyped(addr: u64) -> bool {
    let (lo, hi) = unsafe { BOOT_UNTYPED_RANGE };
    lo != 0 && addr >= lo && addr < hi
}

pub fn free_frame(addr: u64) {
    let f = (addr as usize) / FRAME_SIZE;
    if f >= unsafe { BITMAP.cap_frames } || addr < kernel_end() { return; }
    if in_boot_untyped(addr) { return; }
    // Any frame inside the kernel metadata pool's range is managed by the pool
    // (it is either sitting in the pool or allocated out of it and returned via
    // free_meta_or_frame); the PMM must never hand it out again.
    if kpool_index(addr).is_some() { return; }
    lock();
    if bit_get(f) {
        bit_clear(f);
        unsafe { BITMAP.free += 1 };
    }
    unlock();
}

/// Largest contiguous run of free frames: (base physical address, frame count).
/// Used by the boot path to hand bulk memory to the root task as Untyped.
pub fn largest_free_run() -> Option<(u64, usize)> {
    lock();
    let mut best = (0usize, 0usize, 0usize); // (start, len, running)
    let (mut run_len, mut run_start) = (0usize, 0usize);
    unsafe {
        let cap = BITMAP.cap_frames;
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
pub fn take_run(first: usize, count: usize) -> bool {
    lock();
    let mut ok = true;
    unsafe {
        let cap = BITMAP.cap_frames;
        if first + count > cap { ok = false; }
        if ok {
            for f in first..first + count {
                if bit_get(f) { ok = false; break; }
            }
        }
        if ok {
            for f in first..first + count { bit_set(f); }
            BITMAP.free -= count;
        }
    }
    unlock();
    ok
}

pub fn stats() -> (usize, usize) {
    unsafe { (BITMAP.free, BITMAP.total) }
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
    serial::write_u32(unsafe { BITMAP.cap_frames } as u32);
    serial::write_str(")\n");
}

extern "C" {
    static __kernel_end: u8;
}
fn kernel_end() -> u64 {
    unsafe { &__kernel_end as *const u8 as u64 }
}

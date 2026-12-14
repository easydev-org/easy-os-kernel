//! Physical frame allocator (bitmap over all RAM, 4 KiB frames).
//!
//! M2 keeps the bootstrap identity map (first 1 GiB, 2 MiB pages), so a physical
//! address is directly usable as a pointer. The bitmap itself lives in .bss.

use crate::serial;
use core::sync::atomic::{AtomicBool, Ordering};

pub const FRAME_SIZE: usize = 4096;
/// Support up to 4 GiB of RAM in M2.
pub const MAX_FRAMES: usize = 1 << 20; // 1,048,576 frames => 128 KiB bitmap
const BITMAP_BYTES: usize = MAX_FRAMES / 8;

struct Bitmap {
    bits: [u8; BITMAP_BYTES],
    total: usize,   // frames ever marked free at least once
    free: usize,    // currently free frames
}

/// Highest physical address (exclusive, frame-aligned) of any RAM region seen at
/// boot. The kernel identity-maps [0, ram_top()) so it can dereference every frame
/// it manages (frame zeroing, ELF copies, etc.). Bounded by MAX_FRAMES.
static mut RAM_TOP: u64 = 0;

/// Highest managed physical address (exclusive). The identity map must cover this.
pub fn ram_top() -> u64 { unsafe { RAM_TOP } }

static mut BITMAP: Bitmap = Bitmap { bits: [0xff; BITMAP_BYTES], total: 0, free: 0 };

static LOCK: AtomicBool = AtomicBool::new(false);

fn lock() {
    while LOCK.compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed).is_err() {
        core::hint::spin_loop();
    }
}
fn unlock() {
    LOCK.store(false, Ordering::Release);
}

#[inline]
fn bit_get(f: usize) -> bool {
    unsafe { (BITMAP.bits[f / 8] >> (f % 8)) & 1 != 0 }
}
#[inline]
fn bit_set(f: usize) {
    unsafe { BITMAP.bits[f / 8] |= 1 << (f % 8) }
}
#[inline]
fn bit_clear(f: usize) {
    unsafe { BITMAP.bits[f / 8] &= !(1 << (f % 8)) }
}

/// Mark all frames used, then free the RAM regions that lie at or above
/// `reserved_end` (the end of the kernel image).
pub fn init(start_info: u64) {
    lock();
    unsafe {
        for b in BITMAP.bits.iter_mut() {
            *b = 0xff;
        }
        BITMAP.total = 0;
        BITMAP.free = 0;
    }
    let reserved_end = kernel_end();
    crate::boot::for_each_ram(start_info, |addr, size| {
        let begin = core::cmp::max(addr, reserved_end);
        let end = addr.saturating_add(size);
        if end <= begin {
            return;
        }
        // align begin up, end down to frame boundaries
        let first = ((begin + FRAME_SIZE as u64 - 1) / FRAME_SIZE as u64) as usize;
        let last = (end / FRAME_SIZE as u64) as usize;
        // Track the top of managed RAM so the identity map can cover it.
        let top_bytes = (last.min(MAX_FRAMES) as u64) * FRAME_SIZE as u64;
        if top_bytes > (unsafe { RAM_TOP }) {
            unsafe { RAM_TOP = top_bytes; }
        }
        for f in first..last.min(MAX_FRAMES) {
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
            for f in 0..MAX_FRAMES {
                if bit_get(f) == false {
                    bit_set(f);
                    BITMAP.free -= 1;
                    found = Some((f * FRAME_SIZE) as u64);
                    break;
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
            for f in 0..MAX_FRAMES {
                if !bit_get(f) {
                    if run == 0 {
                        start = f;
                    }
                    run += 1;
                    if run == n {
                        for g in start..start + n {
                            bit_set(g);
                        }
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

/// Mark an absolute [start, end) physical range as used (e.g. an ELF image we
/// are about to load at its link address). Frames outside RAM are ignored.
pub fn reserve_range(start: u64, end: u64) {
    if end <= start {
        return;
    }
    let first = (start / FRAME_SIZE as u64) as usize;
    let last = ((end + FRAME_SIZE as u64 - 1) / FRAME_SIZE as u64) as usize;
    lock();
    for f in first..last.min(MAX_FRAMES) {
        if !bit_get(f) {
            bit_set(f);
            unsafe {
                if BITMAP.free > 0 {
                    BITMAP.free -= 1;
                }
            }
        }
    }
    unlock();
}

pub fn free_frame(addr: u64) {
    let f = (addr as usize) / FRAME_SIZE;
    // Never free the kernel image / reserved low memory (never allocated by us).
    if f >= MAX_FRAMES || addr < kernel_end() {
        return;
    }
    lock();
    // Convention: bit=1 means in use (alloc sets it), bit=0 means free. Freeing a
    // used frame clears its bit; an already-free frame (double free) is ignored.
    if bit_get(f) {
        bit_clear(f);
        unsafe { BITMAP.free += 1 };
    }
    unlock();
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
    serial::write_str(" KiB free)\n");
}

extern "C" {
    static __kernel_end: u8;
}
fn kernel_end() -> u64 {
    unsafe { &__kernel_end as *const u8 as u64 }
}

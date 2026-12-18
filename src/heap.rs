//! Kernel heap: a segregated free-list allocator over PMM frames.
//!
//! Unlike a bump allocator (which never reclaims), freed blocks go back onto a
//! power-of-two size-class free list and are reused, so a steady-state alloc/free
//! workload does not exhaust physical memory. Invariant (always true for an
//! allocated block whose payload is `p`):
//!   *(usize*)(p - 16) = block base address
//!   *(usize*)(p - 8)  = total block size (its size class)
//! A free block's base holds `FreeBlk { size, next }`. Payloads are always 16-byte
//! aligned (we force align >= 16), so `p-16` is 16-aligned and safe to write.

use crate::pmm;
use core::alloc::{GlobalAlloc, Layout};

const HEADER: usize = 16; // metadata stored at payload-16..payload
const MIN_CLASS: usize = 32; // smallest total block size
const NCLASSES: usize = 14; // 32 .. 32<<13 = 256 KiB
const CHUNK: usize = 64 * 1024;

#[repr(C)]
struct FreeBlk {
    size: usize,
    next: *mut FreeBlk,
}

struct State {
    free: [*mut FreeBlk; NCLASSES],
    cur: usize,
    end: usize,
}

static mut STATE: State = State {
    free: [core::ptr::null_mut(); NCLASSES],
    cur: 0,
    end: 0,
};

struct HeapLock(core::sync::atomic::AtomicBool);
impl HeapLock {
    const fn new() -> Self {
        HeapLock(core::sync::atomic::AtomicBool::new(false))
    }
    fn lock(&self) -> bool {
        use core::sync::atomic::Ordering;
        let if_was = crate::cpu::interrupts_enabled();
        crate::cpu::disable_interrupts();
        while self
            .0
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            core::hint::spin_loop();
        }
        if_was
    }
    fn unlock(&self, if_was: bool) {
        self.0.store(false, core::sync::atomic::Ordering::Release);
        if if_was {
            crate::cpu::enable_interrupts();
        }
    }
}
static HEAP_LOCK: HeapLock = HeapLock::new();

fn class_size(c: usize) -> usize {
    MIN_CLASS << c
}

fn class_for(need: usize) -> Option<usize> {
    let mut c = 0usize;
    while c < NCLASSES {
        if need <= class_size(c) {
            return Some(c);
        }
        c += 1;
    }
    None
}

pub struct KernelHeap;

unsafe impl GlobalAlloc for KernelHeap {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let align = core::cmp::max(layout.align(), HEADER);
        let size = core::cmp::max(layout.size(), 1);
        // Need room for the 16-byte header before the payload plus alignment slack,
        // and the payload itself.
        let need = HEADER + size + align;

        let _if_was = HEAP_LOCK.lock();
        if let Some(c) = class_for(need) {
            let bsz = class_size(c);
            let blk = {
                let head = STATE.free[c];
                if !head.is_null() {
                    STATE.free[c] = (*head).next;
                    head as usize
                } else {
                    if STATE.cur + bsz > STATE.end {
                        if !grow(bsz) {
                            HEAP_LOCK.unlock(_if_was);
                            return core::ptr::null_mut();
                        }
                    }
                    let b = STATE.cur;
                    STATE.cur += bsz;
                    b
                }
            };
            // Write the header at (payload-16).
            let payload = ((blk + HEADER + align - 1) & !(align - 1)) as usize;
            // Guard: payload+size must fit in the block.
            if payload + size > blk + bsz {
                HEAP_LOCK.unlock(_if_was);
                return core::ptr::null_mut();
            }
            *((payload - HEADER) as *mut usize) = blk;
            *((payload - HEADER + 8) as *mut usize) = bsz;
            HEAP_LOCK.unlock(_if_was);
            return payload as *mut u8;
        }

        // Large dedicated allocation (not pooled): a contiguous frame run, header at
        // start, payload after HEADER aligned up.
        let frames = (need + pmm::FRAME_SIZE - 1) / pmm::FRAME_SIZE;
        match pmm::alloc_contiguous(frames) {
            Some(b) => {
                let total = frames * pmm::FRAME_SIZE;
                let payload = ((b as usize + HEADER + align - 1) & !(align - 1)) as usize;
                *((payload - HEADER) as *mut usize) = b as usize;
                *((payload - HEADER + 8) as *mut usize) = total;
                HEAP_LOCK.unlock(_if_was);
                payload as *mut u8
            }
            None => {
                HEAP_LOCK.unlock(_if_was);
                core::ptr::null_mut()
            }
        }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, _layout: Layout) {
        let p = ptr as usize;
        if p < HEADER {
            return;
        }
        let blk = *((p - HEADER) as *const usize);
        let sz = *((p - HEADER + 8) as *const usize);
        // Determine whether this is a pooled class block.
        let mut c = 0usize;
        while c < NCLASSES && class_size(c) != sz {
            c += 1;
        }
        if c >= NCLASSES {
            // Large dedicated block: free its frames back to the PMM.
            let frames = sz / pmm::FRAME_SIZE;
            for k in 0..frames {
                pmm::free_frame(blk as u64 + (k * pmm::FRAME_SIZE) as u64);
            }
            return;
        }
        let _if_was = HEAP_LOCK.lock();
        let b = blk as *mut FreeBlk;
        (*b).size = sz;
        (*b).next = STATE.free[c];
        STATE.free[c] = b;
        HEAP_LOCK.unlock(_if_was);
    }
}

unsafe fn grow(want: usize) -> bool {
    // Try the regular 64 KiB chunk first, but under PMM fragmentation fall back
    // to progressively smaller physically-contiguous runs (down to the single
    // run the pending allocation actually needs). A failed grow used to poison
    // every subsequent allocation inside a `Vec::resize` -> `allocation failed`
    // panic (issue #22) even though plenty of free frames remained.
    let min_frames = ((want + pmm::FRAME_SIZE - 1) / pmm::FRAME_SIZE).max(1);
    let mut frames = ((core::cmp::max(want, CHUNK) + pmm::FRAME_SIZE - 1) / pmm::FRAME_SIZE).max(min_frames);
    loop {
        if let Some(b) = pmm::alloc_contiguous(frames) {
            STATE.cur = b as usize;
            STATE.end = b as usize + frames * pmm::FRAME_SIZE;
            return true;
        }
        if frames <= min_frames { return false; }
        frames = core::cmp::max(min_frames, frames / 2);
    }
}

#[global_allocator]
pub static ALLOC: KernelHeap = KernelHeap;

/// Force heap initialisation so the first `alloc` never runs during an early
/// interrupt-free window; also lets us assert the heap really works.
pub fn selftest() -> bool {
    use alloc::boxed::Box;
    use alloc::vec::Vec;
    let b = Box::new(0x1234_5678u64);
    let mut v: Vec<u32> = Vec::new();
    for i in 0..1000 {
        v.push(i);
    }
    let ok = *b == 0x1234_5678 && v.len() == 1000 && v[999] == 999;
    drop(b);
    drop(v);
    ok
}

/// Total free blocks currently pooled (for diagnostics/tests).
pub fn pooled_blocks() -> usize {
    let mut n = 0usize;
    unsafe {
        for c in 0..NCLASSES {
            let mut p = STATE.free[c];
            let mut guard = 0u32;
            while !p.is_null() && guard < 100_000 {
                n += 1;
                p = (*p).next;
                guard += 1;
            }
        }
    }
    n
}

/// Total pooled bytes across all classes (for diagnostics/tests).
pub fn pooled_bytes() -> usize {
    let mut n = 0usize;
    unsafe {
        for c in 0..NCLASSES {
            let mut p = STATE.free[c];
            let mut guard = 0u32;
            while !p.is_null() && guard < 100_000 {
                n += (*p).size;
                p = (*p).next;
                guard += 1;
            }
        }
    }
    n
}

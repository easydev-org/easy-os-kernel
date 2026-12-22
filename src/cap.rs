//! Capability table — the kernel's core authority primitive.
//!
//! A capability is an unforgeable handle to an object plus a rights mask.
//! Slot indices are per-thread and resolve through this table; they are the
//! ONLY way to name an object (no global PID/name namespace).

pub const MAX_SLOTS: usize = 256;

/// Rights that can be carried by a capability (seL4-style bitmask).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Rights(pub u8);
impl Rights {
    pub const NONE: Rights = Rights(0);
    /// seL4 `seL4_CapRights`: Read (bits 0), Write (1), Grant (2),
    /// GrantReply (3). On endpoints and notifications Read means receive and
    /// Write means send; Grant allows transferring the cap over IPC; GrantReply
    /// allows the endpoint to mint a reply capability on Call.
    pub const READ: Rights = Rights(1 << 0);
    pub const WRITE: Rights = Rights(1 << 1);
    pub const GRANT: Rights = Rights(1 << 2);
    #[allow(dead_code)]
    pub const GRANT_REPLY: Rights = Rights(1 << 3);
    #[allow(dead_code)]
    pub const ALL: Rights = Rights(0b1111);

    #[inline]
    pub const fn contains(self, other: Rights) -> bool {
        (self.0 & other.0) == other.0
    }
}

impl core::ops::BitOr for Rights {
    type Output = Rights;
    #[inline]
    fn bitor(self, other: Rights) -> Rights {
        Rights(self.0 | other.0)
    }
}

/// What an object a capability points at. In M1 these are just tags; later a cap
/// will point at a real kernel object (endpoint, frame, page table, ...).
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ObjKind {
    Empty,
    Endpoint(u64),
    Frame(u64),
    ClockPage,
    SharedPage(u64),
    Device(u64),
    SharedRegion(u64),
    Notification(u64),
    /// Untyped memory: a physical region retypeable into typed objects.
    Untyped(u64),
    /// A thread control block object (seL4 TCB).
    Tcb(u64),
    /// A scheduling-context object (seL4 SchedContext).
    SchedContext(u64),
    /// A virtual address space (seL4 VSpace) — a page-table root.
    VSpace(u64),
    /// A VMX vCPU object (VMCS + supporting pages); capability = authority to run.
    Vcpu(u64),
    /// A one-shot reply capability object (seL4 MCS reply_t).
    Reply(u64),
    /// A CNode object (seL4 CNode): a capability table with its own slots.
    CNode(u64),
    /// An IRQ handler capability (seL4 IRQHandler): authority over one IRQ
    /// line; a Notification can be bound to it to receive that IRQ.
    IrqHandler(u64),
    /// A kernel-managed I/O page-table root (DMA domain, seL4/NOVA DMA object):
    /// maps IOVA->HPA for devices (VT-d second-level layout).
    Iommu(u64),
    /// A seL4-style PageTable object: one page-table page at a level of the
    /// paging structure, owned by a capability (see src/pagetable.rs).
    PageTable(u64),
    /// An Intel EPT page-table root object (seL4 EPT page table): maps guest
    /// physical addresses to host physical addresses for a vCPU.
    Ept(u64),
    /// seL4 IRQControl architecture object: the only authority to create an
    /// IRQHandler for a hardware IRQ line (seL4 IRQControl_Get).
    IrqControl,
}

#[derive(Clone, Copy)]
pub struct Cap {
    pub kind: ObjKind,
    pub rights: Rights,
    pub badge: u64,     // provenance: whom this cap was minted from
    /// Global capability-instance id (unique across all tasks) and the id of the
    /// capability this was derived/copied from (0 = rooted). Global ids make the
    /// derivation tree span tasks (seL4 MDB), so `CapRevoke` on a parent removes
    /// descendants that were copied/granted to other tasks, not just local slots.
    pub id: u64,
    pub parent_id: u64,
}

/// Global capability-instance id allocator (ids are never reused).
static NEXT_CAP_ID: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(1);
fn next_cap_id() -> u64 {
    NEXT_CAP_ID.fetch_add(1, core::sync::atomic::Ordering::Relaxed)
}

pub const EMPTY_CAP: Cap = Cap { kind: ObjKind::Empty, rights: Rights::NONE, badge: 0, id: 0, parent_id: 0 };

impl ObjKind {
    /// Does this object reference the given object id?
    pub fn references(self, id: u64) -> bool {
        match self {
            ObjKind::Endpoint(x) => x == id,
            ObjKind::SharedPage(x) => x == id,
            ObjKind::Device(x) => x == id,
            ObjKind::SharedRegion(x) => x == id,
            ObjKind::Notification(x) => x == id,
            ObjKind::Untyped(x) => x == id,
            ObjKind::Tcb(x) => x == id,
            ObjKind::SchedContext(x) => x == id,
            ObjKind::VSpace(x) => x == id,
            ObjKind::Vcpu(x) => x == id,
            ObjKind::Reply(x) => x == id,
            ObjKind::CNode(x) => x == id,
            ObjKind::IrqHandler(x) => x == id,
            ObjKind::PageTable(x) => x == id,
            ObjKind::Ept(x) => x == id,
            ObjKind::Iommu(x) => x == id,
            ObjKind::Frame(x) => x == id,
            ObjKind::ClockPage | ObjKind::IrqControl | ObjKind::Empty => false,
        }
    }
}

/// Object id behind a capability kind (0 for non-id kinds).
pub fn obj_id_of(k: ObjKind) -> u64 {
    match k {
        ObjKind::Endpoint(x) | ObjKind::SharedPage(x) | ObjKind::Device(x)
        | ObjKind::SharedRegion(x) | ObjKind::Notification(x) | ObjKind::Untyped(x)
        | ObjKind::Frame(x) | ObjKind::Tcb(x) | ObjKind::SchedContext(x)
        | ObjKind::VSpace(x) | ObjKind::Vcpu(x) | ObjKind::Reply(x)
        | ObjKind::CNode(x) | ObjKind::IrqHandler(x) | ObjKind::Ept(x)
        | ObjKind::Iommu(x) | ObjKind::PageTable(x) => x,
        _ => 0,
    }
}

/// Number of capability slots in one overflow chunk. Every chunk is a small
/// standalone heap allocation (CHUNK_SLOTS * sizeof(Cap) ~= 12 KiB), so growing
/// the table never requires one large physically-contiguous allocation (issue
/// #26: a linear overflow Vec::with_capacity reached 4 MiB and aborted the
/// kernel on OOM).
pub const CHUNK_SLOTS: usize = 256;
/// Hard cap on the number of overflow chunks: the maximum capability-table size
/// is MAX_SLOTS + MAX_CHUNKS * CHUNK_SLOTS slots (262,400). Growth beyond this
/// fails cleanly (returns false / None) instead of looping or panicking.
pub const MAX_CHUNKS: usize = 1024;
/// Maximum addressable slots in one CapTable (documented bound).
pub const MAX_CAP_SLOTS: usize = MAX_SLOTS + MAX_CHUNKS * CHUNK_SLOTS;

pub struct CapTable {
    /// Base CNode: MAX_SLOTS capability slots, heap-allocated lazily (null until
    /// first use). Keeping the slots OFF the TCB keeps Task small (the table no
    /// longer inlines ~8 KiB into every TCB).  Slots beyond MAX_SLOTS live in the
    /// growable chunked overflow region, so the table is not capped at MAX_SLOTS.
    slots: *mut Cap,
    /// Chunk directory for indices >= MAX_SLOTS: an array of `chunks_cap`
    /// pointers to heap-allocated `[Cap; CHUNK_SLOTS]` blocks. The directory
    /// itself grows geometrically (doubling), so its own allocations stay small
    /// (8 bytes per chunk pointer). `nchunks` entries are allocated; every slot
    /// in a chunk is initialised to EMPTY_CAP at allocation.
    chunks: *mut *mut Cap,
    chunks_cap: usize,
    nchunks: usize,
    /// Per-task endpoint index: up to EP_IDX_MAX distinct Endpoint objects the
    /// task holds caps to (endpoint id -> OR of rights, first badge). Inline and
    /// fixed-size: no heap allocation and no Vec drop, so a concurrent
    /// `revoke_object`/`reindex` from another core (object destroy) cannot free
    /// memory another core is reading (the earlier Vec<EpIdx> could UAF there).
    /// Lookups that miss the index fall back to scanning the cap slots, so a
    /// capacity overflow or a stale/being-rebuilt index is still correct.
    pub ep_idx: [EpIdx; EP_IDX_MAX],
    pub ep_n: u8,
    /// Free-slot hint (issue #25): mint_full scans from here instead of slot 0,
    /// so creating N capability caps is O(N) rather than O(N^2). Any slot free
    /// resets the hint to min(hint, slot), so the next mint finds it before
    /// reaching the end; the hint only advances past occupied slots.
    pub next_free: usize,
    /// CNode guard word / depth (seL4 CNode guard): when this table is used as
    /// a CSpace root, slot resolution checks the guard prefix and strips the
    /// guard bits before indexing.
    pub guard: u64,
    pub guard_depth: u8,
    /// CNode size as a power of two when this table is a CNode object: the
    /// addressable slot count is 2^bits (seL4 CNode has a fixed size). 0 means
    /// a kernel-internal growable table (the legacy inline task table).
    pub bits: u8,
}

/// Maximum number of distinct Endpoint objects in the inline per-task index.
pub const EP_IDX_MAX: usize = 16;

/// One endpoint's aggregated rights/badge in a task's capability table.
#[derive(Clone, Copy)]
pub struct EpIdx {
    pub id: u64,     // Endpoint object id
    pub rights: u8,  // OR of rights of all caps to this endpoint
    pub badge: u64,  // delivery badge (first cap wins)
}
const EMPTY_EPIDX: EpIdx = EpIdx { id: 0, rights: 0, badge: 0 };

impl Drop for CapTable {
    fn drop(&mut self) {
        unsafe {
            if !self.slots.is_null() {
                alloc::alloc::dealloc(
                    self.slots as *mut u8,
                    core::alloc::Layout::array::<Cap>(MAX_SLOTS).unwrap(),
                );
                self.slots = core::ptr::null_mut();
            }
            if !self.chunks.is_null() {
                for c in 0..self.nchunks {
                    let p = *self.chunks.add(c);
                    if !p.is_null() {
                        alloc::alloc::dealloc(
                            p as *mut u8,
                            core::alloc::Layout::array::<Cap>(CHUNK_SLOTS).unwrap(),
                        );
                    }
                }
                alloc::alloc::dealloc(
                    self.chunks as *mut u8,
                    core::alloc::Layout::array::<*mut Cap>(self.chunks_cap).unwrap(),
                );
                self.chunks = core::ptr::null_mut();
            }
            self.chunks_cap = 0;
            self.nchunks = 0;
        }
    }
}

impl CapTable {
    pub const fn new() -> Self {
        CapTable {
            slots: core::ptr::null_mut(),
            chunks: core::ptr::null_mut(),
            chunks_cap: 0,
            nchunks: 0,
            ep_idx: [EMPTY_EPIDX; EP_IDX_MAX],
            ep_n: 0,
            next_free: 0,
            guard: 0,
            guard_depth: 0,
            bits: 0,
        }
    }

    /// Note that slot `i` is now free so the next mint can reuse it.
    #[inline]
    fn note_free(&mut self, i: usize) {
        if i < self.next_free { self.next_free = i; }
    }

    /// Lazily allocate the base slot array (heap). Returns the slots pointer, or null.
    /// Uses `alloc::alloc::alloc` directly and checks for null so an exhausted
    /// heap fails the syscall cleanly instead of aborting via Vec's OOM handler.
    fn base(&mut self) -> *mut Cap {
        if self.slots.is_null() {
            let layout = match core::alloc::Layout::array::<Cap>(MAX_SLOTS) {
                Ok(l) => l,
                Err(_) => return core::ptr::null_mut(),
            };
            let p = unsafe { alloc::alloc::alloc(layout) as *mut Cap };
            if p.is_null() { return core::ptr::null_mut(); }
            unsafe {
                for i in 0..MAX_SLOTS { core::ptr::write(p.add(i), EMPTY_CAP); }
            }
            self.slots = p;
        }
        self.slots
    }

    /// Number of slots currently addressable (base + chunked overflow).
    #[inline]
    pub fn capacity(&self) -> usize {
        if self.bits != 0 {
            return 1usize << (self.bits as usize).min(20);
        }
        if self.slots.is_null() && self.nchunks == 0 {
            0
        } else {
            MAX_SLOTS + self.nchunks * CHUNK_SLOTS
        }
    }

    /// Configure a fixed CNode size (2^bits slots). Fails if any slot beyond
    /// the new range is occupied.
    pub fn set_bits(&mut self, bits: u8) -> bool {
        if bits < 2 || bits > 20 { return false; }
        let newcap = 1usize << bits;
        if self.capacity() > newcap {
            for i in newcap..self.capacity() {
                if self.slot_ref(i).map(|c| c.kind != ObjKind::Empty).unwrap_or(false) { return false; }
            }
        }
        self.bits = bits;
        if self.base().is_null() { return false; }
        if newcap > MAX_SLOTS {
            let need = (newcap - MAX_SLOTS + CHUNK_SLOTS - 1) / CHUNK_SLOTS;
            if !self.grow_chunks(need) { return false; }
        }
        true
    }

    #[inline]
    fn slot_ref(&self, i: usize) -> Option<&Cap> {
        if i < MAX_SLOTS {
            if self.slots.is_null() {
                None
            } else {
                Some(unsafe { &*self.slots.add(i) })
            }
        } else {
            let o = i - MAX_SLOTS;
            let c = o / CHUNK_SLOTS;
            let off = o % CHUNK_SLOTS;
            if c < self.nchunks && !self.chunks.is_null() {
                let p = unsafe { *self.chunks.add(c) };
                if !p.is_null() {
                    return Some(unsafe { &*p.add(off) });
                }
            }
            None
        }
    }

    #[inline]
    fn slot_mut(&mut self, i: usize) -> Option<&mut Cap> {
        if i < MAX_SLOTS {
            let p = self.base();
            if p.is_null() {
                None
            } else {
                Some(unsafe { &mut *p.add(i) })
            }
        } else {
            let o = i - MAX_SLOTS;
            let c = o / CHUNK_SLOTS;
            let off = o % CHUNK_SLOTS;
            if c < self.nchunks && !self.chunks.is_null() {
                let p = unsafe { *self.chunks.add(c) };
                if !p.is_null() {
                    return Some(unsafe { &mut *p.add(off) });
                }
            }
            None
        }
    }

    /// Ensure at least `need` overflow chunks are allocated. The chunk pointer
    /// directory grows geometrically (doubling, 8 bytes/entry), and each chunk is
    /// one small fixed-size heap block; every allocation goes through
    /// `alloc::alloc::alloc` and checks for null, so OOM returns false instead of
    /// panicking (issue #26). Returns false when `need > MAX_CHUNKS` or on OOM.
    fn grow_chunks(&mut self, need: usize) -> bool {
        if need > MAX_CHUNKS { return false; }
        if need <= self.nchunks { return true; }
        // Grow the chunk directory geometrically.
        if need > self.chunks_cap {
            let mut new_cap = if self.chunks_cap == 0 { 8 } else { self.chunks_cap * 2 };
            while new_cap < need { new_cap *= 2; }
            if new_cap > MAX_CHUNKS { new_cap = MAX_CHUNKS; }
            let layout = match core::alloc::Layout::array::<*mut Cap>(new_cap) {
                Ok(l) => l,
                Err(_) => return false,
            };
            let np = unsafe { alloc::alloc::alloc(layout) as *mut *mut Cap };
            if np.is_null() { return false; }
            unsafe {
                for i in 0..self.chunks_cap {
                    *np.add(i) = *self.chunks.add(i);
                }
                for i in self.chunks_cap..new_cap {
                    *np.add(i) = core::ptr::null_mut();
                }
            }
            if !self.chunks.is_null() {
                unsafe {
                    let old_layout = core::alloc::Layout::array::<*mut Cap>(self.chunks_cap).unwrap();
                    alloc::alloc::dealloc(self.chunks as *mut u8, old_layout);
                }
            }
            self.chunks = np;
            self.chunks_cap = new_cap;
        }
        // Allocate the missing chunks one at a time.
        while self.nchunks < need {
            let layout = match core::alloc::Layout::array::<Cap>(CHUNK_SLOTS) {
                Ok(l) => l,
                Err(_) => return false,
            };
            let p = unsafe { alloc::alloc::alloc(layout) as *mut Cap };
            if p.is_null() { return false; }
            unsafe {
                for i in 0..CHUNK_SLOTS { core::ptr::write(p.add(i), EMPTY_CAP); }
                *self.chunks.add(self.nchunks) = p;
            }
            self.nchunks += 1;
        }
        true
    }

    /// Grow the overflow region by one chunk of CHUNK_SLOTS slots. Returns false
    /// on allocation failure or when the documented MAX_CAP_SLOTS bound is hit.
    fn grow_ovf(&mut self) -> bool {
        if self.bits != 0 { return false; } // fixed-size CNode: no growth past 2^bits
        if self.nchunks >= MAX_CHUNKS { return false; }
        self.grow_chunks(self.nchunks + 1)
    }

    /// Rebuild the per-task endpoint index from all slots (inline array; no
    /// allocation).
    fn reindex(&mut self) {
        self.ep_n = 0;
        let cap = self.capacity();
        for s in 0..cap {
            let c = self.slot_ref(s).copied();
            if let Some(c) = c {
                if let ObjKind::Endpoint(x) = c.kind {
                    self.ep_index_add(x, c.rights.0, c.badge);
                }
            }
        }
    }

    fn ep_index_add(&mut self, id: u64, rights: u8, badge: u64) {
        let n = self.ep_n as usize;
        for k in 0..n {
            if self.ep_idx[k].id == id {
                self.ep_idx[k].rights |= rights;
                return;
            }
        }
        if n < EP_IDX_MAX {
            self.ep_idx[n] = EpIdx { id, rights, badge };
            self.ep_n = (n + 1) as u8;
        }
        // Index full: lookups fall back to scanning the cap slots.
    }

    /// Delivery badge for endpoint object `id` (0 if this task holds no cap to it).
    #[inline]
    pub fn ep_badge_of(&self, id: u64) -> u64 {
        let n = (self.ep_n as usize).min(EP_IDX_MAX);
        for k in 0..n {
            if self.ep_idx[k].id == id { return self.ep_idx[k].badge; }
        }
        // Miss: scan the cap slots (covers index overflow / concurrent reindex).
        let cap = self.capacity();
        for s in 0..cap {
            if let Some(c) = self.slot_ref(s) {
                if let ObjKind::Endpoint(x) = c.kind {
                    if x == id { return c.badge; }
                }
            }
        }
        0
    }

    /// Does this table hold an Endpoint cap on object `id` with rights `need`?
    #[inline]
    pub fn ep_rights_has(&self, id: u64, need: Rights) -> bool {
        let n = (self.ep_n as usize).min(EP_IDX_MAX);
        for k in 0..n {
            if self.ep_idx[k].id == id { return (self.ep_idx[k].rights & need.0) == need.0; }
        }
        // Miss: scan the cap slots and OR the rights of all Endpoint(id) caps.
        let cap = self.capacity();
        let mut have = 0u8;
        for s in 0..cap {
            if let Some(c) = self.slot_ref(s) {
                if let ObjKind::Endpoint(x) = c.kind {
                    if x == id { have |= c.rights.0; }
                }
            }
        }
        (have & need.0) == need.0
    }

    /// Find a run of `count` contiguous EMPTY slots, growing the overflow
    /// region as needed. Used by batched Untyped_Retype: seL4 retypes into a
    /// contiguous destination range, and callers rely on `first..first+count-1`
    /// being the new caps (issue: when a slot inside the range was occupied by
    /// an unrelated cap, per-object mint() silently skipped it and returned a
    /// non-contiguous range).
    pub fn find_contiguous(&mut self, count: usize) -> Option<usize> {
        if count == 0 || count > MAX_CAP_SLOTS { return None; }
        if self.base().is_null() { return None; }
        if self.bits != 0 { return self.scan_run(count, self.capacity()); }
        // Scan the currently addressable range first.
        if let Some(s) = self.scan_run(count, self.capacity()) { return Some(s); }
        // Not enough room: grow the chunked overflow region in one step so the
        // new tail has at least `count` empty slots, then scan once more.
        let cap = self.capacity();
        let target_cap = cap.checked_add(count)?;
        if target_cap > MAX_CAP_SLOTS { return None; }
        let need_chunks = if target_cap <= MAX_SLOTS {
            0
        } else {
            (target_cap - MAX_SLOTS + CHUNK_SLOTS - 1) / CHUNK_SLOTS
        };
        if !self.grow_chunks(need_chunks) { return None; }
        self.scan_run(count, self.capacity())
    }

    /// First run of `count` empty slots within [0, cap), or None.
    fn scan_run(&self, count: usize, cap: usize) -> Option<usize> {
        let mut run = 0usize;
        let mut start = 0usize;
        let mut i = 0usize;
        while i < cap {
            let empty = matches!(self.slot_ref(i).map(|c| c.kind), Some(ObjKind::Empty) | None);
            if empty {
                if run == 0 { start = i; }
                run += 1;
                if run == count { return Some(start); }
            } else {
                run = 0;
            }
            i += 1;
        }
        None
    }

    /// Insert a freshly minted capability with no parent (rooted).
    pub fn mint(&mut self, kind: ObjKind, rights: Rights, badge: u64) -> Option<usize> {
        self.mint_full(kind, rights, badge, 0)
    }

    /// Insert a capability derived from the capability instance `parent_id`
    /// (global id) with the given rights/badge. Used for local derive and
    /// for cross-task grant/copy so the derivation tree spans tasks.
    pub fn mint_from(&mut self, kind: ObjKind, rights: Rights, badge: u64, parent_id: u64) -> Option<usize> {
        self.mint_full(kind, rights, badge, parent_id)
    }

    fn mint_full(&mut self, kind: ObjKind, rights: Rights, badge: u64, parent_id: u64) -> Option<usize> {
        // Ensure the base slot array exists so capacity() reflects MAX_SLOTS.
        if self.base().is_null() {
            return None;
        }
        let mut i = self.next_free;
        let mut cap = self.capacity();
        loop {
            while i < cap {
                if i >= MAX_SLOTS {
                    let need = (i - MAX_SLOTS) / CHUNK_SLOTS + 1;
                    if need > self.nchunks {
                        if !self.grow_chunks(need) { return None; }
                    }
                }
                let empty = matches!(self.slot_ref(i).map(|c| c.kind), Some(ObjKind::Empty) | None);
                if empty {
                    if let Some(c) = self.slot_mut(i) {
                        *c = Cap { kind, rights, badge, id: next_cap_id(), parent_id };
                        if let ObjKind::Endpoint(x) = kind {
                            self.ep_index_add(x, rights.0, badge);
                        }
                        self.next_free = i + 1;
                        return Some(i);
                    }
                }
                i += 1;
            }
            // No free slot at/above the hint: wrap around and scan from 0
            // (fixed-size CNodes never grow; seL4 picks any free slot).
            if self.bits != 0 && i > 0 {
                i = 0;
                continue;
            }
            // Growable table: grow the overflow region and retry.
            if !self.grow_ovf() {
                return None;
            }
            cap = self.capacity();
        }
    }

    /// Derive a weaker capability from `src`. Fails if `src` lacks GRANT or
    /// the requested rights exceed the source rights (no amplification). The new
    /// cap records `src`'s global id as its parent so it can be revoked
    /// recursively (across tasks).
    pub fn derive(&mut self, src: usize, rights: Rights) -> Option<usize> {
        let c = *self.slot_ref(src)?;
        if c.kind != ObjKind::Empty && c.rights.contains(Rights::GRANT) && c.rights.contains(rights) {
            let parent_id = c.id;
            self.mint_full(c.kind, rights, c.badge, parent_id)
        } else {
            None
        }
    }

    /// Global-id of the capability in `slot` (0 if empty).
    pub fn cap_id_of(&self, slot: usize) -> u64 {
        match self.slot_ref(slot) {
            Some(c) if c.kind != ObjKind::Empty => c.id,
            _ => 0,
        }
    }

    /// Revoke `slot` and the whole derivation subtree rooted at it. Only the
    /// capability in THIS table is removed here; the caller (syscall layer) must
    /// also remove descendants in every other task's table via
    /// `revoke_descendants`. Returns the number removed from this table.
    pub fn revoke_local(&mut self, root_id: u64) -> usize {
        let cap = self.capacity();
        let mut n = 0;
        for i in 0..cap {
            let hit = match self.slot_ref(i) {
                Some(c) if c.kind != ObjKind::Empty => c.id == root_id,
                _ => false,
            };
            if hit {
                if let Some(c) = self.slot_mut(i) { *c = EMPTY_CAP; }
                self.note_free(i);
                n += 1;
            }
        }
        if n > 0 { self.reindex(); }
        n
    }

    /// Remove every capability in this table whose ancestry contains `root_id`
    /// (including `root_id` itself). `is_descendant(id, root_id)` is supplied by
    /// the caller so the multi-task traversal lives in one place. Returns count.
    pub fn revoke_descendants(&mut self, root_id: u64, is_desc: &dyn Fn(u64) -> bool) -> usize {
        let cap = self.capacity();
        let mut n = 0;
        for i in 0..cap {
            let hit = match self.slot_ref(i) {
                Some(c) if c.kind != ObjKind::Empty => {
                    c.id == root_id || is_desc(c.id)
                }
                _ => false,
            };
            if hit {
                if let Some(c) = self.slot_mut(i) { *c = EMPTY_CAP; }
                self.note_free(i);
                n += 1;
            }
        }
        if n > 0 { self.reindex(); }
        n
    }

    /// Make `slot` addressable in this table (allocating the base and growing
    /// the overflow region as needed). Used by CNode objects whose table starts
    /// empty and must accept caps at arbitrary slot indices.
    pub fn ensure_slot(&mut self, slot: usize) -> bool {
        if slot >= MAX_CAP_SLOTS { return false; }
        if self.bits != 0 {
            if slot >= (1usize << (self.bits as usize).min(20)) { return false; }
            if self.base().is_null() { return false; }
            if slot >= MAX_SLOTS {
                let need = (slot - MAX_SLOTS) / CHUNK_SLOTS + 1;
                if !self.grow_chunks(need) { return false; }
            }
            return true;
        }
        if self.base().is_null() { return false; }
        if slot >= MAX_SLOTS {
            let need = (slot - MAX_SLOTS) / CHUNK_SLOTS + 1;
            if !self.grow_chunks(need) { return false; }
        }
        true
    }

    /// Insert a capability at an EXACT empty slot (used by CNode_Copy/Mint).
    /// Returns false if the slot is out of range or already occupied.
    pub fn mint_at(&mut self, slot: usize, kind: ObjKind, rights: Rights, badge: u64, parent_id: u64) -> bool {
        if !self.ensure_slot(slot) { return false; }
        match self.slot_ref(slot) {
            Some(c) if c.kind != ObjKind::Empty => return false,
            _ => {}
        }
        if let Some(c) = self.slot_mut(slot) {
            *c = Cap { kind, rights, badge, id: next_cap_id(), parent_id };
            if let ObjKind::Endpoint(x) = kind {
                self.ep_index_add(x, rights.0, badge);
            }
            return true;
        }
        false
    }

    /// Insert an existing Cap (preserving its global id) at `slot`. Fails if
    /// the slot is occupied. Used by CNode_Move/Rotate to preserve capability
    /// identity across CNode operations (seL4 MDB).
    pub fn insert_cap_at(&mut self, slot: usize, cap: Cap) -> bool {
        if !self.ensure_slot(slot) { return false; }
        match self.slot_ref(slot) {
            Some(c) if c.kind != ObjKind::Empty => return false,
            _ => {}
        }
        if let Some(c) = self.slot_mut(slot) {
            *c = cap;
            if let ObjKind::Endpoint(x) = cap.kind {
                self.ep_index_add(x, cap.rights.0, cap.badge);
            }
            true
        } else { false }
    }

    /// Remove and return the capability in `slot` (leaving the slot empty).
    pub fn take_cap(&mut self, slot: usize) -> Option<Cap> {
        let c = self.slot_ref(slot).copied()?;
        if c.kind == ObjKind::Empty { return None; }
        if let Some(m) = self.slot_mut(slot) { *m = EMPTY_CAP; }
        self.note_free(slot);
        if let ObjKind::Endpoint(_) = c.kind { self.reindex(); }
        Some(c)
    }

    /// Move the capability in `src` to `dst` (seL4 CNode_Move). `dst` must be
    /// empty (or equal to `src`). The capability keeps its identity (global id),
    /// rights and derivation parent. Returns true on success.
    pub fn move_cap(&mut self, src: usize, dst: usize) -> bool {
        if src == dst {
            return matches!(self.slot_ref(src).map(|c| c.kind), Some(k) if k != ObjKind::Empty);
        }
        let c = match self.slot_ref(src).copied() {
            Some(c) if c.kind != ObjKind::Empty => c,
            _ => return false,
        };
        let dst_empty = matches!(self.slot_ref(dst).map(|c| c.kind), Some(ObjKind::Empty) | None);
        if !dst_empty { return false; }
        // Ensure dst is addressable (grow overflow if needed).
        if self.slot_ref(dst).is_none() {
            if !self.ensure_slot(dst) { return false; }
        }
        if let Some(d) = self.slot_mut(dst) { *d = c; } else { return false; }
        if let Some(o) = self.slot_mut(src) { *o = EMPTY_CAP; }
        self.note_free(src);
        if let ObjKind::Endpoint(_) = c.kind { self.reindex(); }
        true
    }

    /// Mutate the capability in `slot` in place: apply new rights/badge (seL4
    /// CNode_Mutate). Rights may only be reduced (no amplification); a badge may
    /// be replaced only when the cap currently has GRANT. Keeps the global id
    /// and derivation parent so revoke still finds it. Returns true on success.
    pub fn mutate_cap(&mut self, slot: usize, new_rights: Rights, new_badge: u64) -> bool {
        let c = match self.slot_ref(slot).copied() {
            Some(c) if c.kind != ObjKind::Empty => c,
            _ => return false,
        };
        if !c.rights.contains(new_rights) { return false; }
        if new_badge != c.badge && !c.rights.contains(Rights::GRANT) { return false; }
        if let Some(m) = self.slot_mut(slot) {
            m.rights = new_rights;
            m.badge = new_badge;
        }
        // Only Endpoint caps live in ep_idx; re-scanning the whole table for a
        // Frame/Notification/... mutation is O(cap table) per object creation
        // (O(N^2) for a server with thousands of Frames).
        if let ObjKind::Endpoint(_) = c.kind { self.reindex(); }
        true
    }

    /// Atomically swap the capabilities in slots `a` and `b` (seL4
    /// CNode_Rotate). Either may be empty. Returns true if at least one was
    /// non-empty.
    pub fn rotate_caps(&mut self, a: usize, b: usize) -> bool {
        if a == b { return self.get(a).is_some(); }
        let ca = self.slot_ref(a).copied().unwrap_or(EMPTY_CAP);
        let cb = self.slot_ref(b).copied().unwrap_or(EMPTY_CAP);
        if ca.kind == ObjKind::Empty && cb.kind == ObjKind::Empty { return false; }
        for (i, c) in [(a, cb), (b, ca)] {
            if self.slot_ref(i).is_none() {
                if !self.ensure_slot(i) { return false; }
            }
            if let Some(m) = self.slot_mut(i) { *m = c; }
        }
        if matches!(ca.kind, ObjKind::Endpoint(_)) || matches!(cb.kind, ObjKind::Endpoint(_)) {
            self.reindex();
        }
        true
    }

    #[inline]
    pub fn get(&self, slot: usize) -> Option<Cap> {
        let c = *self.slot_ref(slot)?;
        if c.kind == ObjKind::Empty {
            None
        } else {
            Some(c)
        }
    }

    /// Revoke every capability in this table that references object `id`.
    /// Returns how many were revoked. This is the per-table half of object
    /// destruction (`object::destroy` calls it across all tasks).
    pub fn revoke_object(&mut self, id: u64) -> usize {
        let cap = self.capacity();
        let mut n = 0;
        for i in 0..cap {
            let references = self.slot_ref(i).map(|c| c.kind.references(id)).unwrap_or(false);
            if references {
                if let Some(c) = self.slot_mut(i) {
                    *c = EMPTY_CAP;
                    self.note_free(i);
                    n += 1;
                }
            }
        }
        if n > 0 {
            self.reindex();
        }
        n
    }

    /// seL4 CSpace slot decoding with guard: returns the index inside this table
    /// for an encoded CSpace slot, or None if the guard prefix does not match or
    /// the index is out of the addressable capacity.
    pub fn decode_slot(&self, encoded: u64) -> Option<usize> {
        let gd = self.guard_depth as u32;
        if gd == 0 { return None; } // caller handles unguarded tables directly
        if gd > 31 { return None; }
        // The ABI carries the slot word in 32 bits (the method occupies the
        // upper half of the invocation word), so guard bits are the top `gd`
        // bits of the 32-bit slot.
        let shift = 32u32 - gd;
        let g = encoded >> shift;
        if g != self.guard { return None; }
        let mask = (1u64 << shift) - 1;
        let idx = (encoded & mask) as usize;
        Some(idx) // capacity is checked by the slot lookup itself
    }
}

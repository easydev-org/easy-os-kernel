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
    pub const READ: Rights = Rights(1 << 0);
    pub const WRITE: Rights = Rights(1 << 1);
    pub const GRANT: Rights = Rights(1 << 2);
    pub const SEND: Rights = Rights(1 << 3);
    pub const RECV: Rights = Rights(1 << 4);
    pub const ALL: Rights = Rights(0b1_1111);
    pub const RO: Rights = Rights(Self::READ.0 | Self::RECV.0);

    #[inline]
    pub const fn contains(self, other: Rights) -> bool {
        (self.0 & other.0) == other.0
    }
    #[inline]
    pub const fn and(self, other: Rights) -> Rights {
        Rights(self.0 & other.0)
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
}

#[derive(Clone, Copy)]
pub struct Cap {
    pub kind: ObjKind,
    pub rights: Rights,
    pub badge: u64,     // provenance: whom this cap was minted from
    /// A NAME-HASH tag set when the cap is granted (0 = unnamed). A service resolves
    /// a capability BY NAME (`SYS_CAP_FIND_NAME`) instead of by its ordinal position
    /// in the table — so grants can be reordered without breaking anyone. Distinct
    /// from `badge` (that is provenance/demux); `name` is the capability's identity.
    pub name: u64,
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

pub const EMPTY_CAP: Cap = Cap { kind: ObjKind::Empty, rights: Rights::NONE, badge: 0, name: 0, id: 0, parent_id: 0 };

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
            ObjKind::Frame(x) => x == id,
            ObjKind::ClockPage | ObjKind::Empty => false,
        }
    }
}

pub struct CapTable {
    /// Base CNode: MAX_SLOTS capability slots, heap-allocated lazily (null until
    /// first use). Keeping the slots OFF the TCB keeps Task small (the table no
    /// longer inlines ~8 KiB into every TCB).  Slots beyond MAX_SLOTS live in the
    /// growable `ovf` region, so the table is not capped at MAX_SLOTS.
    slots: *mut Cap,
    /// Overflow slots (heap-owned) for indices >= MAX_SLOTS. Grown by mint().
    ovf: *mut Cap,
    ovf_len: usize,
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
        if !self.slots.is_null() {
            unsafe {
                let v = alloc::vec::Vec::from_raw_parts(self.slots, MAX_SLOTS, MAX_SLOTS);
                drop(v);
            }
            self.slots = core::ptr::null_mut();
        }
        if !self.ovf.is_null() {
            unsafe {
                let v = alloc::vec::Vec::from_raw_parts(self.ovf, self.ovf_len, self.ovf_len);
                drop(v);
            }
            self.ovf = core::ptr::null_mut();
            self.ovf_len = 0;
        }
    }
}

impl CapTable {
    pub const fn new() -> Self {
        CapTable {
            slots: core::ptr::null_mut(),
            ovf: core::ptr::null_mut(),
            ovf_len: 0,
            ep_idx: [EMPTY_EPIDX; EP_IDX_MAX],
            ep_n: 0,
            next_free: 0,
        }
    }

    /// Note that slot `i` is now free so the next mint can reuse it.
    #[inline]
    fn note_free(&mut self, i: usize) {
        if i < self.next_free { self.next_free = i; }
    }

    /// Lazily allocate the base slot array (heap). Returns the slots pointer, or null.
    fn base(&mut self) -> *mut Cap {
        if self.slots.is_null() {
            let mut v: alloc::vec::Vec<Cap> = alloc::vec::Vec::with_capacity(MAX_SLOTS);
            for _ in 0..MAX_SLOTS {
                v.push(EMPTY_CAP);
            }
            self.slots = v.as_mut_ptr();
            core::mem::forget(v);
        }
        self.slots
    }

    /// Number of slots currently addressable (base + overflow).
    #[inline]
    pub fn capacity(&self) -> usize {
        if self.slots.is_null() && self.ovf_len == 0 {
            0
        } else {
            MAX_SLOTS + self.ovf_len
        }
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
            if o < self.ovf_len && !self.ovf.is_null() {
                Some(unsafe { &*self.ovf.add(o) })
            } else {
                None
            }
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
            if o < self.ovf_len && !self.ovf.is_null() {
                Some(unsafe { &mut *self.ovf.add(o) })
            } else {
                None
            }
        }
    }

    /// Grow the overflow region by one block of MAX_SLOTS slots (heap-allocated).
    /// Returns false on allocation failure.
    fn grow_ovf(&mut self) -> bool {
        let new_len = self.ovf_len + MAX_SLOTS;
        let mut v: alloc::vec::Vec<Cap> = alloc::vec::Vec::with_capacity(new_len);
        // Copy existing overflow slots.
        for o in 0..self.ovf_len {
            v.push(unsafe { *self.ovf.add(o) });
        }
        // New slots are empty.
        for _ in self.ovf_len..new_len {
            v.push(EMPTY_CAP);
        }
        let ptr = v.as_mut_ptr();
        core::mem::forget(v); // table owns the memory now
        // Free the old overflow region back to the heap.
        if !self.ovf.is_null() {
            unsafe {
                let old = alloc::vec::Vec::from_raw_parts(self.ovf, self.ovf_len, self.ovf_len);
                drop(old);
            }
        }
        self.ovf = ptr;
        self.ovf_len = new_len;
        true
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
        if count == 0 { return None; }
        if self.base().is_null() { return None; }
        let mut cap = self.capacity();
        let mut first_pass = true;
        let mut hint = self.next_free;
        loop {
            let mut run = 0usize;
            let mut start = 0usize;
            let mut i = hint;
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
            // Not enough room: grow overflow (one MAX_SLOTS block) and rescan
            // from the beginning so a run straddling or below the old end is
            // found too.
            if !self.grow_ovf() { return None; }
            cap = self.capacity();
            hint = 0;
            first_pass = false;
            let _ = first_pass;
        }
    }

    /// Insert a freshly minted capability with no parent (rooted).
    pub fn mint(&mut self, kind: ObjKind, rights: Rights, badge: u64) -> Option<usize> {
        self.mint_full(kind, rights, badge, 0, 0)
    }

    /// Insert a capability derived from the capability instance `parent_id`
    /// (global id) with the given rights/badge/name. Used for local derive and
    /// for cross-task grant/copy so the derivation tree spans tasks.
    pub fn mint_from(&mut self, kind: ObjKind, rights: Rights, badge: u64, name: u64, parent_id: u64) -> Option<usize> {
        self.mint_full(kind, rights, badge, name, parent_id)
    }

    /// Mint a capability with an explicit NAME-HASH tag (`name`), so it can later be
    /// resolved by name (`find_named`) rather than by ordinal position.
    pub fn mint_named(&mut self, kind: ObjKind, rights: Rights, badge: u64, name: u64) -> Option<usize> {
        self.mint_full(kind, rights, badge, name, 0)
    }

    fn mint_full(&mut self, kind: ObjKind, rights: Rights, badge: u64, name: u64, parent_id: u64) -> Option<usize> {
        // Ensure the base slot array exists so capacity() reflects MAX_SLOTS.
        if self.base().is_null() {
            return None;
        }
        let mut i = self.next_free;
        let mut cap = self.capacity();
        loop {
            while i < cap {
                let empty = matches!(self.slot_ref(i).map(|c| c.kind), Some(ObjKind::Empty) | None);
                if empty {
                    if let Some(c) = self.slot_mut(i) {
                        *c = Cap { kind, rights, badge, name, id: next_cap_id(), parent_id };
                        if let ObjKind::Endpoint(x) = kind {
                            self.ep_index_add(x, rights.0, badge);
                        }
                        self.next_free = i + 1;
                        return Some(i);
                    }
                }
                i += 1;
            }
            // No free slot above the hint: if any slot below it was freed, the
            // hint would have been moved back there by note_free, so the table is
            // full; grow the overflow region and retry.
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
            self.mint_full(c.kind, rights, c.badge, c.name, parent_id)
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
        if self.base().is_null() { return false; }
        while self.capacity() <= slot {
            if !self.grow_ovf() { return false; }
        }
        true
    }

    /// Insert a capability at an EXACT empty slot (used by CNode_Copy/Mint).
    /// Returns false if the slot is out of range or already occupied.
    pub fn mint_at(&mut self, slot: usize, kind: ObjKind, rights: Rights, badge: u64, name: u64, parent_id: u64) -> bool {
        if !self.ensure_slot(slot) { return false; }
        match self.slot_ref(slot) {
            Some(c) if c.kind != ObjKind::Empty => return false,
            _ => {}
        }
        if let Some(c) = self.slot_mut(slot) {
            *c = Cap { kind, rights, badge, name, id: next_cap_id(), parent_id };
            if let ObjKind::Endpoint(x) = kind {
                self.ep_index_add(x, rights.0, badge);
            }
            return true;
        }
        false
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
            while self.capacity() <= dst {
                if !self.grow_ovf() { return false; }
            }
        }
        if let Some(d) = self.slot_mut(dst) { *d = c; } else { return false; }
        if let Some(o) = self.slot_mut(src) { *o = EMPTY_CAP; }
        self.note_free(src);
        self.reindex();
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
        self.reindex();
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
                while self.capacity() <= i {
                    if !self.grow_ovf() { return false; }
                }
            }
            if let Some(m) = self.slot_mut(i) { *m = c; }
        }
        self.reindex();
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

    /// Find a slot whose capability has object-kind `tag` and NAME-HASH `name`.
    /// This is the name-based resolver: a service asks for its capability BY NAME,
    /// independent of the order grants happened to land in the table.
    pub fn find_named(&self, tag: u64, name: u64) -> Option<usize> {
        let cap = self.capacity();
        for i in 0..cap {
            if let Some(c) = self.slot_ref(i) {
                if c.name == name {
                    let kind_tag = match c.kind {
                        ObjKind::Endpoint(_) => 0u64,
                        ObjKind::SharedPage(_) => 1,
                        ObjKind::SharedRegion(_) => 3,
                        ObjKind::Notification(_) => 4,
                        ObjKind::Device(_) => 5,
                        _ => u64::MAX,
                    };
                    if kind_tag == tag {
                        return Some(i);
                    }
                }
            }
        }
        None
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
}

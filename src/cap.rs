//! Capability table — the kernel's core authority primitive.
//!
//! A capability is an unforgeable handle to an object plus a rights mask.
//! Slot indices are per-thread and resolve through this table; they are the
//! ONLY way to name an object (no global PID/name namespace).

pub const MAX_SLOTS: usize = 256;
/// Size of the per-endpoint badge/rights index; must be >= the scheduler's
/// MAX_EP so every dynamic Endpoint rendezvous key has an index entry.
pub const EP_KEYS: usize = 1024;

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
    pub parent: i16,    // slot of the cap this was derived from; -1 = rooted cap
}

pub const EMPTY_CAP: Cap = Cap { kind: ObjKind::Empty, rights: Rights::NONE, badge: 0, name: 0, parent: -1 };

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
            ObjKind::Frame(_) | ObjKind::ClockPage | ObjKind::Empty => false,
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
    /// O(1) endpoint-rights index: for each endpoint rendezvous key (0..256), the
    /// OR of the rights held via (possibly several) Endpoint caps to that key. It is
    /// rebuilt whenever the table mutates, so the hot IPC authorization path
    /// (`check_ep_cap`) is an O(1) lookup rather than a linear slot scan — the seL4
    /// CNode-style fast path. Index is only valid after a `reindex`.
    pub ep_rights: [u8; EP_KEYS],
    /// O(1) endpoint-badge index (first cap for each rendezvous key wins).
    pub ep_badge: [u64; EP_KEYS],
}

/// Resolve a cap's endpoint identifier to its rendezvous key. This MUST mirror
/// `sched::resolve_ep` exactly: an endpoint argument is ALWAYS an Endpoint OBJECT
/// id (>= OBJ_ID_BASE); a small numeric id is NOT a valid endpoint and yields no
/// key (None). The old `x < 256 => x` shortcut made `mint_child` record rights under
/// key `x` while `check_ep_cap` looked them up under `resolve_ep(x)=MAX` -> the cap
/// looked missing. There is no numeric-endpoint model, so both sides must agree.
fn ep_key_of(x: u64) -> Option<usize> {
    crate::object::endpoint_slot(x).map(|s| s as usize)
}

impl CapTable {
    pub const fn new() -> Self {
        CapTable {
            slots: core::ptr::null_mut(),
            ovf: core::ptr::null_mut(),
            ovf_len: 0,
            ep_rights: [0; EP_KEYS],
            ep_badge: [0; EP_KEYS],
        }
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

    /// Rebuild the O(1) endpoint-rights index from all slots.
    fn reindex(&mut self) {
        self.ep_rights = [0u8; EP_KEYS];
        self.ep_badge = [0u64; EP_KEYS];
        let cap = self.capacity();
        for s in 0..cap {
            let c = self.slot_ref(s).copied();
            if let Some(c) = c {
                if let ObjKind::Endpoint(x) = c.kind {
                    if let Some(k) = ep_key_of(x) {
                        if self.ep_rights[k] == 0 {
                            self.ep_badge[k] = c.badge;
                        }
                        self.ep_rights[k] |= c.rights.0;
                    }
                }
            }
        }
    }

    /// O(1) delivery badge for endpoint rendezvous key `key` (0 if none).
    #[inline]
    pub fn ep_badge_of(&self, key: usize) -> u64 {
        if key < EP_KEYS { self.ep_badge[key] } else { 0 }
    }

    /// O(1) check: does this table hold an Endpoint cap on rendezvous key `key` with
    /// rights `need`? Uses the incrementally-maintained index.
    #[inline]
    pub fn ep_rights_has(&self, key: usize, need: Rights) -> bool {
        key < EP_KEYS && (self.ep_rights[key] & need.0) == need.0
    }

    /// Insert a freshly minted capability; returns its slot index or None if full.
    pub fn mint(&mut self, kind: ObjKind, rights: Rights, badge: u64) -> Option<usize> {
        self.mint_child(kind, rights, badge, -1)
    }

    /// Mint a capability that records `parent` as the slot it was derived from.
    /// Grows the table (from the kernel heap) if all current slots are occupied.
    pub fn mint_child(&mut self, kind: ObjKind, rights: Rights, badge: u64, parent: i16) -> Option<usize> {
        self.mint_full(kind, rights, badge, 0, parent)
    }

    /// Mint a capability with an explicit NAME-HASH tag (`name`), so it can later be
    /// resolved by name (`find_named`) rather than by ordinal position.
    pub fn mint_named(&mut self, kind: ObjKind, rights: Rights, badge: u64, name: u64) -> Option<usize> {
        self.mint_full(kind, rights, badge, name, -1)
    }

    fn mint_full(&mut self, kind: ObjKind, rights: Rights, badge: u64, name: u64, parent: i16) -> Option<usize> {
        // Ensure the base slot array exists so capacity() reflects MAX_SLOTS.
        if self.base().is_null() {
            return None;
        }
        let mut i = 0usize;
        let mut cap = self.capacity();
        loop {
            while i < cap {
                let empty = matches!(self.slot_ref(i).map(|c| c.kind), Some(ObjKind::Empty) | None);
                if empty {
                    if let Some(c) = self.slot_mut(i) {
                        *c = Cap { kind, rights, badge, name, parent };
                        if let ObjKind::Endpoint(x) = kind {
                            if let Some(k) = ep_key_of(x) {
                                if self.ep_rights[k] == 0 {
                                    self.ep_badge[k] = badge;
                                }
                                self.ep_rights[k] |= rights.0;
                            }
                        }
                        return Some(i);
                    }
                }
                i += 1;
            }
            // Table full: grow the overflow region and retry.
            if !self.grow_ovf() {
                return None;
            }
            cap = self.capacity();
        }
    }

    /// Derive a weaker capability from `src`. Fails if `src` lacks GRANT or
    /// the requested rights exceed the source rights (no amplification). The new
    /// cap records `src` as its parent so it can be revoked recursively.
    pub fn derive(&mut self, src: usize, rights: Rights) -> Option<usize> {
        let c = *self.slot_ref(src)?;
        if c.kind != ObjKind::Empty && c.rights.contains(Rights::GRANT) && c.rights.contains(rights) {
            self.mint_child(c.kind, rights, c.badge, src as i16)
        } else {
            None
        }
    }

    /// Revoke a capability and, recursively, every capability derived from it
    /// (seL4 `cteRevoke` semantics). Returns the total number revoked.
    pub fn revoke(&mut self, slot: usize) -> usize {
        if self.slot_ref(slot).map(|c| c.kind == ObjKind::Empty).unwrap_or(true) {
            return 0;
        }
        let n = self.revoke_subtree(slot as i16);
        self.reindex();
        n
    }

    fn revoke_subtree(&mut self, root: i16) -> usize {
        // Collect every slot in the derivation subtree of `root` (root + transitive
        // descendants) using a heap-backed visited set sized to the table.
        let cap = self.capacity();
        let mut in_tree: alloc::vec::Vec<bool> = alloc::vec::Vec::new();
        in_tree.resize(cap, false);
        in_tree[root as usize] = true;
        loop {
            let mut changed = false;
            for i in 0..cap {
                if in_tree[i] {
                    continue;
                }
                let empty = self.slot_ref(i).map(|c| c.kind == ObjKind::Empty).unwrap_or(true);
                if empty {
                    continue;
                }
                let p = self.slot_ref(i).unwrap().parent;
                if p >= 0 && (p as usize) < cap && in_tree[p as usize] {
                    in_tree[i] = true;
                    changed = true;
                }
            }
            if !changed {
                break;
            }
        }
        let mut n = 0;
        for i in 0..cap {
            if in_tree[i] {
                if let Some(c) = self.slot_mut(i) {
                    *c = EMPTY_CAP;
                    n += 1;
                }
            }
        }
        n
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

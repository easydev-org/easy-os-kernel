//! seL4 capability model: capability kinds, rights and CNode tables.
//!
//! Mirrors `include/object/structures_64.bf` and `include/object/objecttype.h`.
#![allow(dead_code)]


/// seL4_CapRights: 4 bits.
///   capAllowWrite (bit 0), capAllowRead (bit 1), capAllowGrant (bit 2),
///   capAllowGrantReply (bit 3).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Rights(pub u8);
impl Rights {
    pub const NONE: Rights = Rights(0);
    pub const WRITE: Rights = Rights(1 << 0);
    pub const READ: Rights = Rights(1 << 1);
    pub const GRANT: Rights = Rights(1 << 2);
    pub const GRANT_REPLY: Rights = Rights(1 << 3);
    pub const ALL: Rights = Rights(0b1111);
    pub const READWRITE: Rights = Rights(0b0011);

    #[inline]
    pub const fn contains(self, other: Rights) -> bool { (self.0 & other.0) == other.0 }
    #[inline]
    pub const fn intersect(self, other: Rights) -> Rights { Rights(self.0 & other.0) }
    #[inline]
    pub const fn from_word(w: u64) -> Rights { Rights((w & 0xf) as u8) }
    #[inline]
    pub const fn word(self) -> u64 { self.0 as u64 }
}
impl core::ops::BitOr for Rights {
    type Output = Rights;
    #[inline]
    fn bitor(self, other: Rights) -> Rights { Rights(self.0 | other.0) }
}

/// Capability kind (seL4 `cap_tag_t`). The payload is the object-table id
/// (for object-backed caps) or core index (SchedControl) / port range.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ObjKind {
    Empty,
    Untyped(u64),
    Endpoint(u64),
    Notification(u64),
    Reply(u64),
    Tcb(u64),
    CNode(u64),
    Frame(u64),
    PageTable(u64),
    VSpace(u64),
    AsidControl,
    AsidPool(u64),
    IrqControl,
    IrqHandler(u64),
    Domain,
    SchedControl(u64),
    SchedContext(u64, u32), // (object id, size_bits)
    Vcpu(u64),
    EptPml4(u64),
    EptPdpt(u64),
    EptPd(u64),
    EptPt(u64),
    IoPortControl,
    IoPort(u64),
    IoPageTable(u64),
    IOSpace(u64),
    /// seL4 zombie capability: the target object (TCB or CNode id) whose
    /// embedded capability entries are being finalised one by one.
    Zombie(u64),
}

/// seL4 TCB embedded CNode (`cte_t` array at the start of the TCB object).
/// `TCB_CNODE_RADIX` = 4 -> 16 entries (`structures.h`: `TCB_CNODE_SIZE_BITS =
/// TCB_CNODE_RADIX + seL4_SlotBits`); MCS uses the first 5 indices:
/// CTable, VTable, Buffer, FaultHandler, TimeoutHandler.
pub const TCB_CNODE_RADIX: u8 = 4;
pub const TCB_CNODE_SLOTS: usize = 1 << TCB_CNODE_RADIX;
/// seL4 MCS TCB embedded slot indices (`enum tcb_cnode_index`).
pub const TCB_CTABLE: usize = 0;
pub const TCB_VTABLE: usize = 1;
pub const TCB_BUFFER: usize = 2;
pub const TCB_FAULT_HANDLER: usize = 3;
pub const TCB_TIMEOUT_HANDLER: usize = 4;
/// TCB kernel-side state region offset inside the TCB untyped object:
/// seL4 `TCB_OFFSET = BIT(TCB_SIZE_BITS)` = half the object (2 KiB for a
/// 4 KiB x86 TCB, 1 KiB for 2 KiB aarch64/riscv TCBs).
pub fn tcb_state_offset() -> usize {
    (1usize << crate::abi::TCB_BITS) / 2
}

#[derive(Clone, Copy)]
pub struct Cap {
    pub kind: ObjKind,
    pub rights: Rights,
    /// Endpoint / notification badge.
    pub badge: u64,
    /// CNode cap data (only meaningful for ObjKind::CNode).
    pub guard: u64,
    pub guard_size: u8,
    pub radix: u8,
    /// Global capability-instance id and derivation parent (MDB approximation).
    pub id: u64,
    pub parent_id: u64,
    /// Untyped cap free index (byte offset of next free object) and block size.
    pub free_index: u64,
    pub block_size: u8,
    pub is_device: bool,
    /// Mapping state for Frame / PageTable / VSpace / EPT / IO caps.
    pub mapped: bool,
    /// seL4 `cap_zombie_cap` data: `zombie_type` (0 = not a zombie,
    /// `ZOMBIE_TCB` = 0x7f (easyos internal; seL4 encodes ZombieTCB as BIT(wordRadix)), else the CNode radix) and remaining embedded
    /// capability entries (`zombie_n`). Only meaningful for ObjKind::Zombie.
    pub zombie_type: u8,
    pub zombie_n: u64,
    /// seL4 `capFMapType`: which mapping kind `mapped_asid` refers to
    /// (`MAP_NONE` / `MAP_VSPACE` / `MAP_EPT` / `MAP_IOSPACE`).
    pub map_type: u8,
    /// VSpace ASID, or for other map types the target object id (VSpace for a
    /// PageTable, EPT PML4 for an EPT mapping, IOSpace for a DMA mapping).
    pub mapped_asid: u64,
    pub mapped_vaddr: u64,
}

/// seL4 MappingType values for `Cap.map_type`.
pub const MAP_NONE: u8 = 0;
pub const MAP_VSPACE: u8 = 1;
pub const MAP_EPT: u8 = 2;
pub const MAP_IOSPACE: u8 = 3;

pub const EMPTY_CAP: Cap = Cap {
    kind: ObjKind::Empty,
    rights: Rights::NONE,
    badge: 0,
    guard: 0,
    guard_size: 0,
    radix: 0,
    id: 0,
    parent_id: 0,
    free_index: 0,
    block_size: 0,
    is_device: false,
    zombie_type: 0,
    zombie_n: 0,
    mapped: false,
    map_type: MAP_NONE,
    mapped_asid: 0,
    mapped_vaddr: 0,
};

/// seL4 `ZombieType_ZombieTCB` (BIT(wordRadix) folded into the 7-bit type).
pub const ZOMBIE_TCB: u8 = 0x7f;
/// seL4 TCB embedded CNode radix (`TCB_CNODE_RADIX`): 5 entries in MCS.
pub const ZOMBIE_TCB_RADIX: u8 = 4;
pub const TCB_EMBEDDED_ENTRIES: u64 = 5;

static NEXT_CAP_ID: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(1);
#[inline]
fn next_cap_id() -> u64 {
    NEXT_CAP_ID.fetch_add(1, core::sync::atomic::Ordering::Relaxed)
}
#[inline]
/// Predicate factory matching capabilities whose object id equals `id`.
pub fn obj_id_of_match(id: u64) -> impl Fn(ObjKind) -> bool {
    move |k| obj_id_of(k) == id
}

pub fn next_cap_id_pub() -> u64 { next_cap_id() }

impl Cap {
    pub const fn empty() -> Cap { EMPTY_CAP }

    #[inline]
    pub fn new(kind: ObjKind, rights: Rights, badge: u64) -> Cap {
        Cap {
            kind, rights, badge, guard: 0, guard_size: 0, radix: 0,
            id: next_cap_id(), parent_id: 0,
            free_index: 0, block_size: 0, is_device: false,
            zombie_type: 0, zombie_n: 0,
            mapped: false, map_type: MAP_NONE, mapped_asid: 0, mapped_vaddr: 0,
        }
    }

    /// Root-task style CNode cap: full CPtr width resolution.
    #[inline]
    pub fn cnode(id: u64, radix: u8, guard: u64, guard_size: u8) -> Cap {
        Cap {
            kind: ObjKind::CNode(id),
            rights: Rights::ALL,
            badge: 0,
            guard,
            guard_size,
            radix,
            id: next_cap_id(),
            parent_id: 0,
            free_index: 0, block_size: 0, is_device: false,
            zombie_type: 0, zombie_n: 0,
            mapped: false, map_type: MAP_NONE, mapped_asid: 0, mapped_vaddr: 0,
        }
    }

    /// seL4 `Zombie_new(number, type, ptr)`: a capability standing in for the
    /// final capability of a TCB/CNode while its embedded entries are deleted.
    pub fn zombie(ptr: u64, zombie_type: u8, number: u64) -> Cap {
        let mut c = EMPTY_CAP;
        c.kind = ObjKind::Zombie(ptr);
        c.rights = Rights::ALL;
        c.id = next_cap_id();
        c.zombie_type = zombie_type;
        c.zombie_n = number;
        c
    }

    #[inline]
    pub fn is_null(&self) -> bool { matches!(self.kind, ObjKind::Empty) }
    #[inline]
    pub fn can_send(&self) -> bool { self.rights.contains(Rights::WRITE) }
    #[inline]
    pub fn can_receive(&self) -> bool { self.rights.contains(Rights::READ) }
    #[inline]
    pub fn can_grant(&self) -> bool { self.rights.contains(Rights::GRANT) }
    #[inline]
    pub fn can_grant_reply(&self) -> bool { self.rights.contains(Rights::GRANT_REPLY) }
}

impl ObjKind {
    pub fn references(self, id: u64) -> bool {
        obj_id_of(self) == id && id != 0
    }
    pub fn is_arch(self) -> bool {
        matches!(self, ObjKind::Frame(_) | ObjKind::PageTable(_) | ObjKind::VSpace(_)
            | ObjKind::AsidControl | ObjKind::AsidPool(_) | ObjKind::Vcpu(_)
            | ObjKind::EptPml4(_) | ObjKind::EptPdpt(_) | ObjKind::EptPd(_) | ObjKind::EptPt(_)
            | ObjKind::IoPortControl | ObjKind::IoPort(_) | ObjKind::IoPageTable(_)
            | ObjKind::IOSpace(_))
    }
}

/// Object id behind a capability kind (0 for non-id kinds).
pub fn obj_id_of(k: ObjKind) -> u64 {
    match k {
        ObjKind::Untyped(x) | ObjKind::Endpoint(x) | ObjKind::Notification(x)
        | ObjKind::Reply(x) | ObjKind::Tcb(x) | ObjKind::CNode(x)
        | ObjKind::Frame(x) | ObjKind::PageTable(x) | ObjKind::VSpace(x)
        | ObjKind::AsidPool(x) | ObjKind::IrqHandler(x) | ObjKind::SchedContext(x, _)
        | ObjKind::Vcpu(x) | ObjKind::EptPml4(x) | ObjKind::EptPdpt(x)
        | ObjKind::EptPd(x) | ObjKind::EptPt(x) | ObjKind::IoPort(x)
        | ObjKind::IoPageTable(x) | ObjKind::IOSpace(x) => x,
        _ => 0,
    }
}

/// Maximum slots in the largest CNode (radix limit 20).
pub const MAX_CAP_SLOTS: usize = 1 << 20;
pub const MAX_SLOTS: usize = 4096;

/// A fixed-size CNode capability table: 2^bits slots.
///
/// seL4 model (`include/object/structures.h`): a CNode object is an array of
/// `cte_t` living *inside the CNode's untyped memory*. `slots` therefore points
/// at the object's own untyped base (`init_in_place`) for user-retyped CNodes;
/// only kernel-internal tables (root task bootstrap, before untyped handoff)
/// use a heap-backed `init`. `owned` tracks which kind owns the storage.
pub struct CapTable {
    slots: *mut Cap,
    pub bits: u8,
    pub owned: bool,
}

impl CapTable {
    pub const fn new() -> Self { CapTable { slots: core::ptr::null_mut(), bits: 0, owned: false } }

    /// seL4 `createObject(CNode)`: the capability slots are the object's own
    /// untyped memory, already zeroed by Untyped_Retype. No heap allocation.
    pub fn init_in_place(&mut self, base: u64, bits: u8) -> bool {
        if base == 0 || bits < 1 || bits > 20 { return false; }
        let n = 1usize << bits;
        if (base as usize) & (core::mem::align_of::<Cap>() - 1) != 0 { return false; }
        let p = base as *mut Cap;
        unsafe { for i in 0..n { core::ptr::write(p.add(i), EMPTY_CAP); } }
        self.slots = p;
        self.bits = bits;
        self.owned = false;
        true
    }

    pub fn init(&mut self, bits: u8) -> bool {
        if bits < 1 || bits > 20 { return false; }
        let n = 1usize << bits;
        let layout = match core::alloc::Layout::array::<Cap>(n) { Ok(l) => l, Err(_) => return false };
        let p = unsafe { alloc::alloc::alloc_zeroed(layout) as *mut Cap };
        if p.is_null() { return false; }
        unsafe { for i in 0..n { core::ptr::write(p.add(i), EMPTY_CAP); } }
        self.slots = p;
        self.bits = bits;
        self.owned = true;
        true
    }

    #[inline]
    pub fn capacity(&self) -> usize {
        if self.slots.is_null() { 0 } else { 1usize << (self.bits as usize) }
    }
    #[inline]
    pub fn slot_ref(&self, i: usize) -> Option<&Cap> {
        if self.slots.is_null() || i >= self.capacity() { None }
        else { Some(unsafe { &*self.slots.add(i) }) }
    }
    #[inline]
    pub fn slot_mut(&mut self, i: usize) -> Option<&mut Cap> {
        if self.slots.is_null() || i >= self.capacity() { None }
        else { Some(unsafe { &mut *self.slots.add(i) }) }
    }
    #[inline]
    pub fn get(&self, slot: usize) -> Option<Cap> {
        let c = *self.slot_ref(slot)?;
        if c.kind == ObjKind::Empty { None } else { Some(c) }
    }
    #[inline]
    pub fn get_raw(&self, slot: usize) -> Cap {
        self.slot_ref(slot).copied().unwrap_or(EMPTY_CAP)
    }
    #[inline]
    pub fn is_empty(&self, slot: usize) -> bool {
        self.slot_ref(slot).map(|c| c.kind == ObjKind::Empty).unwrap_or(true)
    }
    pub fn insert(&mut self, slot: usize, cap: Cap) -> bool {
        if self.is_empty(slot) {
            if let Some(m) = self.slot_mut(slot) { *m = cap; return true; }
        }
        false
    }
    pub fn mint_at(&mut self, slot: usize, kind: ObjKind, rights: Rights, badge: u64, parent_id: u64) -> bool {
        if self.is_empty(slot) {
            if let Some(m) = self.slot_mut(slot) {
                *m = Cap { kind, rights, badge, guard: 0, guard_size: 0, radix: 0,
                    id: next_cap_id(), parent_id, free_index: 0, block_size: 0, is_device: false,
                    zombie_type: 0, zombie_n: 0,
                    mapped: false, map_type: MAP_NONE, mapped_asid: 0, mapped_vaddr: 0 };
                return true;
            }
        }
        false
    }
    pub fn take(&mut self, slot: usize) -> Cap {
        let c = self.get_raw(slot);
        if let Some(m) = self.slot_mut(slot) { *m = EMPTY_CAP; }
        c
    }
    pub fn shift(&mut self, src: usize, dst: usize) -> bool {
        if src == dst { return !self.is_empty(src); }
        let c = self.take(src);
        if c.is_null() { return false; }
        if self.insert(dst, c) { true } else { let _ = self.insert(src, c); false }
    }
    pub fn swap(&mut self, a: usize, b: usize) -> bool {
        if a == b { return true; }
        if a >= self.capacity() || b >= self.capacity() { return false; }
        let ca = self.get_raw(a);
        let cb = self.get_raw(b);
        if let Some(m) = self.slot_mut(a) { *m = cb; }
        if let Some(m) = self.slot_mut(b) { *m = ca; }
        true
    }
    pub fn revoke_object(&mut self, id: u64) -> usize {
        let mut n = 0;
        for i in 0..self.capacity() {
            if let Some(c) = self.slot_ref(i).copied() {
                if c.kind != ObjKind::Empty && c.kind.references(id) {
                    if let Some(m) = self.slot_mut(i) { *m = EMPTY_CAP; }
                    n += 1;
                }
            }
        }
        n
    }
    pub fn revoke_ids(&mut self, ids: &[u64], root_id: u64) -> usize {
        let mut n = 0;
        for i in 0..self.capacity() {
            if let Some(c) = self.slot_ref(i).copied() {
                if c.kind != ObjKind::Empty && (c.id == root_id || ids.contains(&c.id)) {
                    if let Some(m) = self.slot_mut(i) { *m = EMPTY_CAP; }
                    n += 1;
                }
            }
        }
        n
    }
    pub fn first_free(&self) -> Option<usize> {
        for i in 0..self.capacity() { if self.is_empty(i) { return Some(i); } }
        None
    }
    pub fn find_contiguous(&self, count: usize) -> Option<usize> {
        if count == 0 { return None; }
        let cap = self.capacity();
        let mut run = 0usize;
        let mut start = 0usize;
        for i in 0..cap {
            if self.is_empty(i) {
                if run == 0 { start = i; }
                run += 1;
                if run == count { return Some(start); }
            } else { run = 0; }
        }
        None
    }
}

impl Drop for CapTable {
    fn drop(&mut self) {
        if self.owned && !self.slots.is_null() {
            let n = self.capacity();
            if let Ok(layout) = core::alloc::Layout::array::<Cap>(n) {
                unsafe { alloc::alloc::dealloc(self.slots as *mut u8, layout); }
            }
        }
        self.slots = core::ptr::null_mut();
        self.bits = 0;
        self.owned = false;
    }
}

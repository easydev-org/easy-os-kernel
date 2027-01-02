//! seL4 capability model: 16-byte tagged-union `cap_t` + 16-byte MDB node.
//!
//! Mirrors `include/object/structures_64.bf`, the arch `structures.bf`
//! files and the generated bitfield accessors from seL4's `bitfield_gen.py`.
//! A capability is exactly two 64-bit words:
//!   * word 0: payload low bits + `capType` in bits 59..63 (5 bits);
//!   * word 1: payload high bits (badge, CNode guard, frame base pointer...).
//! `Cte` = `cap_t` (16 B) + `mdb_node_t` (16 B) = 32 B = `1 << SLOT_BITS`,
//! so a CNode object's `2^(radix + SlotBits)` untyped bytes hold exactly
//! `2^radix` capability slots (seL4 `cte_size_sane`).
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

/// seL4 `capType` 5-bit enum (`tagged_union cap` in structures_64.bf and the
/// arch structures.bf files; even = arch-independent, odd = arch cap).
pub mod captype {
    pub const NULL: u64 = 0;
    pub const UNTYPED: u64 = 2;
    pub const ENDPOINT: u64 = 4;
    pub const NOTIFICATION: u64 = 6;
    pub const REPLY: u64 = 8;
    pub const CNODE: u64 = 10;
    pub const THREAD: u64 = 12;
    pub const IRQ_CONTROL: u64 = 14;
    pub const IRQ_HANDLER: u64 = 16;
    pub const ZOMBIE: u64 = 18;
    pub const DOMAIN: u64 = 20;
    pub const SCHED_CONTEXT: u64 = 22;
    pub const SCHED_CONTROL: u64 = 24;

    // Arch caps (x86_64)
    pub const FRAME: u64 = 1;
    pub const PAGE_TABLE: u64 = 3;
    pub const PAGE_DIRECTORY: u64 = 5;
    pub const PDPT: u64 = 7;
    pub const PML4: u64 = 9;
    pub const ASID_CONTROL: u64 = 11;
    pub const ASID_POOL: u64 = 13;
    pub const IO_SPACE: u64 = 15;
    pub const IO_PAGE_TABLE: u64 = 17;
    pub const IO_PORT: u64 = 19;
    pub const VCPU: u64 = 21;
    pub const EPT_PT: u64 = 23;
    pub const EPT_PD: u64 = 25;
    pub const EPT_PDPT: u64 = 27;
    pub const EPT_PML4: u64 = 29;
    pub const IO_PORT_CONTROL: u64 = 31;
    /// x86 PML4 / aarch64 VSpace root cap tag (both 9; riscv has no separate
    /// vspace cap: the root is a page_table_cap, tag 3).
    pub const VSPACE: u64 = PML4;
}

/// seL4 `isArchCap`: odd cap type.
#[inline]
pub const fn is_arch_cap_type(t: u64) -> bool { (t & 1) == 1 }

/// `seL4_CapType` names (for debugging/tests only).
pub const EMPTY_CAP: Cap = Cap { words: [0, 0] };

/// seL4 `cap_t`: a tagged union of exactly two 64-bit words.
#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub struct Cap {
    pub words: [u64; 2],
}

/// seL4 `ZombieType_ZombieTCB` (BIT(wordRadix) = 1 << 6 = 0x40).  For a
/// CNode zombie the 7-bit type field holds the CNode radix.
pub const ZOMBIE_TCB: u8 = 0x40;
/// seL4 TCB embedded CNode (`TCB_CNODE_RADIX`): 4 -> 16 `cte_t`s at the start
/// of the TCB object; MCS uses indices 0..=4.
pub const TCB_CNODE_RADIX: u8 = 4;
pub const TCB_CNODE_SLOTS: usize = 1 << TCB_CNODE_RADIX;
pub const TCB_CTABLE: usize = 0;
pub const TCB_VTABLE: usize = 1;
pub const TCB_BUFFER: usize = 2;
pub const TCB_FAULT_HANDLER: usize = 3;
pub const TCB_TIMEOUT_HANDLER: usize = 4;
/// Number of TCB embedded CNode entries covered by a TCB zombie
/// (`tcbArchCNodeEntries` = 5 in MCS: CTable, VTable, Buffer, FaultHandler,
/// TimeoutHandler).
pub const TCB_EMBEDDED_ENTRIES: u64 = 5;
/// `MASK(TCB_CNODE_RADIX)` used by seL4 `Zombie_new` for TCB zombies.
pub const TCB_ZOMBIE_BITS: u64 = TCB_CNODE_RADIX as u64;

/// Offset of the TCB kernel-state region inside the TCB's untyped object.
///
/// seL4 places `tcb_t` at `TCB_OFFSET = BIT(TCB_SIZE_BITS)` (half the object)
/// and requires `BIT(TCB_SIZE_BITS) >= sizeof(tcb_t)`. easyos's state region
/// also carries the debug name / VCPU / EPT binding / FPU state; on aarch64
/// (`seL4_TCBBits = 11`, 2 KiB object) that exceeds 1 KiB, so the region is
/// placed directly after the embedded `cte_t[TCB_CNODE_SLOTS]` array
/// (512 bytes). The compile-time assert below guarantees it stays inside the
/// object on all three architectures.
pub const fn tcb_state_offset() -> usize {
    TCB_CNODE_SLOTS * core::mem::size_of::<Cte>()
}

/// Offset of the TCB object's own bookkeeping `Entry` record inside the TCB
/// untyped memory: the last 64 bytes of the object page (after the state
/// region). The TCB's object id (seL4 object pointer) is this address.
pub const fn tcb_entry_offset() -> usize {
    // Reserve a fixed 64-byte slot at the top of the TCB page (the Entry
    // record is <= 64 B; the hash key granularity is 64 bytes).
    (1usize << crate::abi::TCB_BITS) - 64
}

// ---------------------------------------------------------------------------
// Per-arch capability bit layout (generated from seL4 structures.bf).
// ---------------------------------------------------------------------------

// ---- common ----
/// cnode_cap: word0 = [type:5][guardSize:6][radix:6][ptr:47 (bits 1..47)]
const CNODE_RADIX_SHIFT: u32 = 47;
const CNODE_GUARDSIZE_SHIFT: u32 = 53;
/// endpoint_cap / notification_cap: word0 = [type:5][flags:4][ptr:55?],
/// word1 = badge.  (x86/aarch64: ptr is bits 0..48, flags at 55..59;
/// riscv: ptr is 39 bits, flags stored elsewhere; use per-arch helpers.)
const EP_FLAGS_SHIFT: u32 = 55;
/// untyped_cap: word0 = [type:5][ptr:59], word1 = [freeIndex:48 at 16][isDevice:1 @6][blockSize:6]
const UNTYPED_BLOCKSIZE_MASK: u64 = 0x3f;
const UNTYPED_ISDEVICE_SHIFT: u32 = 6;
const UNTYPED_FREEINDEX_SHIFT: u32 = 16;
/// zombie_cap: word0 = [type:5][zombieType:7 @0], word1 = zombieID
const ZOMBIE_TYPE_MASK: u64 = 0x7f;
/// thread_cap: word0 = [type:5][tcbPtr:59]
/// frame_cap (x86): word0 = [type:5][size:2 @57][mapType:2 @55][mappedAddress:48 @7][vmRights:2 @5][isDevice:1 @4]
///               word1 = [asid:16 @48][basePtr:48 @0]
/// frame_cap (aarch64): word0 = [type:5][size:2 @57][mappedAddress:48 @9][vmRights:2 @7][isDevice:1 @6]
///               word1 = [asid:16 @48][basePtr:48 @0]
/// frame_cap (riscv): word0 = [type:5][size:2 @57][vmRights:2 @55][isDevice:1 @54][mappedAddress:39 @0]
///               word1 = [asid:16 @48][basePtr:39 @9]
/// page_table_cap (x86): word0 = [type:5][isMapped:1 @49][mappedAddress:28 @21], word1 = [asid:12 @48][basePtr:48]
/// page_table/directory/pdpt caps differ only in mappedAddress width.
/// pml4_cap: word0 = [type:5][isMapped:1 @58][asid:12 @0], word1 = basePtr
/// vspace_cap (arm): word0 = [type:5][isMapped:1 @58], word1 = [asid:16 @48][basePtr:48]
/// sched_context_cap: word0 = [type:5], word1 = [scPtr:48 @16][sizeBits:6 @10]
/// sched_control_cap: word1 = core
/// asid_pool_cap: word0 = [type:5][asidBase:12/16 @47/43][pool:37 @11/... ]
/// irq_handler_cap: word1 = irq (SMP: full word; !SMP: 12 bits)
/// io_port_cap: word0 = [type:5][first:16 @40][last:16 @24][vpid:16 @0]
/// io_space_cap: word0 = [type:5][domainID:16 @43][pciDevice:16 @27]
/// io_page_table_cap: word0 = [type:5][isMapped:1 @52][level:4 @48][mappedAddress:48 @0]
///                    word1 = [ioasid:16 @48][basePtr:48 @0]
/// ept_pt_cap: word0 = [type:5][mappedAddress:28 @21][asid:16 @0], word1 = basePtr
/// ept_pd_cap: mappedAddress:20 @21; ept_pdpt_cap: mappedAddress:18 @21;
/// ept_pml4_cap: word0 = [type:5][isMapped:1 @58][asid:16 @0], word1 = basePtr
/// vcpu_cap: word0 = [type:5][vcpup:59] / word1 holds low bits

/// seL4 `MappingType` values for x86 frame caps.
pub const MAP_NONE: u8 = 0;
pub const MAP_VSPACE: u8 = 1;
pub const MAP_IOSPACE: u8 = 2;
pub const MAP_EPT: u8 = 3;

// seL4 VM rights (capFVMRights): 0 = kernel-only, 1 = read-only, 2 = read-write.
pub const VM_RIGHTS_NONE: u64 = 0;
pub const VM_RIGHTS_READ: u64 = 1;
pub const VM_RIGHTS_RW: u64 = 2;

// ---------------------------------------------------------------------------
// Host-object identity helpers.
//
// seL4 capabilities store object *pointers* in their payloads; easyos keeps
// Entry addresses (`&Entry as u64`) as object tokens (seL4 object-pointer model).
// accessors below therefore return the object pointer (Entry address), while
// the enclosing `Cte`/`CapTable` resolves ids to objects exactly like
// `CTE_PTR` resolves a pointer in seL4.
// ---------------------------------------------------------------------------

impl Cap {
    #[inline]
    pub const fn from_words(w0: u64, w1: u64) -> Cap { Cap { words: [w0, w1] } }
    #[inline]
    pub const fn words(&self) -> (u64, u64) { (self.words[0], self.words[1]) }
    #[inline]
    pub const fn cap_type(&self) -> u64 { (self.words[0] >> 59) & 0x1f }
    #[inline]
    pub const fn is_null(&self) -> bool { self.cap_type() == captype::NULL }
    #[inline]
    pub fn is_arch(&self) -> bool { is_arch_cap_type(self.cap_type()) }

    /// Build a `cap_t` from a type tag and two payload words (arch helpers
    /// below pack the payload fields exactly as the bitfield generator does).
    #[inline]
    fn pack(tag: u64, w0: u64, w1: u64) -> Cap {
        Cap { words: [(w0 & !(0x1f << 59)) | ((tag & 0x1f) << 59), w1] }
    }

    // ---- null / untyped / endpoint / notification / reply / thread / cnode ----

    pub const fn null() -> Cap { Cap { words: [0, 0] } }

    #[inline]
    pub fn untyped(base: u64, block_size: u8, is_device: bool, free_index: u64) -> Cap {
        Cap::pack(captype::UNTYPED, pptr_encode(base),
            ((free_index & 0xffff_ffff_ffff) << UNTYPED_FREEINDEX_SHIFT)
            | ((is_device as u64) << UNTYPED_ISDEVICE_SHIFT)
            | (block_size as u64 & UNTYPED_BLOCKSIZE_MASK))
    }
    #[inline] pub fn untyped_ptr(&self) -> u64 { pptr_decode(self.words[0]) }
    #[inline] pub fn untyped_free_index(&self) -> u64 { (self.words[1] >> UNTYPED_FREEINDEX_SHIFT) & 0xffff_ffff_ffff }
    #[inline] pub fn untyped_block_size(&self) -> u8 { (self.words[1] & UNTYPED_BLOCKSIZE_MASK) as u8 }
    #[inline] pub fn untyped_is_device(&self) -> bool { (self.words[1] >> UNTYPED_ISDEVICE_SHIFT) & 1 != 0 }
    #[inline]
    pub fn untyped_set_free_index(self, fi: u64) -> Cap {
        let w1 = (self.words[1] & !(0xffff_ffff_ffff << UNTYPED_FREEINDEX_SHIFT))
            | ((fi & 0xffff_ffff_ffff) << UNTYPED_FREEINDEX_SHIFT);
        Cap { words: [self.words[0], w1] }
    }
    #[inline]
    pub fn untyped_set_block_size(self, bs: u8) -> Cap {
        let w1 = (self.words[1] & !UNTYPED_BLOCKSIZE_MASK) | (bs as u64 & UNTYPED_BLOCKSIZE_MASK);
        Cap { words: [self.words[0], w1] }
    }
    #[inline]
    pub fn untyped_set_device(self, dev: bool) -> Cap {
        let w1 = (self.words[1] & !(1 << UNTYPED_ISDEVICE_SHIFT)) | ((dev as u64) << UNTYPED_ISDEVICE_SHIFT);
        Cap { words: [self.words[0], w1] }
    }

    #[inline]
    pub fn endpoint(ep: u64, badge: u64, rights: Rights) -> Cap {
        let f = (rights.0 as u64) << EP_FLAGS_SHIFT;
        Cap::pack(captype::ENDPOINT, pptr_encode(ep) | f, badge)
    }
    #[inline] pub fn endpoint_ptr(&self) -> u64 { pptr_decode(self.words[0]) }
    #[inline] pub fn endpoint_badge(&self) -> u64 { self.words[1] }

    #[inline]
    pub fn notification(ntfn: u64, badge: u64, rights: Rights) -> Cap {
        // notification_cap: bit 57 = CanSend, bit 58 = CanReceive
        let f = ((rights.contains(Rights::READ) as u64) << 58)
              | ((rights.contains(Rights::WRITE) as u64) << 57);
        Cap::pack(captype::NOTIFICATION, pptr_encode(ntfn) | f, badge)
    }
    #[inline] pub fn notification_ptr(&self) -> u64 { pptr_decode(self.words[0]) }
    #[inline] pub fn notification_badge(&self) -> u64 { self.words[1] }

    #[inline]
    pub fn reply(ptr: u64) -> Cap { Cap::pack(captype::REPLY, 0, ptr) }
    #[inline] pub fn reply_ptr(&self) -> u64 { self.words[1] }

    #[inline]
    pub fn thread(tcb: u64) -> Cap { Cap::pack(captype::THREAD, pptr_encode(tcb), 0) }
    #[inline] pub fn thread_ptr(&self) -> u64 { pptr_decode(self.words[0]) }

    #[inline]
    pub fn cnode(id: u64, radix: u8, guard: u64, guard_size: u8) -> Cap {
        // seL4 cnode_cap: field_ptr(1) capCNodePtr 47 bits = ptr >> 1.
        let idbits = (id & 0xffff_ffff_fffe) >> 1;
        let w0 = ((radix as u64 & 0x3f) << CNODE_RADIX_SHIFT)
            | ((guard_size as u64 & 0x3f) << CNODE_GUARDSIZE_SHIFT)
            | idbits;
        let w1 = guard;
        Cap::pack(captype::CNODE, w0, w1)
    }
    #[inline] pub fn cnode_ptr(&self) -> u64 { pptr_decode((self.words[0] & 0x7fff_ffff_ffff) << 1) }
    #[inline] pub fn cnode_radix(&self) -> u8 { ((self.words[0] >> CNODE_RADIX_SHIFT) & 0x3f) as u8 }
    #[inline] pub fn cnode_guard_size(&self) -> u8 { ((self.words[0] >> CNODE_GUARDSIZE_SHIFT) & 0x3f) as u8 }
    #[inline] pub fn cnode_guard(&self) -> u64 { self.words[1] }
    #[inline]
    pub fn cnode_set_guard(self, guard: u64, guard_size: u8) -> Cap {
        let w0 = (self.words[0] & !(0x3f << CNODE_GUARDSIZE_SHIFT))
            | ((guard_size as u64 & 0x3f) << CNODE_GUARDSIZE_SHIFT);
        Cap { words: [w0, guard] }
    }

    #[inline]
    pub fn zombie(id: u64, zombie_type: u8, number: u64) -> Cap {
        // seL4 Zombie_new: capZombieType stores the type (TCB = 0x40) in
        // word0 bits 0..6; capZombieID (word1) holds the object pointer with
        // `number` in its low MASK(bits+1) bits (the pointer is aligned to
        // the zombie's slot size).
        let bits = if zombie_type == ZOMBIE_TCB { TCB_CNODE_RADIX as u32 } else { zombie_type as u32 };
        let mask = (1u64 << (bits + 1)) - 1;
        let zid = (id & !mask) | (number & mask);
        Cap::pack(captype::ZOMBIE, zombie_type as u64 & ZOMBIE_TYPE_MASK, zid)
    }
    #[inline] pub fn zombie_type(&self) -> u8 { (self.words[0] & ZOMBIE_TYPE_MASK) as u8 }
    #[inline] pub fn zombie_id(&self) -> u64 { self.words[1] }
    #[inline] pub fn zombie_bits(&self) -> u32 {
        let t = self.zombie_type();
        if t == ZOMBIE_TCB as u8 { TCB_CNODE_RADIX as u32 } else { t as u32 }
    }
    #[inline] pub fn zombie_number(&self) -> u64 {
        let r = self.zombie_bits();
        self.zombie_id() & ((1u64 << (r + 1)) - 1)
    }
    /// seL4 cap_zombie_cap_get_capZombiePtr: pointer bits of capZombieID.
    #[inline] pub fn zombie_ptr(&self) -> u64 {
        let r = self.zombie_bits();
        self.zombie_id() & !((1u64 << (r + 1)) - 1)
    }
    #[inline] pub fn zombie_obj_id(&self) -> u64 { self.zombie_ptr() }
    #[inline]
    pub fn zombie_set_number(self, n: u64) -> Cap {
        let r = self.zombie_bits();
        let mask = (1u64 << (r + 1)) - 1;
        Cap { words: [self.words[0], (self.words[1] & !mask) | (n & mask)] }
    }

    #[inline] pub fn irq_control() -> Cap { Cap::pack(captype::IRQ_CONTROL, 0, 0) }
    #[inline] pub fn irq_handler(irq: u64) -> Cap { Cap::pack(captype::IRQ_HANDLER, 0, irq) }
    #[inline] pub fn irq_handler_irq(&self) -> u64 { self.words[1] }
    /// easyos keys IrqHandler objects by object id (seL4's cap carries only
    /// the IRQ line; its word0 is padding in !SMP builds).
    #[inline] pub fn irq_handler_obj(&self) -> u64 { self.words[0] & 0x003f_ffff_ffff_ffff }
    #[inline] pub fn irq_handler_with_obj(irq: u64, obj: u64) -> Cap {
        Cap::pack(captype::IRQ_HANDLER, obj & 0x003f_ffff_ffff_ffff, irq)
    }
    #[inline] pub fn domain() -> Cap { Cap::pack(captype::DOMAIN, 0, 0) }
    #[inline] pub fn sched_context(id: u64, size_bits: u8) -> Cap {
        let w1 = (pptr_encode(id) << 16) | ((size_bits as u64 & 0x3f) << 10);
        Cap::pack(captype::SCHED_CONTEXT, 0, w1)
    }
    #[inline] pub fn sched_context_ptr(&self) -> u64 { pptr_decode(self.words[1] >> 16) }
    #[inline] pub fn sched_context_size_bits(&self) -> u8 { ((self.words[1] >> 10) & 0x3f) as u8 }
    #[inline]
    pub fn sched_context_set_size_bits(self, sz: u8) -> Cap {
        let w1 = (self.words[1] & !(0x3f << 10)) | ((sz as u64 & 0x3f) << 10);
        Cap { words: [self.words[0], w1] }
    }
    #[inline] pub fn sched_control(core: u64) -> Cap { Cap::pack(captype::SCHED_CONTROL, 0, core) }
    #[inline] pub fn sched_control_core(&self) -> u64 { self.words[1] }

    // ---- arch caps ----

    #[inline]
    pub fn asid_control() -> Cap { Cap::pack(captype::ASID_CONTROL, 0, 0) }

    #[inline]
    pub fn asid_pool(base: u64, id: u64) -> Cap {
        // seL4 x86_64 asid_pool_cap: capASIDBase 12 bits @47, capASIDPool
        // (field_high, 37 bits = ptr >> 11) @11.
        let w0 = ((base & 0xfff) << 47) | ((id & 0xffff_ffff_f800) >> 11);
        Cap::pack(captype::ASID_POOL, w0, 0)
    }
    #[inline] pub fn asid_pool_base(&self) -> u64 { (self.words[0] >> 47) & 0xfff }
    #[inline] pub fn asid_pool_ptr(&self) -> u64 { pptr_decode((self.words[0] & 0x1fffffffff) << 11) }

    #[inline]
    #[allow(unused_variables)]
    pub fn frame(id: u64, size: u64, vm_rights: u64, is_device: bool, map_type: u64,
                 mapped_asid: u64, mapped_addr: u64) -> Cap {
        #[cfg(target_arch = "x86_64")]
        {
            let w0 = ((size & 0x3) << 57)
                | ((map_type & 0x3) << 55)
                | ((mapped_addr & 0x0000_ffff_ffff_ffff) << 7)
                | ((vm_rights & 0x3) << 5)
                | ((is_device as u64) << 4);
            let w1 = ((mapped_asid & 0xffff) << 48) | (id & 0x0000_ffff_ffff_ffff);
            Cap::pack(captype::FRAME, w0, w1)
        }
        #[cfg(target_arch = "aarch64")]
        {
            let w0 = ((size & 0x3) << 57)
                | ((mapped_addr & 0x0000_ffff_ffff_ffff) << 9)
                | ((vm_rights & 0x3) << 7)
                | ((is_device as u64) << 6);
            let w1 = ((mapped_asid & 0xffff) << 48) | (id & 0x0000_ffff_ffff_ffff);
            Cap::pack(captype::FRAME, w0, w1)
        }
        #[cfg(target_arch = "riscv64")]
        {
            let w0 = ((size & 0x3) << 57)
                | ((vm_rights & 0x3) << 55)
                | ((is_device as u64) << 54)
                | (mapped_addr & 0x7f_ffff_ffff);
            let w1 = ((mapped_asid & 0xffff) << 48) | (id & 0x7f_ffff_ffff);
            Cap::pack(captype::FRAME, w0, w1)
        }
    }
    #[inline] pub fn frame_size(&self) -> u64 { (self.words[0] >> 57) & 0x3 }
    #[inline] pub fn frame_vm_rights(&self) -> u64 {
        #[cfg(target_arch = "x86_64")]
        { (self.words[0] >> 5) & 0x3 }
        #[cfg(target_arch = "aarch64")]
        { (self.words[0] >> 7) & 0x3 }
        #[cfg(target_arch = "riscv64")]
        { (self.words[0] >> 55) & 0x3 }
    }
    #[inline] pub fn frame_is_device(&self) -> bool {
        #[cfg(target_arch = "x86_64")] { (self.words[0] >> 4) & 1 != 0 }
        #[cfg(target_arch = "aarch64")] { (self.words[0] >> 6) & 1 != 0 }
        #[cfg(target_arch = "riscv64")] { (self.words[0] >> 54) & 1 != 0 }
    }
    #[inline] pub fn frame_map_type(&self) -> u8 {
        #[cfg(target_arch = "x86_64")] { ((self.words[0] >> 55) & 0x3) as u8 }
        #[cfg(not(target_arch = "x86_64"))] { if self.frame_mapped_asid() != 0 { MAP_VSPACE } else { MAP_NONE } }
    }
    #[inline] pub fn frame_mapped_asid(&self) -> u64 { (self.words[1] >> 48) & 0xffff }
    #[inline] pub fn frame_mapped_addr(&self) -> u64 {
        #[cfg(target_arch = "x86_64")] { (self.words[0] >> 7) & 0x0000_ffff_ffff_ffff }
        #[cfg(target_arch = "aarch64")] { (self.words[0] >> 9) & 0x0000_ffff_ffff_ffff }
        #[cfg(target_arch = "riscv64")] { self.words[0] & 0x7f_ffff_ffff }
    }
    #[inline] pub fn frame_base(&self) -> u64 {
        #[cfg(target_arch = "riscv64")] { pptr_decode(self.words[1]) }
        #[cfg(not(target_arch = "riscv64"))] { pptr_decode(self.words[1]) }
    }
    /// Set the frame base address (object id).
    #[inline]
    pub fn frame_set_base(self, id: u64) -> Cap {
        #[cfg(target_arch = "riscv64")]
        { let w1 = (self.words[1] & !0x7f_ffff_ffff) | pptr_encode(id); Cap { words: [self.words[0], w1] } }
        #[cfg(not(target_arch = "riscv64"))]
        { let w1 = (self.words[1] & !0x0000_ffff_ffff_ffff) | pptr_encode(id); Cap { words: [self.words[0], w1] } }
    }
    #[inline]
    pub fn frame_set_size(self, size: u64) -> Cap {
        let w0 = (self.words[0] & !(0x3 << 57)) | ((size & 0x3) << 57);
        Cap { words: [w0, self.words[1]] }
    }
    #[inline]
    pub fn frame_set_vm_rights(self, r: u64) -> Cap {
        let s: u32 = {
            #[cfg(target_arch = "x86_64")] { 5 }
            #[cfg(target_arch = "aarch64")] { 7 }
            #[cfg(target_arch = "riscv64")] { 55 }
        };
        let w0 = (self.words[0] & !(0x3 << s)) | ((r & 0x3) << s);
        Cap { words: [w0, self.words[1]] }
    }
    #[inline]
    pub fn frame_set_is_device(self, dev: bool) -> Cap {
        let s: u32 = {
            #[cfg(target_arch = "x86_64")] { 4 }
            #[cfg(target_arch = "aarch64")] { 6 }
            #[cfg(target_arch = "riscv64")] { 54 }
        };
        let w0 = (self.words[0] & !(1 << s)) | ((dev as u64) << s);
        Cap { words: [w0, self.words[1]] }
    }
    #[inline]
    pub fn frame_set_map_type(self, mt: u8) -> Cap {
        #[cfg(target_arch = "x86_64")]
        { let w0 = (self.words[0] & !(0x3 << 55)) | (((mt as u64) & 0x3) << 55); Cap { words: [w0, self.words[1]] } }
        #[cfg(not(target_arch = "x86_64"))]
        { let _ = mt; self }
    }
    #[inline]
    pub fn frame_set_mapped_asid(self, asid: u64) -> Cap {
        let w1 = (self.words[1] & !(0xffff << 48)) | ((asid & 0xffff) << 48);
        Cap { words: [self.words[0], w1] }
    }
    #[inline]
    pub fn frame_set_mapped_addr(self, addr: u64) -> Cap {
        #[cfg(target_arch = "x86_64")]
        { let w0 = (self.words[0] & !(0x0000_ffff_ffff_ffff << 7)) | ((addr & 0x0000_ffff_ffff_ffff) << 7); Cap { words: [w0, self.words[1]] } }
        #[cfg(target_arch = "aarch64")]
        { let w0 = (self.words[0] & !(0x0000_ffff_ffff_ffff << 9)) | ((addr & 0x0000_ffff_ffff_ffff) << 9); Cap { words: [w0, self.words[1]] } }
        #[cfg(target_arch = "riscv64")]
        { let w0 = (self.words[0] & !0x7f_ffff_ffff) | (addr & 0x7f_ffff_ffff); Cap { words: [w0, self.words[1]] } }
    }
    #[inline]
    pub fn frame_clear_mapping(self) -> Cap {
        self.frame_set_mapped_asid(0).frame_set_mapped_addr(0).frame_set_map_type(MAP_NONE)
    }

    /// PageTable/VSpace root caps:
    ///  x86_64: page_table_cap (PT=3, PD=5, PDPT=7) and pml4_cap (9).
    ///  aarch64: page_table_cap (3) and vspace_cap (9).
    ///  riscv64: page_table_cap (3) is also the root vspace.
    #[inline]
    pub fn page_table(id: u64, level: u8, is_mapped: bool, asid: u64, mapped_addr: u64) -> Cap {
        match level {
            1 => Cap::page_table_l1(id, is_mapped, asid, mapped_addr),
            2 => Cap::page_table_l2(id, is_mapped, asid, mapped_addr),
            _ => Cap::page_table_l3(id, is_mapped, asid, mapped_addr),
        }
    }
    fn page_table_l3(id: u64, is_mapped: bool, asid: u64, mapped_addr: u64) -> Cap {
        #[cfg(target_arch = "x86_64")]
        {
            let w0 = ((is_mapped as u64) << 49) | ((mapped_addr & 0xffff_fff0_0000) << 1);
            let w1 = ((asid & 0xfff) << 48) | (id & 0x0000_ffff_ffff_ffff);
            Cap::pack(captype::PAGE_TABLE, w0, w1)
        }
        #[cfg(target_arch = "aarch64")]
        {
            let w0 = ((is_mapped as u64) << 48) | (mapped_addr & 0xffff_fff0_0000);
            let w1 = ((asid & 0xffff) << 48) | (id & 0x0000_ffff_ffff_ffff);
            Cap::pack(captype::PAGE_TABLE, w0, w1)
        }
        #[cfg(target_arch = "riscv64")]
        {
            let w0 = ((is_mapped as u64) << 39) | (mapped_addr & 0x7f_ffff_ffff);
            let w1 = ((asid & 0xffff) << 48) | (id & 0x7f_ffff_ffff);
            Cap::pack(captype::PAGE_TABLE, w0, w1)
        }
    }
    fn page_table_l2(id: u64, is_mapped: bool, asid: u64, mapped_addr: u64) -> Cap {
        #[cfg(target_arch = "x86_64")]
        {
            let w0 = ((is_mapped as u64) << 49) | ((mapped_addr & 0xffff_fff8_0000) << 1);
            let w1 = ((asid & 0xfff) << 48) | (id & 0x0000_ffff_ffff_ffff);
            Cap::pack(captype::PAGE_DIRECTORY, w0, w1)
        }
        #[cfg(not(target_arch = "x86_64"))]
        { let _ = is_mapped; Cap::page_table_l3(id, false, asid, mapped_addr) }
    }
    fn page_table_l1(id: u64, is_mapped: bool, asid: u64, mapped_addr: u64) -> Cap {
        #[cfg(target_arch = "x86_64")]
        {
            let w0 = ((is_mapped as u64) << 58) | ((mapped_addr & 0xffff_ffc0_0000) << 10);
            let w1 = ((asid & 0xfff) << 48) | (id & 0x0000_ffff_ffff_ffff);
            Cap::pack(captype::PDPT, w0, w1)
        }
        #[cfg(not(target_arch = "x86_64"))]
        { let _ = is_mapped; Cap::page_table_l3(id, false, asid, mapped_addr) }
    }
    #[inline] pub fn page_table_is_mapped(&self) -> bool {
        #[cfg(target_arch = "x86_64")] { match self.cap_type() { captype::PAGE_TABLE => (self.words[0] >> 49) & 1 != 0, captype::PAGE_DIRECTORY => (self.words[0] >> 49) & 1 != 0, captype::PDPT => (self.words[0] >> 58) & 1 != 0, _ => false } }
        #[cfg(target_arch = "aarch64")] { (self.words[0] >> 48) & 1 != 0 }
        #[cfg(target_arch = "riscv64")] { (self.words[0] >> 39) & 1 != 0 }
    }
    #[inline] pub fn page_table_mapped_asid(&self) -> u64 {
        #[cfg(target_arch = "x86_64")] { (self.words[1] >> 48) & 0xfff }
        #[cfg(not(target_arch = "x86_64"))] { (self.words[1] >> 48) & 0xffff }
    }
    #[inline] pub fn page_table_mapped_addr(&self) -> u64 {
        #[cfg(target_arch = "x86_64")] {
            match self.cap_type() {
                captype::PAGE_DIRECTORY => (self.words[0] & 0x1ffffc0000000) >> 1,
                captype::PDPT => (self.words[0] & 0x3ff000000000000) >> 10,
                _ => (self.words[0] & 0x1ffffffe00000) >> 1,
            }
        }
        #[cfg(target_arch = "aarch64")] { self.words[0] & 0xfffffff00000 }
        #[cfg(target_arch = "riscv64")] { self.words[0] & 0x7f_ffff_ffff }
    }
    #[inline] pub fn page_table_base(&self) -> u64 {
        #[cfg(target_arch = "riscv64")] { pptr_decode(self.words[1]) }
        #[cfg(not(target_arch = "riscv64"))] { pptr_decode(self.words[1]) }
    }
    #[inline]
    pub fn page_table_set_mapped(self, is_mapped: bool, asid: u64, addr: u64) -> Cap {
        match self.cap_type() {
            captype::PAGE_DIRECTORY => {
                // x86 page_directory_cap: isMapped @49, mappedAddress bits 21..39
                let w0 = (self.words[0] & !((1u64 << 49) | 0x1ffffc0000000))
                    | ((is_mapped as u64) << 49) | ((addr << 1) & 0x1ffffc0000000);
                let w1 = (self.words[1] & !(0xfff << 48)) | ((asid & 0xfff) << 48);
                Cap { words: [w0, w1] }
            }
            captype::PDPT => {
                // x86 pdpt_cap: isMapped @58, mappedAddress bits 40..49
                let w0 = (self.words[0] & !((1u64 << 58) | 0x3ff000000000000))
                    | ((is_mapped as u64) << 58) | ((addr << 10) & 0x3ff000000000000);
                let w1 = (self.words[1] & !(0xfff << 48)) | ((asid & 0xfff) << 48);
                Cap { words: [w0, w1] }
            }
            captype::VSPACE => self.vspace_set_mapped(is_mapped, asid),
            _ => {
                #[cfg(target_arch = "x86_64")]
                {
                    // x86 page_table_cap: isMapped @49, mappedAddress bits 21..49
                    let w0 = (self.words[0] & !((1u64 << 49) | 0x1ffffffe00000))
                        | ((is_mapped as u64) << 49) | ((addr << 1) & 0x1ffffffe00000);
                    let w1 = (self.words[1] & !(0xfff << 48)) | ((asid & 0xfff) << 48);
                    Cap { words: [w0, w1] }
                }
                #[cfg(target_arch = "aarch64")]
                {
                    let w0 = (self.words[0] & !((1u64 << 48) | 0xfffffff00000))
                        | ((is_mapped as u64) << 48) | (addr & 0xfffffff00000);
                    let w1 = (self.words[1] & !(0xffff << 48)) | ((asid & 0xffff) << 48);
                    Cap { words: [w0, w1] }
                }
                #[cfg(target_arch = "riscv64")]
                {
                    let w0 = (self.words[0] & !((1u64 << 39) | 0x7f_ffff_ffff))
                        | ((is_mapped as u64) << 39) | (addr & 0x7f_ffff_ffff);
                    let w1 = (self.words[1] & !(0xffff << 48)) | ((asid & 0xffff) << 48);
                    Cap { words: [w0, w1] }
                }
            }
        }
    }
    #[inline]
    pub fn page_table_clear_mapping(self) -> Cap {
        match self.cap_type() {
            captype::PAGE_DIRECTORY => {
                let w0 = self.words[0] & !((1u64 << 49) | 0x1ffffc0000000);
                Cap { words: [w0, self.words[1] & !(0xfff << 48)] }
            }
            captype::PDPT => {
                let w0 = self.words[0] & !((1u64 << 58) | 0x3ff000000000000);
                Cap { words: [w0, self.words[1] & !(0xfff << 48)] }
            }
            captype::VSPACE => self.vspace_set_mapped(false, 0),
            _ => {
                #[cfg(target_arch = "x86_64")]
                { let w0 = self.words[0] & !((1u64 << 49) | 0x1ffffffe00000); Cap { words: [w0, self.words[1] & !(0xfff << 48)] } }
                #[cfg(target_arch = "aarch64")]
                { let w0 = self.words[0] & !((1u64 << 48) | 0xfffffff00000); Cap { words: [w0, self.words[1] & !(0xffff << 48)] } }
                #[cfg(target_arch = "riscv64")]
                { let w0 = self.words[0] & !((1u64 << 39) | 0x7f_ffff_ffff); Cap { words: [w0, self.words[1] & !(0xffff << 48)] } }
            }
        }
    }

    /// x86_64 pml4_cap (VSpace root); on arm the root is a vspace_cap, on
    /// riscv a page_table_cap at level 0 (root).
    #[inline]
    pub fn vspace(id: u64, is_mapped: bool, asid: u64) -> Cap {
        #[cfg(target_arch = "x86_64")]
        {
            let w0 = ((is_mapped as u64) << 58) | (asid & 0xfff);
            Cap::pack(captype::VSPACE, w0, id)
        }
        #[cfg(target_arch = "aarch64")]
        {
            let w0 = (is_mapped as u64) << 58;
            let w1 = ((asid & 0xffff) << 48) | (id & 0x0000_ffff_ffff_ffff);
            Cap::pack(captype::VSPACE, w0, w1)
        }
        #[cfg(target_arch = "riscv64")]
        {
            // riscv root vspace is a level-0 page_table_cap (isMapped bit 39)
            let w0 = ((is_mapped as u64) << 39) | 0;
            let w1 = ((asid & 0xffff) << 48) | (id & 0x7f_ffff_ffff);
            Cap::pack(captype::PAGE_TABLE, w0, w1)
        }
    }
    #[inline] pub fn vspace_is_mapped(&self) -> bool {
        #[cfg(target_arch = "x86_64")] { (self.words[0] >> 58) & 1 != 0 }
        #[cfg(target_arch = "aarch64")] { (self.words[0] >> 58) & 1 != 0 }
        #[cfg(target_arch = "riscv64")] { (self.words[0] >> 39) & 1 != 0 }
    }
    #[inline] pub fn vspace_mapped_asid(&self) -> u64 {
        #[cfg(target_arch = "x86_64")] { self.words[0] & 0xfff }
        #[cfg(not(target_arch = "x86_64"))] { (self.words[1] >> 48) & 0xffff }
    }
    #[inline] pub fn vspace_base(&self) -> u64 {
        // x86_64 pml4_cap: capPML4BasePtr is a full 64-bit word (seL4
        // `field capPML4BasePtr 64`), i.e. the kernel pptr itself.
        #[cfg(target_arch = "x86_64")] { self.words[1] }
        #[cfg(target_arch = "aarch64")] { pptr_decode(self.words[1]) }
        #[cfg(target_arch = "riscv64")] { pptr_decode(self.words[1]) }
    }
    #[inline]
    pub fn vspace_set_mapped(self, is_mapped: bool, asid: u64) -> Cap {
        #[cfg(target_arch = "x86_64")]
        {
            let w0 = (self.words[0] & !((1u64 << 58) | 0xfff)) | ((is_mapped as u64) << 58) | (asid & 0xfff);
            Cap { words: [w0, self.words[1]] }
        }
        #[cfg(target_arch = "aarch64")]
        {
            let w0 = (self.words[0] & !(1u64 << 58)) | ((is_mapped as u64) << 58);
            let w1 = (self.words[1] & !(0xffff << 48)) | ((asid & 0xffff) << 48);
            Cap { words: [w0, w1] }
        }
        #[cfg(target_arch = "riscv64")]
        {
            let w0 = (self.words[0] & !(1u64 << 39)) | ((is_mapped as u64) << 39);
            let w1 = (self.words[1] & !(0xffff << 48)) | ((asid & 0xffff) << 48);
            Cap { words: [w0, w1] }
        }
    }

    #[inline] pub fn io_port_control() -> Cap { Cap::pack(captype::IO_PORT_CONTROL, 0, 0) }
    #[inline]
    pub fn io_port(first: u64, last: u64) -> Cap {
        let w0 = ((first & 0xffff) << 40) | ((last & 0xffff) << 24);
        Cap::pack(captype::IO_PORT, w0, 0)
    }
    #[inline]
    pub fn io_port_with_id(_id: u64, first: u64, last: u64) -> Cap {
        // seL4 cap_io_port_cap: the capability itself carries the port range
        // (capIOPortFirstPort/LastPort); there is no kernel-global IOPort
        // object or registry. The object identity is the range.
        Cap::io_port(first, last)
    }
    /// seL4 io_port_cap has no object pointer; derive a stable identity from
    /// the range for MDB sameObjectAs comparisons.
    #[inline] pub fn io_port_id(&self) -> u64 { (self.io_port_first() << 16) | self.io_port_last() }
    #[inline] pub fn io_port_first(&self) -> u64 { (self.words[0] >> 40) & 0xffff }
    #[inline] pub fn io_port_last(&self) -> u64 { (self.words[0] >> 24) & 0xffff }

    #[inline]
    pub fn io_space(domain_id: u64, pci_device: u64) -> Cap {
        let w0 = ((domain_id & 0xffff) << 43) | ((pci_device & 0xffff) << 27);
        Cap::pack(captype::IO_SPACE, w0, 0)
    }
    #[inline]
    pub fn io_space_with_id(id: u64) -> Cap { Cap::pack(captype::IO_SPACE, 0, id) }
    #[inline] pub fn io_space_id(&self) -> u64 {
        if self.words[1] != 0 { self.words[1] } else { self.io_space_pci_device() }
    }
    #[inline] pub fn io_space_domain_id(&self) -> u64 { (self.words[0] >> 43) & 0xffff }
    #[inline] pub fn io_space_pci_device(&self) -> u64 { (self.words[0] >> 27) & 0xffff }
    #[inline]
    pub fn io_space_set_data(self, domain_id: u64, pci_device: u64) -> Cap {
        let w0 = (self.words[0] & !((0xffff << 43) | (0xffff << 27)))
            | ((domain_id & 0xffff) << 43) | ((pci_device & 0xffff) << 27);
        Cap { words: [w0, self.words[1]] }
    }

    #[inline]
    pub fn io_page_table(id: u64, is_mapped: bool, level: u8, mapped_addr: u64, ioasid: u64) -> Cap {
        let w0 = ((is_mapped as u64) << 52) | ((level as u64 & 0xf) << 48) | (mapped_addr & 0x0000_ffff_ffff_ffff);
        let w1 = ((ioasid & 0xffff) << 48) | (id & 0x0000_ffff_ffff_ffff);
        Cap::pack(captype::IO_PAGE_TABLE, w0, w1)
    }
    #[inline] pub fn io_page_table_is_mapped(&self) -> bool { (self.words[0] >> 52) & 1 != 0 }
    /// seL4 `capIOPTLevel` (w0 bits 48..51): 0 = context root, 1.. = table
    /// at that depth in the I/O page-table tree.
    #[inline] pub fn io_page_table_level(&self) -> u8 { ((self.words[0] >> 48) & 0xf) as u8 }
    #[inline] pub fn io_page_table_mapped_addr(&self) -> u64 { self.words[0] & 0x0000_ffff_ffff_ffff }
    #[inline] pub fn io_page_table_ioasid(&self) -> u64 { (self.words[1] >> 48) & 0xffff }
    #[inline] pub fn io_page_table_base(&self) -> u64 { pptr_decode(self.words[1]) }
    #[inline]
    pub fn io_page_table_set_mapped(self, is_mapped: bool, level: u8, addr: u64, ioasid: u64) -> Cap {
        let w0 = (self.words[0] & !((1u64 << 52) | (0xf << 48) | 0x0000_ffff_ffff_ffff))
            | ((is_mapped as u64) << 52) | ((level as u64 & 0xf) << 48) | (addr & 0x0000_ffff_ffff_ffff);
        let w1 = (self.words[1] & !(0xffff << 48)) | ((ioasid & 0xffff) << 48);
        Cap { words: [w0, w1] }
    }

    #[inline]
    pub fn ept_pt(id: u64, is_mapped: bool, asid: u64, mapped_addr: u64) -> Cap {
        let w0 = ((is_mapped as u64) << 58) | ((mapped_addr << 1) & 0x1ffffffe00000)
            | (((asid & 0xffff) << 5) & 0x1fffe0);
        let w0 = (w0 & !(0x1f << 59)) | ((captype::EPT_PT & 0x1f) << 59);
        Cap { words: [w0, id] }
    }
    #[inline]
    pub fn ept_pd(id: u64, is_mapped: bool, asid: u64, mapped_addr: u64) -> Cap {
        let w0 = ((is_mapped as u64) << 58) | ((mapped_addr << 1) & 0x1ffffe0000000)
            | (((asid & 0xffff) << 5) & 0x1fffe0);
        let w0 = (w0 & !(0x1f << 59)) | ((captype::EPT_PD & 0x1f) << 59);
        Cap { words: [w0, id] }
    }
    #[inline]
    pub fn ept_pdpt(id: u64, is_mapped: bool, asid: u64, mapped_addr: u64) -> Cap {
        let w0 = ((is_mapped as u64) << 58) | ((mapped_addr << 1) & 0x1ffff80000000)
            | (((asid & 0xffff) << 5) & 0x1fffe0);
        let w0 = (w0 & !(0x1f << 59)) | ((captype::EPT_PDPT & 0x1f) << 59);
        Cap { words: [w0, id] }
    }
    #[inline]
    pub fn ept_pml4(id: u64, is_mapped: bool, asid: u64) -> Cap {
        let w0 = ((is_mapped as u64) << 58) | (asid & 0xffff);
        Cap::pack(captype::EPT_PML4, w0, id)
    }
    #[inline] pub fn ept_is_mapped(&self) -> bool { (self.words[0] >> 58) & 1 != 0 }
    #[inline]
    pub fn clear_ept_mapping(self) -> Cap {
        match self.cap_type() {
            captype::EPT_PT => Cap { words: [(self.words[0] & !((1u64 << 58) | 0x1ffffffe00000 | 0x1fffe0)), self.words[1]] },
            captype::EPT_PD => Cap { words: [(self.words[0] & !((1u64 << 58) | 0x1ffffe0000000 | 0x1fffe0)), self.words[1]] },
            captype::EPT_PDPT => Cap { words: [(self.words[0] & !((1u64 << 58) | 0x1ffff80000000 | 0x1fffe0)), self.words[1]] },
            captype::EPT_PML4 => Cap { words: [(self.words[0] & !((1u64 << 58) | 0xffff)), self.words[1]] },
            _ => self,
        }
    }
    #[inline] pub fn ept_mapped_asid(&self) -> u64 {
        if self.cap_type() == captype::EPT_PML4 { self.words[0] & 0xffff } else { (self.words[0] >> 5) & 0xffff }
    }
    #[inline] pub fn ept_mapped_addr(&self) -> u64 {
        match self.cap_type() {
            captype::EPT_PT => (self.words[0] & 0x1ffffffe00000) >> 1,
            captype::EPT_PD => (self.words[0] & 0x1ffffe0000000) >> 1,
            captype::EPT_PDPT => (self.words[0] & 0x1ffff80000000) >> 1,
            _ => 0,
        }
    }
    #[inline] pub fn ept_base(&self) -> u64 { self.words[1] }
    #[inline]
    pub fn ept_set_mapped(self, is_mapped: bool, asid: u64, mapped_addr: u64) -> Cap {
        if self.cap_type() == captype::EPT_PML4 {
            let w0 = (self.words[0] & !((1u64 << 58) | 0xffff)) | ((is_mapped as u64) << 58) | (asid & 0xffff);
            return Cap { words: [w0, self.words[1]] };
        }
        let (addr_mask, asid_mask) = match self.cap_type() {
            captype::EPT_PT => (0x1ffffffe00000u64, 0x1fffe0u64),
            captype::EPT_PD => (0x1ffffe0000000u64, 0x1fffe0u64),
            captype::EPT_PDPT => (0x1ffff80000000u64, 0x1fffe0u64),
            _ => (0u64, 0x1fffe0u64),
        };
        let addrbits = (mapped_addr << 1) & addr_mask;
        let w0 = (self.words[0] & !((1u64 << 58) | addr_mask | asid_mask))
            | ((is_mapped as u64) << 58) | addrbits | (((asid & 0xffff) << 5) & asid_mask);
        Cap { words: [w0, self.words[1]] }
    }

    #[inline]
    pub fn vcpu(id: u64) -> Cap {
        #[cfg(target_arch = "x86_64")]
        { Cap::pack(captype::VCPU, 0, id) }
        #[cfg(target_arch = "aarch64")]
        { Cap::pack(captype::VCPU, pptr_encode(id) << 11, 0) }
        #[cfg(target_arch = "riscv64")]
        { Cap::pack(captype::VCPU, 0, id) }
    }
    #[inline] pub fn vcpu_ptr(&self) -> u64 {
        #[cfg(target_arch = "x86_64")] { self.words[1] }
        #[cfg(target_arch = "aarch64")] { pptr_decode((self.words[0] >> 11) & 0x0000_ffff_ffff_ffff) }
        #[cfg(target_arch = "riscv64")] { self.words[1] }
    }

    // ---- generic / derived helpers ----

    /// seL4 `cap_get_capSizeBits` (used by sameRegionAs / untyped range checks).
    #[inline]
    pub fn cap_size_bits(&self) -> u32 {
        match self.cap_type() {
            captype::UNTYPED => self.untyped_block_size() as u32,
            captype::ENDPOINT => crate::abi::ENDPOINT_BITS,
            captype::NOTIFICATION => crate::abi::NOTIFICATION_BITS,
            captype::REPLY => crate::abi::REPLY_BITS,
            captype::CNODE => crate::abi::SLOT_BITS + self.cnode_radix() as u32,
            captype::THREAD => crate::abi::TCB_BITS,
            captype::SCHED_CONTEXT => self.sched_context_size_bits() as u32,
            captype::FRAME => frame_size_bits(self.frame_size() as u8),
            captype::PAGE_TABLE | captype::PAGE_DIRECTORY | captype::PDPT | captype::VSPACE
            | captype::IO_PAGE_TABLE => crate::abi::PAGE_TABLE_BITS,
            captype::EPT_PT | captype::EPT_PD | captype::EPT_PDPT | captype::EPT_PML4 => crate::abi::PAGE_TABLE_BITS,
            captype::VCPU => {
                #[cfg(target_arch = "x86_64")] { 14 }
                #[cfg(target_arch = "aarch64")] { 12 }
                #[cfg(target_arch = "riscv64")] { 12 }
            }
            captype::IO_PORT => crate::abi::PAGE_BITS,
            _ => 0,
        }
    }

    /// seL4 `cap_get_capType`-style predicates.
    #[inline] pub fn is_untyped(&self) -> bool { self.cap_type() == captype::UNTYPED }
    #[inline] pub fn is_endpoint(&self) -> bool { self.cap_type() == captype::ENDPOINT }
    #[inline] pub fn is_notification(&self) -> bool { self.cap_type() == captype::NOTIFICATION }
    #[inline] pub fn is_reply(&self) -> bool { self.cap_type() == captype::REPLY }
    #[inline] pub fn is_cnode(&self) -> bool { self.cap_type() == captype::CNODE }
    #[inline] pub fn is_thread(&self) -> bool { self.cap_type() == captype::THREAD }
    #[inline] pub fn is_zombie(&self) -> bool { self.cap_type() == captype::ZOMBIE }
    #[inline] pub fn is_frame(&self) -> bool { self.cap_type() == captype::FRAME }
    #[inline] pub fn is_sched_context(&self) -> bool { self.cap_type() == captype::SCHED_CONTEXT }
    #[inline] pub fn is_irq_control(&self) -> bool { self.cap_type() == captype::IRQ_CONTROL }
    #[inline] pub fn is_irq_handler(&self) -> bool { self.cap_type() == captype::IRQ_HANDLER }
    #[inline] pub fn is_domain(&self) -> bool { self.cap_type() == captype::DOMAIN }
    #[inline] pub fn is_sched_control(&self) -> bool { self.cap_type() == captype::SCHED_CONTROL }
    #[inline] pub fn is_asid_control(&self) -> bool { self.cap_type() == captype::ASID_CONTROL }
    #[inline] pub fn is_asid_pool(&self) -> bool { self.cap_type() == captype::ASID_POOL }

    /// Endpoint / notification capability rights encoded in the cap.
    #[inline]
    pub fn ep_can_send(&self) -> bool {
        match self.cap_type() {
            captype::ENDPOINT => (self.words[0] >> 55) & 1 != 0,
            captype::NOTIFICATION => (self.words[0] >> 57) & 1 != 0,
            _ => false,
        }
    }
    #[inline]
    pub fn ep_can_receive(&self) -> bool {
        match self.cap_type() {
            captype::ENDPOINT => (self.words[0] >> 56) & 1 != 0,
            captype::NOTIFICATION => (self.words[0] >> 58) & 1 != 0,
            _ => false,
        }
    }
    #[inline]
    pub fn ep_can_grant(&self) -> bool {
        self.cap_type() == captype::ENDPOINT && (self.words[0] >> 57) & 1 != 0
    }
    #[inline]
    pub fn ep_can_grant_reply(&self) -> bool {
        self.cap_type() == captype::ENDPOINT && (self.words[0] >> 58) & 1 != 0
    }
    #[inline]
    pub fn can_send(&self) -> bool { self.ep_can_send() }
    #[inline]
    pub fn can_receive(&self) -> bool { self.ep_can_receive() }
    #[inline]
    pub fn can_grant(&self) -> bool { self.ep_can_grant() }
    #[inline]
    pub fn can_grant_reply(&self) -> bool { self.ep_can_grant_reply() }

    /// Badge exposed to the receiver (endpoint/notification).
    #[inline]
    pub fn badge_value(&self) -> u64 {
        match self.cap_type() {
            captype::ENDPOINT => self.words[1],
            captype::NOTIFICATION => self.words[1],
            _ => 0,
        }
    }
    #[inline]
    pub fn set_badge_value(self, badge: u64) -> Cap {
        match self.cap_type() {
            captype::ENDPOINT | captype::NOTIFICATION => Cap { words: [self.words[0], badge] },
            _ => self,
        }
    }

    /// Frame capability VM rights as seL4 `vm_rights_t`.
    #[inline] pub fn vm_rights(&self) -> u64 { self.frame_vm_rights() }
}

/// Canonical pointer mask for the current arch: x86/aarch64 use 48 significant
/// bits, riscv64 Sv39 uses 39.
#[inline]
const fn ptr_mask() -> u64 {
    #[cfg(target_arch = "riscv64")]
    { 0x7f_ffff_ffff }
    #[cfg(not(target_arch = "riscv64"))]
    { 0x0000_ffff_ffff_ffff }
}

/// seL4 bitfield `field_ptr`: pointers are stored as the low 48 bits of the
/// kernel pointer (pptr) and the getter sign-extends bit 47 back to 64 bits
/// (`0xffff000000000000`), so a high-half kernel pointer round-trips exactly.
#[inline(always)]
pub const fn pptr_encode(p: u64) -> u64 { p & ptr_mask() }
#[inline(always)]
pub const fn pptr_decode(v: u64) -> u64 {
    let v = v & ptr_mask();
    // Sv39 canonical addresses: bits 63..39 are the sign extension of bit 38
    // (seL4 `base 64(39,1)` / field_high 39). x86/aarch64 use 48-bit VAs with
    // sign extension from bit 47.
    #[cfg(target_arch = "riscv64")]
    { if v & (1 << 38) != 0 { v | !0x7f_ffff_ffff } else { v } }
    #[cfg(not(target_arch = "riscv64"))]
    { if v & (1 << 47) != 0 { v | 0xffff_0000_0000_0000 } else { v } }
}

pub const fn frame_size_bits(size: u8) -> u32 {
    match size {
        0 => crate::abi::PAGE_BITS,
        1 => crate::abi::LARGE_PAGE_BITS,
        2 => crate::abi::HUGE_PAGE_BITS,
        _ => crate::abi::PAGE_BITS,
    }
}

/// seL4 `ZombieTCB` predicate.
#[inline]
pub const fn is_zombie_type_tcb(t: u8) -> bool { t == ZOMBIE_TCB }

/// Maximum slots in the largest CNode (radix limit 20); kept for ABI checks.
pub const MAX_CAP_SLOTS: usize = 1 << 20;
pub const MAX_SLOTS: usize = 4096;

// ---------------------------------------------------------------------------
// MDB node (16 bytes) + CTE (32 bytes = 1 << SLOT_BITS).
// ---------------------------------------------------------------------------

/// seL4 `mdb_node_t` (16 bytes):
///   mdbNext: word1 bits 0..46 pointer with 2-bit alignment (field_ptr(2)),
///   mdbRevocable: word1 bit 47? — generated layout: word1 = (next>>0 & ~3) |
///   revocable<<1 | firstBadged<<0, word0 = mdbPrev.
#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub struct MdbNode {
    pub words: [u64; 2],
}

impl MdbNode {
    pub const NULL: MdbNode = MdbNode { words: [0, 0] };

    #[inline]
    pub fn new(next: u64, revocable: bool, first_badged: bool, prev: u64) -> MdbNode {
        let w1 = (next & !0x3) | ((revocable as u64) << 1) | (first_badged as u64);
        MdbNode { words: [prev, w1] }
    }
    #[inline] pub fn next(&self) -> u64 { self.words[1] & !0x3 }
    #[inline] pub fn prev(&self) -> u64 { self.words[0] }
    #[inline] pub fn revocable(&self) -> bool { (self.words[1] >> 1) & 1 != 0 }
    #[inline] pub fn first_badged(&self) -> bool { self.words[1] & 1 != 0 }
    #[inline] pub fn is_null(&self) -> bool { self.words[0] == 0 && self.next() == 0 }
    #[inline]
    pub fn set_next(self, next: u64) -> MdbNode {
        MdbNode { words: [self.words[0], (self.words[1] & 0x3) | (next & !0x3)] }
    }
    #[inline]
    pub fn set_prev(self, prev: u64) -> MdbNode { MdbNode { words: [prev, self.words[1]] } }
    #[inline]
    pub fn set_revocable(self, v: bool) -> MdbNode {
        MdbNode { words: [self.words[0], (self.words[1] & !0x2) | ((v as u64) << 1)] }
    }
    #[inline]
    pub fn set_first_badged(self, v: bool) -> MdbNode {
        MdbNode { words: [self.words[0], (self.words[1] & !0x1) | (v as u64)] }
    }
}

/// seL4 `cte_t` (32 bytes):
///   `cap` first, then `cteMDBNode`; validated at compile time so the CNode
///   untyped allocation `2^(radix + SlotBits)` always fits `2^radix` CTEs.
#[derive(Clone, Copy)]
#[repr(C)]
pub struct Cte {
    pub cap: Cap,
    pub mdb: MdbNode,
}

impl Cte {
    pub const EMPTY: Cte = Cte { cap: EMPTY_CAP, mdb: MdbNode::NULL };
}

const _: () = {
    // seL4 compile_assert(cte_size_sane, sizeof(cte_t) == BIT(seL4_SlotBits))
    assert!(core::mem::size_of::<Cap>() == 16);
    assert!(core::mem::size_of::<MdbNode>() == 16);
    assert!(core::mem::size_of::<Cte>() == (1 << crate::abi::SLOT_BITS));
    // The TCB kernel-state region must fit inside the TCB object.
    assert!(tcb_state_offset() + core::mem::size_of::<crate::object::TcbObjectState>()
        <= (1usize << crate::abi::TCB_BITS));
    // ... and must not overlap the embedded cte_t[] array.
    assert!(tcb_state_offset() >= TCB_CNODE_SLOTS * core::mem::size_of::<Cte>());
    // The TCB's bookkeeping Entry record fits after the state region and is
    // 64-byte aligned (hash key granularity).
    assert!(tcb_state_offset() + core::mem::size_of::<crate::object::TcbObjectState>()
        <= tcb_entry_offset());
    assert!(tcb_entry_offset() % 64 == 0);
};

/// A fixed-size CNode capability table: `2^bits` CTEs, living in the CNode
/// object's own untyped memory. `init` (heap-backed) exists only for the
/// kernel-built bootstrap CNodes created outside an untyped.
pub struct CapTable {
    ctes: *mut Cte,
    pub bits: u8,
    pub owned: bool,
}

impl CapTable {
    pub const fn new() -> Self { CapTable { ctes: core::ptr::null_mut(), bits: 0, owned: false } }

    /// Base address of the CTE array (the CNode object id, a kernel pptr).
    #[inline]
    pub fn base(&self) -> u64 { self.ctes as u64 }

    /// seL4 `createObject(CNode)`: the cte_t array is the object's untyped
    /// memory (`base .. base + 2^(bits+SlotBits)`), already zeroed.
    pub fn init_in_place(&mut self, base: u64, bits: u8) -> bool {
        if base == 0 || bits < 1 || bits > 20 { return false; }
        if (base as usize) & (core::mem::align_of::<Cte>() - 1) != 0 { return false; }
        // `base` is the CTE array's kernel pointer (seL4 CNode pointer).
        let p = base as *mut Cte;
        // The untyped memory was zeroed by resetUntypedCap (or is boot-zero);
        // Cte::EMPTY is all-zero, so no per-slot initialisation is needed
        // (seL4 createObject(CapTable) only creates the cap).
        self.ctes = p;
        self.bits = bits;
        self.owned = false;
        true
    }

    /// PMM-backed table for kernel-created CNodes (root task bootstrap, before
    /// any untyped exists for them). Charged at exactly 32 B/slot like an
    /// untyped CNode object; no kernel-heap allocation proportional to radix.
    pub fn init(&mut self, bits: u8) -> bool {
        if self.capacity() != 0 { return true; }
        if bits < 1 || bits > 20 { return false; }
        let n = 1usize << bits;
        let bytes = n * core::mem::size_of::<Cte>();
        let frames = (bytes + crate::pmm::FRAME_SIZE - 1) / crate::pmm::FRAME_SIZE;
        let base = match crate::pmm::alloc_contiguous(frames) { Some(b) => b, None => return false };
        let p = crate::arch::pa_to_va(base) as *mut Cte;
        crate::object::fast_zero(p as u64, bytes);
        let _ = (p, n);
        self.ctes = p;
        self.bits = bits;
        self.owned = true;
        true
    }

    #[inline]
    pub fn capacity(&self) -> usize {
        if self.ctes.is_null() { 0 } else { 1usize << (self.bits as usize) }
    }
    #[inline]
    pub fn cte_ptr(&self, i: usize) -> Option<*mut Cte> {
        if self.ctes.is_null() || i >= self.capacity() { None }
        else { Some(unsafe { self.ctes.add(i) }) }
    }
    #[inline]
    pub fn cte_ref(&self, i: usize) -> Option<&Cte> {
        if self.ctes.is_null() || i >= self.capacity() { None }
        else { Some(unsafe { &*self.ctes.add(i) }) }
    }
    #[inline]
    pub fn cte_mut(&mut self, i: usize) -> Option<&mut Cte> {
        if self.ctes.is_null() || i >= self.capacity() { None }
        else { Some(unsafe { &mut *self.ctes.add(i) }) }
    }
    /// Capability at slot `i` (EMPTY if out of range).
    #[inline]
    pub fn get_raw(&self, slot: usize) -> Cap {
        self.cte_ref(slot).map(|c| c.cap).unwrap_or(EMPTY_CAP)
    }
    /// Live capability at `slot`, or None if empty/NullCap.
    #[inline]
    pub fn get(&self, slot: usize) -> Option<Cap> {
        let c = self.get_raw(slot);
        if c.is_null() { None } else { Some(c) }
    }
    #[inline]
    pub fn is_empty(&self, slot: usize) -> bool { self.get_raw(slot).is_null() }
    /// MDB node at slot `i`.
    #[inline]
    pub fn mdb(&self, slot: usize) -> MdbNode { self.cte_ref(slot).map(|c| c.mdb).unwrap_or(MdbNode::NULL) }

    /// Write a capability together with an MDB node (seL4 `write_slot`).
    pub fn insert_with_mdb(&mut self, slot: usize, cap: Cap, mdb: MdbNode) -> bool {
        if !self.is_empty(slot) { return false; }
        if let Some(c) = self.cte_mut(slot) { *c = Cte { cap, mdb }; true } else { false }
    }
    /// Insert a capability with a default null MDB node.
    pub fn insert(&mut self, slot: usize, cap: Cap) -> bool {
        self.insert_with_mdb(slot, cap, MdbNode::NULL)
    }
    /// Overwrite a slot (used by direct kernel bootstrap writes).
    pub fn set_slot(&mut self, slot: usize, cap: Cap) -> bool {
        if let Some(c) = self.cte_mut(slot) { c.cap = cap; true } else { false }
    }
    pub fn set_mdb(&mut self, slot: usize, mdb: MdbNode) {
        if let Some(c) = self.cte_mut(slot) { c.mdb = mdb; }
    }
    /// Take the capability at `slot` and leave an empty CTE.
    pub fn take(&mut self, slot: usize) -> Cap {
        let c = self.get_raw(slot);
        if let Some(cte) = self.cte_mut(slot) { *cte = Cte::EMPTY; }
        c
    }
    /// Swap the capabilities (and MDB nodes) of two slots.
    pub fn swap(&mut self, a: usize, b: usize) -> bool {
        if a == b { return true; }
        if a >= self.capacity() || b >= self.capacity() { return false; }
        let ca = *self.cte_ref(a).unwrap();
        let cb = *self.cte_ref(b).unwrap();
        *self.cte_mut(a).unwrap() = cb;
        *self.cte_mut(b).unwrap() = ca;
        true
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
        if self.owned && !self.ctes.is_null() {
            // `init` allocates from the PMM in contiguous frames; free them.
            let n = self.capacity();
            let bytes = n * core::mem::size_of::<Cte>();
            let frames = (bytes + crate::pmm::FRAME_SIZE - 1) / crate::pmm::FRAME_SIZE;
            let base = crate::arch::va_to_pa(self.ctes as u64);
            for f in 0..frames {
                crate::pmm::free_frame(base + (f * crate::pmm::FRAME_SIZE) as u64);
            }
        }
        self.ctes = core::ptr::null_mut();
        self.bits = 0;
        self.owned = false;
    }
}

// ---------------------------------------------------------------------------
// Object / capability helpers (seL4-compatible semantics).
// ---------------------------------------------------------------------------

/// Object id behind a decoded capability kind (0 for non-id kinds).
pub fn obj_id_of(k: ObjKind) -> u64 {
    match k {
        ObjKind::Untyped(x) | ObjKind::Endpoint(x) | ObjKind::Notification(x)
        | ObjKind::Reply(x) | ObjKind::Tcb(x) | ObjKind::CNode(x)
        | ObjKind::Frame(x) | ObjKind::PageTable(x) | ObjKind::VSpace(x)
        | ObjKind::AsidPool(x) | ObjKind::IrqHandler(x) | ObjKind::SchedContext(x, _)
        | ObjKind::Vcpu(x) | ObjKind::EptPml4(x) | ObjKind::EptPdpt(x)
        | ObjKind::EptPd(x) | ObjKind::EptPt(x) | ObjKind::IoPort(x)
        | ObjKind::IoPageTable(x) | ObjKind::IOSpace(x) | ObjKind::Zombie(x) => x,
        _ => 0,
    }
}

/// `cap_get_capPtr`: object pointer behind a physical capability (0 for
/// non-physical caps). Used by `sameRegionAs` (untyped containment).
#[inline]
pub fn cap_obj_ptr(c: &Cap) -> u64 { cap_obj_id(c) }

/// seL4 `cap_get_capIsPhysical`: whether the cap names a physical object.
#[inline]
pub fn cap_is_physical(c: &Cap) -> bool {
    !matches!(c.cap_type(),
        captype::NULL | captype::IRQ_CONTROL | captype::ASID_CONTROL | captype::DOMAIN
        | captype::SCHED_CONTROL | captype::IO_PORT_CONTROL | captype::ZOMBIE
        | captype::IO_PORT | captype::IO_SPACE | captype::IRQ_HANDLER)
}

/// Predicate factory matching capabilities referencing object id `id`.
pub fn obj_id_of_match(id: u64) -> impl Fn(Cap) -> bool {
    move |c| cap_obj_id(&c) == id
}

/// Object id behind a capability (0 for NullCap or non-object caps).
#[inline]
pub fn cap_obj_id(c: &Cap) -> u64 {
    match c.cap_type() {
        captype::UNTYPED => c.untyped_ptr(),
        captype::ENDPOINT => c.endpoint_ptr(),
        captype::NOTIFICATION => c.notification_ptr(),
        captype::REPLY => c.reply_ptr(),
        captype::CNODE => c.cnode_ptr(),
        captype::THREAD => c.thread_ptr(),
        captype::IRQ_HANDLER => c.irq_handler_irq(),
        captype::ZOMBIE => c.zombie_ptr(),
        captype::SCHED_CONTEXT => c.sched_context_ptr(),
        captype::ASID_POOL => c.asid_pool_ptr(),
        captype::FRAME => c.frame_base(),
        captype::PAGE_TABLE | captype::PAGE_DIRECTORY | captype::PDPT => c.page_table_base(),
        captype::VSPACE => c.vspace_base(),
        captype::IO_PAGE_TABLE => c.io_page_table_base(),
        captype::EPT_PT | captype::EPT_PD | captype::EPT_PDPT | captype::EPT_PML4 => c.ept_base(),
        captype::VCPU => c.vcpu_ptr(),
        captype::IRQ_CONTROL | captype::ASID_CONTROL | captype::DOMAIN
        | captype::SCHED_CONTROL | captype::IO_PORT_CONTROL | captype::IO_PORT => 0,
        captype::IO_SPACE => 0,
        _ => 0,
    }
}

/// seL4 `isCapRevocable(derivedCap, srcCap)`: only endpoint/notification
/// seL4 `isCapRevocable(derivedCap, srcCap)` (objecttype.c + arch hooks):
/// only an untyped cap, a re-badged endpoint/notification cap, or an IRQ
/// handler issued from IRQControl is revocable. Frames, CNodes, TCBs and
/// other derived caps are not MDB-revocable children.
#[inline]
pub fn is_cap_revocable(derived: &Cap, src: &Cap) -> bool {
    match derived.cap_type() {
        captype::ENDPOINT => derived.endpoint_badge() != src.endpoint_badge(),
        captype::NOTIFICATION => derived.notification_badge() != src.notification_badge(),
        captype::IRQ_HANDLER => src.cap_type() == captype::IRQ_CONTROL,
        captype::UNTYPED => true,
        captype::IO_PORT => src.cap_type() == captype::IO_PORT_CONTROL,
        _ => false,
    }
}

// ---------------------------------------------------------------------------
// Decoded view of a tagged union (used by the invocation decoder; mirrors
// `cap_get_capType` switches in seL4).
// ---------------------------------------------------------------------------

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
    SchedContext(u64, u32),
    Vcpu(u64),
    EptPml4(u64),
    EptPdpt(u64),
    EptPd(u64),
    EptPt(u64),
    IoPortControl,
    IoPort(u64),
    IoPageTable(u64),
    IOSpace(u64),
    Zombie(u64),
}

impl Cap {
    /// Decode the tagged union into the semantic capability kind.
    pub fn kind(&self) -> ObjKind {
        match self.cap_type() {
            captype::NULL => ObjKind::Empty,
            captype::UNTYPED => ObjKind::Untyped(self.untyped_ptr()),
            captype::ENDPOINT => ObjKind::Endpoint(self.endpoint_ptr()),
            captype::NOTIFICATION => ObjKind::Notification(self.notification_ptr()),
            captype::REPLY => ObjKind::Reply(self.reply_ptr()),
            captype::CNODE => ObjKind::CNode(self.cnode_ptr()),
            captype::THREAD => ObjKind::Tcb(self.thread_ptr()),
            captype::IRQ_CONTROL => ObjKind::IrqControl,
            captype::IRQ_HANDLER => ObjKind::IrqHandler(self.irq_handler_obj()),
            captype::ZOMBIE => ObjKind::Zombie(self.zombie_ptr()),
            captype::DOMAIN => ObjKind::Domain,
            captype::SCHED_CONTEXT => ObjKind::SchedContext(self.sched_context_ptr(), self.sched_context_size_bits() as u32),
            captype::SCHED_CONTROL => ObjKind::SchedControl(self.sched_control_core()),
            captype::FRAME => ObjKind::Frame(self.frame_base()),
            captype::PAGE_TABLE => {
                #[cfg(target_arch = "riscv64")]
                {
                    // riscv root vspace is a page_table_cap with no level field;
                    // easyos marks the root via the object table, resolved by
                    // the caller through `object::is_vspace_id`.
                    if crate::object::is_vspace_id(self.page_table_base()) {
                        ObjKind::VSpace(self.vspace_base())
                    } else {
                        ObjKind::PageTable(self.page_table_base())
                    }
                }
                #[cfg(not(target_arch = "riscv64"))]
                { ObjKind::PageTable(self.page_table_base()) }
            }
            captype::PAGE_DIRECTORY => ObjKind::PageTable(self.page_table_base()),
            captype::PDPT => ObjKind::PageTable(self.page_table_base()),
            captype::VSPACE => ObjKind::VSpace(self.vspace_base()),
            captype::ASID_CONTROL => ObjKind::AsidControl,
            captype::ASID_POOL => ObjKind::AsidPool(self.asid_pool_ptr()),
            captype::IO_PORT_CONTROL => ObjKind::IoPortControl,
            captype::IO_PORT => ObjKind::IoPort(self.io_port_id()),
            captype::IO_SPACE => ObjKind::IOSpace(self.io_space_id()),
            captype::IO_PAGE_TABLE => ObjKind::IoPageTable(self.io_page_table_base()),
            captype::VCPU => ObjKind::Vcpu(self.vcpu_ptr()),
            captype::EPT_PML4 => ObjKind::EptPml4(self.ept_base()),
            captype::EPT_PDPT => ObjKind::EptPdpt(self.ept_base()),
            captype::EPT_PD => ObjKind::EptPd(self.ept_base()),
            captype::EPT_PT => ObjKind::EptPt(self.ept_base()),
            _ => ObjKind::Empty,
        }
    }

    /// Effective rights view for the invocation decoder: endpoint and
    /// notification caps carry their rights bits, frame caps expose the VM
    /// rights as READ/WRITE, other caps are unrestricted.
    pub fn rights(&self) -> Rights {
        match self.cap_type() {
            captype::ENDPOINT => Rights(
                (self.ep_can_send() as u8)
                | ((self.ep_can_receive() as u8) << 1)
                | ((self.ep_can_grant() as u8) << 2)
                | ((self.ep_can_grant_reply() as u8) << 3)),
            captype::NOTIFICATION => Rights(
                (self.ep_can_send() as u8) | ((self.ep_can_receive() as u8) << 1)),
            captype::FRAME => match self.frame_vm_rights() {
                VM_RIGHTS_RW => Rights::READWRITE,
                VM_RIGHTS_READ => Rights::READ,
                _ => Rights::NONE,
            },
            _ => Rights::ALL,
        }
    }
    #[inline] pub fn badge(&self) -> u64 { self.badge_value() }
    #[inline] pub fn guard(&self) -> u64 { self.cnode_guard() }
    #[inline] pub fn guard_size(&self) -> u8 { self.cnode_guard_size() }
    #[inline] pub fn radix(&self) -> u8 { self.cnode_radix() }
    #[inline] pub fn free_index(&self) -> u64 { self.untyped_free_index() }
    #[inline] pub fn block_size(&self) -> u8 { self.untyped_block_size() }
    #[inline] pub fn is_device(&self) -> bool {
        match self.cap_type() {
            captype::UNTYPED => self.untyped_is_device(),
            captype::FRAME => self.frame_is_device(),
            _ => false,
        }
    }
    #[inline] pub fn mapped_vaddr(&self) -> u64 {
        match self.cap_type() {
            captype::FRAME => self.frame_mapped_addr(),
            captype::IO_SPACE => self.io_space_pci_device(),
            captype::VCPU => 0,
            captype::PAGE_TABLE | captype::PAGE_DIRECTORY | captype::PDPT => self.page_table_mapped_addr(),
            captype::IO_PAGE_TABLE => self.io_page_table_mapped_addr(),
            captype::EPT_PT | captype::EPT_PD | captype::EPT_PDPT => self.ept_mapped_addr(),
            captype::EPT_PML4 => 0,
            _ => 0,
        }
    }
    #[inline] pub fn map_type(&self) -> u8 {
        match self.cap_type() {
            captype::FRAME => self.frame_map_type(),
            captype::IO_PAGE_TABLE => if self.io_page_table_is_mapped() { MAP_IOSPACE } else { MAP_NONE },
            captype::EPT_PT | captype::EPT_PD | captype::EPT_PDPT | captype::EPT_PML4 => {
                if self.ept_is_mapped() { MAP_EPT } else { MAP_NONE }
            }
            captype::PAGE_TABLE | captype::PAGE_DIRECTORY | captype::PDPT | captype::VSPACE => {
                if self.page_table_is_mapped() || self.vspace_is_mapped() { MAP_VSPACE } else { MAP_NONE }
            }
            _ => MAP_NONE,
        }
    }
    #[inline] pub fn mapped_asid(&self) -> u64 {
        match self.cap_type() {
            captype::FRAME => self.frame_mapped_asid(),
            captype::PAGE_TABLE | captype::PAGE_DIRECTORY | captype::PDPT => self.page_table_mapped_asid(),
            captype::VSPACE => self.vspace_mapped_asid(),
            captype::IO_PAGE_TABLE => self.io_page_table_ioasid(),
            captype::EPT_PT | captype::EPT_PD | captype::EPT_PDPT | captype::EPT_PML4 => self.ept_mapped_asid(),
            _ => 0,
        }
    }
    #[inline] pub fn mapped(&self) -> bool {
        match self.cap_type() {
            captype::FRAME => self.frame_mapped_asid() != 0 || self.frame_map_type() != MAP_NONE,
            captype::PAGE_TABLE | captype::PAGE_DIRECTORY | captype::PDPT => self.page_table_is_mapped(),
            captype::VSPACE => self.vspace_is_mapped(),
            captype::IO_PAGE_TABLE => self.io_page_table_is_mapped(),
            captype::EPT_PT | captype::EPT_PD | captype::EPT_PDPT | captype::EPT_PML4 => self.ept_is_mapped(),
            _ => false,
        }
    }
    #[inline] pub fn zombie_n(&self) -> u64 { self.zombie_number() }
}

// ---------------------------------------------------------------------------
// Self-consuming setters (functional updates matching seL4 `cap_*_set_*`).
// ---------------------------------------------------------------------------

impl Cap {
    #[inline]
    pub fn set_rights(self, r: Rights) -> Cap {
        match self.cap_type() {
            captype::ENDPOINT => {
                // x86 layout: bit55=send, 56=recv, 57=grant, 58=grantReply
                // map Rights bits: WRITE->send(55), READ->recv(56), GRANT->57, GRANT_REPLY->58
                let w0 = (self.words[0] & !(0xf << 55))
                    | (((r.contains(Rights::WRITE) as u64) << 55)
                    | ((r.contains(Rights::READ) as u64) << 56)
                    | ((r.contains(Rights::GRANT) as u64) << 57)
                    | ((r.contains(Rights::GRANT_REPLY) as u64) << 58));
                Cap { words: [w0, self.words[1]] }
            }
            captype::NOTIFICATION => {
                let w0 = (self.words[0] & !((1u64 << 57) | (1u64 << 58)))
                    | ((r.contains(Rights::WRITE) as u64) << 57)
                    | ((r.contains(Rights::READ) as u64) << 58);
                Cap { words: [w0, self.words[1]] }
            }
            _ => self,
        }
    }
    #[inline]
    pub fn set_badge(self, badge: u64) -> Cap { self.set_badge_value(badge) }
    #[inline]
    pub fn set_radix_guard_size(self, radix: u8, guard: u64, guard_size: u8) -> Cap {
        if self.cap_type() != captype::CNODE { return self; }
        let w0 = (self.words[0] & !((0x3f << 47) | (0x3f << 53)))
            | ((radix as u64 & 0x3f) << 47)
            | ((guard_size as u64 & 0x3f) << 53);
        Cap { words: [w0, guard] }
    }
    #[inline]
    pub fn set_free_index(self, fi: u64) -> Cap {
        if self.cap_type() == captype::UNTYPED { self.untyped_set_free_index(fi) } else { self }
    }
    #[inline]
    pub fn set_block_size_device(self, bs: u8, dev: bool) -> Cap {
        if self.cap_type() == captype::UNTYPED { self.untyped_set_block_size(bs).untyped_set_device(dev) } else { self }
    }
    /// Set mapped state for a frame / page table / vspace / iopt / ept cap.
    #[inline]
    pub fn set_mapped(self, mapped: bool, map_type: u8, asid: u64, vaddr: u64) -> Cap {
        match self.cap_type() {
            captype::FRAME => {
                if !mapped {
                    return self.frame_clear_mapping();
                }
                self.frame_set_mapped_asid(asid).frame_set_mapped_addr(vaddr).frame_set_map_type(map_type)
            }
            captype::PAGE_TABLE | captype::PAGE_DIRECTORY | captype::PDPT => {
                if mapped { self.page_table_set_mapped(true, asid, vaddr) } else { self.page_table_clear_mapping() }
            }
            captype::VSPACE => {
                if mapped {
                    // aarch64 vspace cap: only isMapped + ASID (no mapped addr)
                    self.vspace_set_mapped(true, asid)
                } else { self.vspace_set_mapped(false, 0) }
            }
            captype::IO_PAGE_TABLE => {
                let level = self.io_page_table_level();
                self.io_page_table_set_mapped(mapped, level, vaddr, asid)
            }
            captype::EPT_PT | captype::EPT_PD | captype::EPT_PDPT => {
                self.ept_set_mapped(mapped, asid, vaddr)
            }
            captype::EPT_PML4 => self.ept_set_mapped(mapped, asid, 0),
            _ => self,
        }
    }
    /// For the ASIDPoolAssign path: set the mapped ASID on a CSpace-root cap.
    #[inline]
    pub fn set_vspace_mapped(self, mapped: bool, asid: u64) -> Cap {
        match self.cap_type() {
            captype::VSPACE => self.vspace_set_mapped(mapped, asid),
            // riscv64 root VSpace caps are page_table_caps (no vspace_cap).
            captype::PAGE_TABLE => self.vspace_set_mapped(mapped, asid),
            captype::EPT_PML4 => self.ept_set_mapped(mapped, asid, 0),
            _ => self,
        }
    }
    #[inline] pub fn set_root_radix(self, radix: u8) -> Cap {
        if self.cap_type() != captype::CNODE { return self; }
        let w0 = (self.words[0] & !(0x3f << 47)) | ((radix as u64 & 0x3f) << 47);
        let w0 = (w0 & !(0x3f << 53)) | (0u64 << 53);
        Cap { words: [w0, 0] }
    }
    #[inline]
    pub fn set_kind_none(self) -> Cap { self }
}

impl Cap {
    /// Compatibility constructor: build a fresh cap from a decoded kind with
    /// the given rights/badge (used by the bootstrap paths).
    pub fn new(kind: ObjKind, rights: Rights, badge: u64) -> Cap {
        let c = Cap::from_kind(kind);
        let c = match c.cap_type() {
            captype::ENDPOINT | captype::NOTIFICATION => c.set_rights(rights).set_badge(badge),
            _ => c,
        };
        c
    }

    /// Build a fresh capability from a decoded object kind (kernel object
    /// creation path, seL4 `createObject` returning a cap).
    pub fn from_kind(k: ObjKind) -> Cap {
        match k {
            ObjKind::Empty => Cap::null(),
            ObjKind::Untyped(id) => Cap::untyped(id, 0, false, 0),
            ObjKind::Endpoint(id) => Cap::endpoint(id, 0, Rights::ALL),
            ObjKind::Notification(id) => Cap::notification(id, 0, Rights::ALL),
            ObjKind::Reply(id) => Cap::reply(id),
            ObjKind::Tcb(id) => Cap::thread(id),
            ObjKind::CNode(id) => Cap::cnode(id, 0, 0, 0),
            ObjKind::Frame(id) => Cap::frame(id, 0, VM_RIGHTS_RW, false, MAP_NONE as u64, 0, 0),
            ObjKind::PageTable(id) => Cap::page_table(id, 3, false, 0, 0),
            ObjKind::VSpace(id) => Cap::vspace(id, false, 0),
            ObjKind::AsidControl => Cap::asid_control(),
            ObjKind::AsidPool(id) => Cap::asid_pool(0, id),
            ObjKind::IrqControl => Cap::irq_control(),
            ObjKind::IrqHandler(id) => Cap::irq_handler_with_obj(0, id),
            ObjKind::Domain => Cap::domain(),
            ObjKind::SchedControl(core) => Cap::sched_control(core),
            ObjKind::SchedContext(id, sz) => Cap::sched_context(id, sz as u8),
            ObjKind::Vcpu(id) => Cap::vcpu(id),
            ObjKind::EptPml4(id) => Cap::ept_pml4(id, false, 0),
            ObjKind::EptPdpt(id) => Cap::ept_pdpt(id, false, 0, 0),
            ObjKind::EptPd(id) => Cap::ept_pd(id, false, 0, 0),
            ObjKind::EptPt(id) => Cap::ept_pt(id, false, 0, 0),
            ObjKind::IoPortControl => Cap::io_port_control(),
            ObjKind::IoPort(id) => Cap::io_port_with_id(id, 0, 0),
            ObjKind::IoPageTable(id) => Cap::io_page_table(id, false, 0, 0, 0),
            ObjKind::IOSpace(id) => Cap::io_space_with_id(id),
            ObjKind::Zombie(id) => Cap::zombie(id, 0, 0),
        }
    }
}

impl Cap {
    /// x86 IOMMU node id / level stored in the io_page_table_cap payload:
    /// seL4 stores `capIOPTBasePtr` (table address) + level, while easyos
    /// keeps an IOSpace-side node id in the pointer payload (see
    /// `object::iopt_set_ios`). For the shrink step the id is carried in
    /// the unused bits of the mapped address field via this helper.
    #[inline]
    /// seL4 io_page_table_cap has no IOSpace pointer: the parent context/table
    /// is found from the cap's mapped ASID (PCI request id) + level + mapped
    /// address (lookup_vtd_context_slot / deleteIOPageTable). Only the level
    /// (capIOPTLevel, w0 bits 48..51) is stored; the base pointer (w1 low 48
    /// bits) is never disturbed.
    pub fn set_iopt_ios(self, _ios_id: u64, level: u8) -> Cap {
        // Only the level (w0 bits 48..51) changes here. w1 holds the table
        // base pointer in its low 48 bits and the ioasid in bits 48..63, so
        // it must be preserved verbatim (x86 kernel pointers use bits 32..47
        // as well; masking them off corrupts the base pointer and breaks
        // sameRegionAs/revocation for the parent untyped).
        let w0 = (self.words[0] & !(0xf << 48)) | ((level as u64 & 0xf) << 48);
        Cap { words: [w0, self.words[1]] }
    }
    #[inline]
    pub fn iopt_ios_id(&self) -> u64 { 0 }
    #[inline]
    pub fn set_mapped_asid_only(self, asid: u64) -> Cap {
        match self.cap_type() {
            captype::VCPU => Cap { words: [self.words[0], asid] },
            _ => self,
        }
    }
}
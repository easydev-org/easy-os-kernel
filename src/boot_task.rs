//! boot_task — architecture-neutral root-task bootstrap: given a boot module
//! (a newc cpio initramfs, or a raw ELF) resident at `paddr..paddr+size`, locate
//! the root ELF, spawn it, grant the boot archive + service endpoint caps, and
//! enter the scheduler. Shared by every arch's kmain so the boot policy is ONE
//! implementation (seL4/Linux model: kernel is just the kernel; init loads the rest).

use crate::cap::{ObjKind, Rights};

fn puts(s: &str) { crate::serial::write_str(s); }

/// Load and start the root task from a boot module. On success never returns
/// (enters sched::run); returns false if the module has no loadable root task.
pub fn load_and_run(paddr: u64, size: u64) -> bool {
    let size = size as usize;
    unsafe {
        let is_fs = crate::cpio_ro::is_fs(paddr, size);
        let init_img: Option<(*const u8, usize)> = if is_fs {
            puts("[mk]   cpio initramfs; locating /init\n");
            crate::cpio_ro::find_init(paddr, size)
        } else {
            Some((paddr as *const u8, size))
        };
        let archive = is_fs;
        let (ptr, len) = match init_img {
            Some(x) => x,
            None => return false,
        };
        let img = core::slice::from_raw_parts(ptr, len);
        let t = match crate::sched::spawn(img) {
            Some(t) => t,
            None => return false,
        };
        puts("[mk]   spawned root task init tid=");
        crate::serial::write_u32(t as u32);
        puts("\n");

        // For an archive: copy it into a SharedRegion granted to init so init can
        // parse it and load services itself (userspace knows the format). Layout:
        // [u64 size][archive bytes].
        if archive {
            let pages = (size + 8 + 4095) / 4096;
            if let Some(rgn) = crate::object::create_region(pages) {
                if let Some((phys, _)) = crate::object::region_info(rgn) {
                    core::ptr::write_unaligned(phys as *mut u64, size as u64);
                    core::ptr::copy_nonoverlapping(paddr as *const u8, (phys + 8) as *mut u8, size);
                    let _ = crate::sched::give_cap(t, ObjKind::SharedRegion(rgn), Rights::READ | Rights::WRITE, 0);
                    puts("[mk]   granted boot archive region to init (size@0)\n");
                }
            }
        }

        // Mint the service endpoint OBJECTS init discovers by nth (no numeric ids):
        // nth0=blk_req nth1=blk_rep nth2=fs_req nth3=fs_rep nth4=init_ctl.
        for _ in 0..5 {
            if let Some(id) = crate::object::create(crate::object::ObjType::Endpoint) {
                let _ = crate::sched::give_cap(t, ObjKind::Endpoint(id), Rights::SEND | Rights::RECV | Rights::GRANT, 0);
            }
        }
        puts("[mk]   granted root task service endpoint caps\n");
        crate::sched::set_persistent();
        crate::sched::run();
        true
    }
}

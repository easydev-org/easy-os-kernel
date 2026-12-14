#!/usr/bin/env bash
# Build the M2 Rust microkernel and (optionally) boot it on qemu -machine microvm.
set -euo pipefail

cd "$(dirname "$0")"
export PATH=/root/.cargo/bin:$PATH

OUT=build
mkdir -p "$OUT"

# User-space runtime lives in a SEPARATE repository (easy-os-userland), not vendored
# here. Point USERLAND at it (default: sibling checkout ../easy-os-userland; override
# with the USERLAND env var, e.g. in CI where it is cloned alongside this repo).
USERLAND="${USERLAND:-$PWD/../easy-os-userland}"
if [ ! -f "$USERLAND/build.sh" ]; then
  echo "[build] ERROR: userland repo not found at $USERLAND" >&2
  echo "[build]        clone easy-os-userland next to this repo, or set USERLAND=/path/to/easy-os-userland" >&2
  exit 1
fi
UL="$USERLAND/build"

echo "[build] wrapping bzImage"
ld -r -b binary -o "$OUT/bzImage_bin.o" testprog/bzImage.bin
ld -r -b binary -o "$OUT/vmlinux_bin.o" testprog/vmlinux.bin
ld -r -b binary -o "$OUT/initramfs_bin.o" testprog/initramfs.cpio
ld -r -b binary -o "$OUT/fc_vmlinux_bin.o" testprog/fc_vmlinux.bin
ld -r -b binary -o "$OUT/unikraft_bin.o" testprog/unikraft.bin
ld -r -b binary -o "$OUT/netbsd_bin.o" testprog/netbsd.bin
ld -r -b binary -o "$OUT/freebsd_bin.o" testprog/freebsd.bin
ld -r -b binary -o "$OUT/rootfs_img.o" testprog/rootfs.img

echo "[build] building embedded test server ELF"
./testprog/build.sh >/dev/null
( cd "$USERLAND" && ./build.sh >/dev/null )
cp testprog/build/hello_elf.o "$OUT/hello_elf.o"
cp "$UL/virtio_input_rs_elf.o" "$OUT/virtio_input_rs_elf.o"
cp "$UL/virtio_blk_rs_elf.o" "$OUT/virtio_blk_rs_elf.o"
cp "$UL/virtio_net_rs_elf.o" "$OUT/virtio_net_rs_elf.o"
cp "$UL/virtio_gpu_rs_elf.o" "$OUT/virtio_gpu_rs_elf.o"
cp "$UL/wayland_compositor_rs_elf.o" "$OUT/wayland_compositor_rs_elf.o"
cp "$UL/wayland_client_rs_elf.o" "$OUT/wayland_client_rs_elf.o"
cp "$UL/sqfs_rs_elf.o" "$OUT/sqfs_rs_elf.o"
cp "$UL/m2test_rs_elf.o" "$OUT/m2test_rs_elf.o"
cp "$UL/servman_rs_elf.o" "$OUT/servman_rs_elf.o"
cp "$UL/servman_test_rs_elf.o" "$OUT/servman_test_rs_elf.o"
cp "$UL/m3argv_rs_elf.o" "$OUT/m3argv_rs_elf.o"
cp "$UL/vmm_rs_elf.o" "$OUT/vmm_rs_elf.o"
cp "$UL/hello_rs_elf.o" "$OUT/hello_rs_elf.o"
cp "$UL/asyncdemo_elf.o" "$OUT/asyncdemo_elf.o"
cp "$UL/threaddemo_elf.o" "$OUT/threaddemo_elf.o"
cp "$UL/parkdemo_elf.o" "$OUT/parkdemo_elf.o"
cp "$UL/execconcdemo_elf.o" "$OUT/execconcdemo_elf.o"
cp "$UL/consoleserver_rs_elf.o" "$OUT/consoleserver_rs_elf.o"
cp "$UL/timerserver_rs_elf.o" "$OUT/timerserver_rs_elf.o"
cp "$UL/calcserver_rs_elf.o" "$OUT/calcserver_rs_elf.o"
cp "$UL/calcclient_rs_elf.o" "$OUT/calcclient_rs_elf.o"
cp "$UL/vecserver_rs_elf.o" "$OUT/vecserver_rs_elf.o"
cp "$UL/vecclient_rs_elf.o" "$OUT/vecclient_rs_elf.o"
cp "$UL/capserver_rs_elf.o" "$OUT/capserver_rs_elf.o"
cp "$UL/capclient_rs_elf.o" "$OUT/capclient_rs_elf.o"
cp "$UL/capidl_srv_elf.o" "$OUT/capidl_srv_elf.o"
cp "$UL/capidl_cli_elf.o" "$OUT/capidl_cli_elf.o"
cp "$UL/shmsvc_rs_elf.o" "$OUT/shmsvc_rs_elf.o"
cp "$UL/shmcli_rs_elf.o" "$OUT/shmcli_rs_elf.o"
cp "$UL/faultsup_rs_elf.o" "$OUT/faultsup_rs_elf.o"
cp "$UL/faultchild_rs_elf.o" "$OUT/faultchild_rs_elf.o"
cp "$UL/epobjsrv_rs_elf.o" "$OUT/epobjsrv_rs_elf.o"
cp "$UL/epobjcli_rs_elf.o" "$OUT/epobjcli_rs_elf.o"
cp "$UL/badgedsrv_rs_elf.o" "$OUT/badgedsrv_rs_elf.o"
cp "$UL/badgecli_rs_elf.o" "$OUT/badgecli_rs_elf.o"
cp "$UL/priolog_rs_elf.o" "$OUT/priolog_rs_elf.o"
cp "$UL/notifrecv_rs_elf.o" "$OUT/notifrecv_rs_elf.o"
cp "$UL/notifsig_rs_elf.o" "$OUT/notifsig_rs_elf.o"
cp "$UL/gptask_rs_elf.o" "$OUT/gptask_rs_elf.o"
cp "$UL/init_rs_elf.o" "$OUT/init_rs_elf.o"
cp "$UL/replycapsrv_rs_elf.o" "$OUT/replycapsrv_rs_elf.o"
cp "$UL/replycapcli_rs_elf.o" "$OUT/replycapcli_rs_elf.o"
cp "$UL/untypedtest_rs_elf.o" "$OUT/untypedtest_rs_elf.o"
cp "$UL/mcsrun_rs_elf.o" "$OUT/mcsrun_rs_elf.o"
cp "$UL/tcbtest_rs_elf.o" "$OUT/tcbtest_rs_elf.o"
cp "$UL/vspacetest_rs_elf.o" "$OUT/vspacetest_rs_elf.o"
cp testprog/build/dynprog_elf.o "$OUT/dynprog_elf.o"
cp testprog/build/user_elf.o "$OUT/user_elf.o"
cp testprog/build/sender_elf.o "$OUT/sender_elf.o"
cp testprog/build/receiver_elf.o "$OUT/receiver_elf.o"
cp testprog/build/spinner_elf.o "$OUT/spinner_elf.o"
cp testprog/build/clockclient_elf.o "$OUT/clockclient_elf.o"
cp testprog/build/randomsrv_elf.o "$OUT/randomsrv_elf.o"
cp testprog/build/randomcli_elf.o "$OUT/randomcli_elf.o"
cp testprog/build/objectdemo_elf.o "$OUT/objectdemo_elf.o"
cp testprog/build/topoclient_elf.o "$OUT/topoclient_elf.o"
cp testprog/build/shmwriter_elf.o "$OUT/shmwriter_elf.o"
cp testprog/build/shmreader_elf.o "$OUT/shmreader_elf.o"
cp testprog/build/fsserver_elf.o "$OUT/fsserver_elf.o"
cp testprog/build/fsclient_elf.o "$OUT/fsclient_elf.o"
cp testprog/build/shell_elf.o "$OUT/shell_elf.o"
cp testprog/build/blkclient_elf.o "$OUT/blkclient_elf.o"
cp testprog/build/fsdisk_elf.o "$OUT/fsdisk_elf.o"
cp testprog/build/fsdiskclient_elf.o "$OUT/fsdiskclient_elf.o"
cp testprog/build/memfs_elf.o "$OUT/memfs_elf.o"
cp testprog/build/mountdemo_elf.o "$OUT/mountdemo_elf.o"
cp testprog/build/mountsrv_elf.o "$OUT/mountsrv_elf.o"
cp testprog/build/mountclient_elf.o "$OUT/mountclient_elf.o"
cp testprog/build/blkwrite_elf.o "$OUT/blkwrite_elf.o"
cp testprog/build/fswrite_elf.o "$OUT/fswrite_elf.o"
cp testprog/build/fswriteclient_elf.o "$OUT/fswriteclient_elf.o"
cp testprog/build/shell2_elf.o "$OUT/shell2_elf.o"
cp testprog/build/netclient_elf.o "$OUT/netclient_elf.o"
cp testprog/build/p1child_elf.o "$OUT/p1child_elf.o"
cp testprog/build/p1init_elf.o "$OUT/p1init_elf.o"
cp testprog/build/p2notif_elf.o "$OUT/p2notif_elf.o"
cp testprog/build/p4cap_elf.o "$OUT/p4cap_elf.o"
cp testprog/build/p3loader_elf.o "$OUT/p3loader_elf.o"
cp testprog/build/p3child_elf.o "$OUT/p3child_elf.o"
cp testprog/build/apworker_elf.o "$OUT/apworker_elf.o"
cp testprog/build/fputest_elf.o "$OUT/fputest_elf.o"
for x in ipcsendA ipcsendB ipcsendC ipcqueue ipcbench ipcbench_srv callbench callbench_srv syscallbench syscallbench_srv switchbench switchbench_peer pingfast replyrecvbench replyrecvbench_srv mcbench sysbench yieldbench yieldbench_peer membench posixserver posixbench consoleserver consoleclient timerserver timerclient soakinit badtask init svc; do cp testprog/build/${x}_elf.o "$OUT/${x}_elf.o"; done
cp testprog/build/blkdrvclient_elf.o "$OUT/blkdrvclient_elf.o"

echo "[build] assembling (embedded via global_asm!)"

echo "[build] compiling + linking kernel (no_std, x86_64-unknown-none)"
link_kernel() {
  local CFGFLAG="$1"; local OUTNAME="$2"; local OUT=build
rustc \
  --edition 2021 \
  --target x86_64-unknown-none \
  -C opt-level=3 \
  -C panic=abort \
  -C relocation-model=static \
  -C link-arg=-Tlink.ld \
  -C link-arg=-nostdlib \
  -C link-arg="-zmax-page-size=0x1000" \
  -C link-arg="$OUT/bzImage_bin.o" \
  -C link-arg="$OUT/vmlinux_bin.o" \
  -C link-arg="$OUT/initramfs_bin.o" \
  -C link-arg="$OUT/fc_vmlinux_bin.o" \
  -C link-arg="$OUT/unikraft_bin.o" \
  -C link-arg="$OUT/netbsd_bin.o" \
  -C link-arg="$OUT/freebsd_bin.o" \
  -C link-arg="$OUT/rootfs_img.o" \
  -C link-arg="$OUT/hello_elf.o" \
  -C link-arg="$OUT/virtio_input_rs_elf.o" \
  -C link-arg="$OUT/virtio_blk_rs_elf.o" \
  -C link-arg="$OUT/virtio_net_rs_elf.o" \
  -C link-arg="$OUT/virtio_gpu_rs_elf.o" \
  -C link-arg="$OUT/wayland_compositor_rs_elf.o" \
  -C link-arg="$OUT/wayland_client_rs_elf.o" \
  -C link-arg="$OUT/hello_rs_elf.o" \
  -C link-arg="$OUT/asyncdemo_elf.o" \
  -C link-arg="$OUT/threaddemo_elf.o" \
  -C link-arg="$OUT/parkdemo_elf.o" \
  -C link-arg="$OUT/execconcdemo_elf.o" \
  -C link-arg="$OUT/consoleserver_rs_elf.o" \
  -C link-arg="$OUT/timerserver_rs_elf.o" \
  -C link-arg="$OUT/calcserver_rs_elf.o" \
  -C link-arg="$OUT/calcclient_rs_elf.o" \
  -C link-arg="$OUT/vecserver_rs_elf.o" \
  -C link-arg="$OUT/vecclient_rs_elf.o" \
  -C link-arg="$OUT/capserver_rs_elf.o" \
  -C link-arg="$OUT/capclient_rs_elf.o" \
  -C link-arg="$OUT/capidl_srv_elf.o" \
  -C link-arg="$OUT/capidl_cli_elf.o" \
  -C link-arg="$OUT/shmsvc_rs_elf.o" \
  -C link-arg="$OUT/shmcli_rs_elf.o" \
  -C link-arg="$OUT/faultsup_rs_elf.o" \
  -C link-arg="$OUT/faultchild_rs_elf.o" \
  -C link-arg="$OUT/epobjsrv_rs_elf.o" \
  -C link-arg="$OUT/epobjcli_rs_elf.o" \
  -C link-arg="$OUT/badgedsrv_rs_elf.o" \
  -C link-arg="$OUT/badgecli_rs_elf.o" \
  -C link-arg="$OUT/priolog_rs_elf.o" \
  -C link-arg="$OUT/notifrecv_rs_elf.o" \
  -C link-arg="$OUT/notifsig_rs_elf.o" \
  -C link-arg="$OUT/gptask_rs_elf.o" \
  -C link-arg="$OUT/init_rs_elf.o" \
  -C link-arg="$OUT/replycapsrv_rs_elf.o" \
  -C link-arg="$OUT/replycapcli_rs_elf.o" \
  -C link-arg="$OUT/untypedtest_rs_elf.o" \
  -C link-arg="$OUT/mcsrun_rs_elf.o" \
  -C link-arg="$OUT/tcbtest_rs_elf.o" \
  -C link-arg="$OUT/vspacetest_rs_elf.o" \
  -C link-arg="$OUT/dynprog_elf.o" \
  -C link-arg="$OUT/user_elf.o" \
  -C link-arg="$OUT/sender_elf.o" \
  -C link-arg="$OUT/receiver_elf.o" \
  -C link-arg="$OUT/spinner_elf.o" \
  -C link-arg="$OUT/clockclient_elf.o" \
  -C link-arg="$OUT/randomsrv_elf.o" \
  -C link-arg="$OUT/randomcli_elf.o" \
  -C link-arg="$OUT/objectdemo_elf.o" \
  -C link-arg="$OUT/topoclient_elf.o" \
  -C link-arg="$OUT/shmwriter_elf.o" \
  -C link-arg="$OUT/shmreader_elf.o" \
  -C link-arg="$OUT/fsserver_elf.o" \
  -C link-arg="$OUT/fsclient_elf.o" \
  -C link-arg="$OUT/shell_elf.o" \
  -C link-arg="$OUT/blkclient_elf.o" \
  -C link-arg="$OUT/vmm_rs_elf.o" \
  -C link-arg="$OUT/sqfs_rs_elf.o" \
  -C link-arg="$OUT/m2test_rs_elf.o" \
  -C link-arg="$OUT/servman_rs_elf.o" \
  -C link-arg="$OUT/servman_test_rs_elf.o" \
  -C link-arg="$OUT/m3argv_rs_elf.o" \
  -C link-arg="$OUT/fsdisk_elf.o" \
  -C link-arg="$OUT/fsdiskclient_elf.o" \
  -C link-arg="$OUT/memfs_elf.o" \
  -C link-arg="$OUT/mountdemo_elf.o" \
  -C link-arg="$OUT/mountsrv_elf.o" \
  -C link-arg="$OUT/mountclient_elf.o" \
  -C link-arg="$OUT/blkwrite_elf.o" \
  -C link-arg="$OUT/fswrite_elf.o" \
  -C link-arg="$OUT/fswriteclient_elf.o" \
  -C link-arg="$OUT/shell2_elf.o" \
  -C link-arg="$OUT/netclient_elf.o" \
  -C link-arg="$OUT/p1child_elf.o" \
  -C link-arg="$OUT/p1init_elf.o" \
  -C link-arg="$OUT/p2notif_elf.o" \
  -C link-arg="$OUT/p4cap_elf.o" \
  -C link-arg="$OUT/p3loader_elf.o" \
  -C link-arg="$OUT/p3child_elf.o" \
  -C link-arg="$OUT/apworker_elf.o" \
  -C link-arg="$OUT/fputest_elf.o" \
  -C link-arg="$OUT/ipcsendA_elf.o" \
  -C link-arg="$OUT/ipcsendB_elf.o" \
  -C link-arg="$OUT/ipcsendC_elf.o" \
  -C link-arg="$OUT/ipcqueue_elf.o" \
  -C link-arg="$OUT/ipcbench_elf.o" \
  -C link-arg="$OUT/ipcbench_srv_elf.o" \
  -C link-arg="$OUT/callbench_elf.o" \
  -C link-arg="$OUT/callbench_srv_elf.o" \
  -C link-arg="$OUT/syscallbench_elf.o" \
  -C link-arg="$OUT/syscallbench_srv_elf.o" \
  -C link-arg="$OUT/switchbench_elf.o" \
  -C link-arg="$OUT/switchbench_peer_elf.o" \
  -C link-arg="$OUT/pingfast_elf.o" \
  -C link-arg="$OUT/replyrecvbench_elf.o" \
  -C link-arg="$OUT/replyrecvbench_srv_elf.o" \
  -C link-arg="$OUT/mcbench_elf.o" \
  -C link-arg="$OUT/sysbench_elf.o" \
  -C link-arg="$OUT/yieldbench_elf.o" \
  -C link-arg="$OUT/yieldbench_peer_elf.o" \
  -C link-arg="$OUT/membench_elf.o" \
  -C link-arg="$OUT/posixserver_elf.o" \
  -C link-arg="$OUT/posixbench_elf.o" \
  -C link-arg="$OUT/consoleserver_elf.o" \
  -C link-arg="$OUT/consoleclient_elf.o" \
  -C link-arg="$OUT/timerserver_elf.o" \
  -C link-arg="$OUT/timerclient_elf.o" \
  -C link-arg="$OUT/soakinit_elf.o" \
  -C link-arg="$OUT/badtask_elf.o" \
  -C link-arg="$OUT/init_elf.o" \
  -C link-arg="$OUT/svc_elf.o" \
  -C link-arg="$OUT/blkdrvclient_elf.o" \
  -o "$OUT/$OUTNAME" \
  $CFGFLAG src/main.rs
}

echo "[build] linking kernel (product, no self-tests)"
link_kernel "" "kernel.elf"

# kernel_debug = the SAME kernel with --cfg selftest: it links the HISTORICAL
# in-kernel self-test cascade (VMX/SMP/ELF-loader/IPC/cap demos, the old
# desktop_boot, and embedded test ELFs + guest images). That path is SUPERSEDED by
# the product design (root-task boot + declarative init + userspace fs/desktop) and
# is kept only as a historical mechanism snapshot for reference. It is NOT built by
# default (it is ~36MB and irrelevant to normal use); build it only when needed with
# `./build.sh debug`.
if [[ "${1:-}" == "debug" ]]; then
  # The in-kernel self-test cascade is a HISTORICAL snapshot superseded by the
  # product design (root-task boot + declarative init + userspace fs). It predates
  # the endpoint-object migration (endpoints are now Endpoint objects discovered by
  # capability, with NO numeric endpoint ids) and is NOT maintained against the
  # current service binaries. Building/running it is intentionally unsupported:
  # validation is done by the product regressions (tests/fs_regress.sh, net_regress,
  # minix_write, simplefetch_regress) against the real boot chain.
  echo "[build] NOTE: kernel self-test (debug) target is archived and NOT maintained."
  echo "[build]       Use the product kernel + userspace regressions instead."
fi

echo "[build] done: $OUT/kernel.elf"
ls -l "$OUT/kernel.elf"
file "$OUT/kernel.elf" 2>/dev/null || true

if [[ "${1:-}" == "run" ]]; then
  # KVM + socket-netdev ARP peer so virtio-net RX is verified deterministically.
  exec ./testprog/run_kvm.sh
fi

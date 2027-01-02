#!/usr/bin/env bash
# Build the easyos microkernel (product image).
#
# The product kernel is SELF-CONTAINED: it embeds NO user programs and NO guest
# images. It boots a bootstrap (init) from a PVH boot module (`qemu -initrd`), and
# that init loads all services from the rootfs — the Linux/Genode/seL4 model. The
# old in-kernel self-test cascade (embedded test ELFs / guest images / desktop_boot)
# was removed; validation now lives in the userspace QEMU regressions
# (easy-os-servers/tests), which run the REAL boot chain.
#
# Requires: rustc + x86_64-unknown-none target. Binutils (ld) only if you use `run`.
set -euo pipefail

cd "$(dirname "$0")"
if [ -d /root/.cargo/bin ]; then
  export PATH=/root/.cargo/bin:$PATH
elif [ -d /disks/work/rust/bin ]; then
  export PATH=/disks/work/rust/bin:$PATH
fi

OUT=build
mkdir -p "$OUT"
# UP (single-core) build mode, matching seL4's UP configuration
# (KernelMaxNumNodes=1 / ENABLE_SMP_SUPPORT off): no swapgs, no %gs-based
# per-CPU state. Selected with EASYOS_UP=1 or the `up` argument.
UP_CFG=()
if [[ "${EASYOS_UP:-0}" == "1" || "${1:-}" == "up" ]]; then
  UP_CFG=(--cfg easyos_up)
fi
OUT_ELF="${EASYOS_OUT:-$OUT/kernel.elf}"

echo "[build] compiling + linking kernel (no_std, x86_64-unknown-none, up=${#UP_CFG[@]})"
rustc \
  --edition 2021 \
  --target x86_64-unknown-none \
  "${UP_CFG[@]}" \
  -C opt-level=3 \
  -C panic=abort \
  -C relocation-model=static \
  -C code-model=kernel \
  -C link-arg=-Tlink.ld \
  -C link-arg=-nostdlib \
  -C link-arg="-zmax-page-size=0x1000" \
  -o "$OUT_ELF" \
  src/main.rs

echo "[build] done: $OUT_ELF"
ls -l "$OUT_ELF"
file "$OUT_ELF" 2>/dev/null || true

if [[ "${1:-}" == "run" ]]; then
  # KVM + socket-netdev ARP peer so virtio-net RX is verified deterministically.
  exec ./testprog/run_kvm.sh
fi

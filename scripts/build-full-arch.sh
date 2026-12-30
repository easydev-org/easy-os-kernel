#!/usr/bin/env bash
# Build the FULL aarch64 microkernel ELF (src/main.rs, which runs init + multi-task +
# the regress tests), as distinct from the standalone mini-kernel built by
# build-arch.sh (src/arch/aarch64/main.rs). This is the kernel the aarch64 regress
# (tests/run_regress_aarch64.sh) boots under qemu-system-aarch64.
#
# Usage: scripts/build-full-arch.sh aarch64 [out.elf]
set -euo pipefail
cd "$(dirname "$0")/.."
ARCH="${1:?usage: build-full-arch.sh <aarch64> [out.elf]}"
OUT="${2:-build/kernel-$ARCH.elf}"
export PATH="${HOME}/.cargo/bin:${PATH}"
mkdir -p build
case "$ARCH" in
  aarch64)
    rustc --edition 2021 --target aarch64-unknown-none \
      ${EASYOS_UP_CFG:-} \
      -C opt-level=2 -C panic=abort \
      -C link-arg=-Tsrc/arch/aarch64/link.ld -C link-arg=-nostdlib \
      -C link-arg=-static \
      -o "$OUT" src/main.rs
    ;;
  riscv64)
    rustc --edition 2021 --target riscv64gc-unknown-none-elf \
      ${EASYOS_UP_CFG:-} \
      -C opt-level=2 -C panic=abort \
      -C link-arg=-Tsrc/arch/riscv64/link.ld -C link-arg=-nostdlib \
      -C link-arg=-static \
      -o "$OUT" src/main.rs
    ;;
  *) echo "unknown arch: $ARCH (aarch64/riscv64 wired)" >&2; exit 2 ;;
esac
echo "[build-full-arch] $ARCH -> $OUT"
ls -l "$OUT"

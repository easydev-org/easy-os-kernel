#!/usr/bin/env bash
# ktest — self-contained kernel regression (no easyrt / userland / servers).
#
# Builds the tiny freestanding ktest root task (ktest/src/main.rs, depends only
# on `core` + raw syscall asm) and boots it directly with the product kernel,
# then checks the KTEST_* lines.
#
# Architectures / accelerators (matches the CI policy):
#   x86_64   : KVM  (ubuntu-26.04 amd64 runner, /dev/kvm, no TCG fallback)
#   aarch64  : TCG  (ubuntu-26.04-arm runner, qemu-system-aarch64)
#   riscv64  : TCG  (ubuntu-26.04-arm runner, qemu-system-riscv64)
#
# Usage:  bash ktest/build.sh [x86_64|aarch64|riscv64] [--kernel PATH]
# Env:    EASY_KERNEL  kernel repo root (default: the repo root of this script)
#         KTEST_KERNEL optional prebuilt kernel ELF path (skip build)
#         KTEST_TIMEOUT seconds to wait (default 90 x86 / 600 tcg)
set -euo pipefail
cd "$(dirname "$0")/.."   # kernel repo root

ARCH="${1:-x86_64}"
shift || true
KERNEL_OVERRIDE="${KTEST_KERNEL:-}"
while [ $# -gt 0 ]; do
  case "$1" in
    --kernel) KERNEL_OVERRIDE="${2:?}"; shift 2 ;;
    *) echo "unknown arg $1" >&2; exit 2 ;;
  esac
done

: "${EASY_KERNEL:=$(pwd)}"
export PATH="$HOME/.cargo/bin:$PATH"
OUT=build/ktest
mkdir -p "$OUT"

case "$ARCH" in
  x86_64)
    TARGET=x86_64-unknown-none; BASE=0x8000000000
    QEMU=qemu-system-x86_64
    ACCEL=kvm
    KERNEL="${KERNEL_OVERRIDE:-$EASY_KERNEL/build/kernel.elf}"
    if [ -z "$KERNEL_OVERRIDE" ]; then bash "$EASY_KERNEL/build.sh" >/dev/null; fi
    if [[ ! -r /dev/kvm ]] || [[ ! -w /dev/kvm ]]; then
      echo "ktest: /dev/kvm not accessible; x86 easyos requires KVM (no TCG)" >&2
      exit 1
    fi
    QARGS="-machine microvm,accel=kvm -cpu host -smp ${KTEST_SMP:-2} -m 512M"
    LOG="${KTEST_LOG:-$OUT/serial-x86_64.log}"
    ;;
  aarch64)
    TARGET=aarch64-unknown-none; BASE=0x8000000000
    QEMU=qemu-system-aarch64
    ACCEL=tcg
    KERNEL="${KERNEL_OVERRIDE:-$OUT/kernel-aarch64.elf}"
    if [ -z "$KERNEL_OVERRIDE" ]; then
      bash "$EASY_KERNEL/scripts/build-full-arch.sh" aarch64 "$KERNEL" >/dev/null
    fi
    # KTEST_EL2=1 boots the kernel at EL2 with VHE (qemu virt,virtualization=on,
    # -cpu max) so the VCPU objects have a backend and the aarch64 guest test
    # (tests/a64guest.rs) runs; the default stays the EL1 secure=on config.
    if [ "${KTEST_EL2:-0}" = "1" ]; then
      AARCH64_MACHINE="virt,virtualization=on"
      AARCH64_CPU="max"
      if [ "${KTEST_GICV3:-0}" = "1" ]; then
        AARCH64_MACHINE="virt,gic-version=3,virtualization=on"
      fi
    else
      AARCH64_MACHINE="virt,secure=on"
      AARCH64_CPU="cortex-a57"
    fi
    QARGS="-machine $AARCH64_MACHINE -cpu $AARCH64_CPU -smp 2 -m 256M"
    LOG="${KTEST_LOG:-$OUT/serial-aarch64.log}"
    ;;
  riscv64)
    TARGET=riscv64gc-unknown-none-elf; BASE=0x2000000000
    QEMU=qemu-system-riscv64
    ACCEL=tcg
    KERNEL="${KERNEL_OVERRIDE:-$OUT/kernel-riscv64.elf}"
    if [ -z "$KERNEL_OVERRIDE" ]; then
      bash "$EASY_KERNEL/scripts/build-full-arch.sh" riscv64 "$KERNEL" >/dev/null
    fi
    QARGS="-machine virt -bios none -smp 2 -m 512M"
    LOG="${KTEST_LOG:-$OUT/serial-riscv64.log}"
    ;;
  *) echo "unknown arch $ARCH (x86_64|aarch64|riscv64)" >&2; exit 2 ;;
esac

ELF="$OUT/ktest-$ARCH.elf"
rustc --edition 2021 --target "$TARGET" \
  -C panic=abort -C opt-level=2 -C relocation-model=pic \
  -C link-arg=-nostdlib -C link-arg=-static -C link-arg=-no-pie \
  -C link-arg="--image-base=$BASE" -C link-arg=--build-id=none \
  -C link-arg=-s \
  -o "$ELF" ktest/src/main.rs

# Run QEMU in the background and stop it as soon as the suite reports its
# verdict (KTEST_ALL_PASS / KTEST_FAIL): otherwise a passing TCG run would sit
# until the full timeout (the guest idles after the root task exits).
run_qemu_until_done() {
  local qemu_bin="$1"; shift
  local log="$1"; shift
  local limit="$1"; shift
  : > "$log"
  "$qemu_bin" "$@" > "$log" 2>&1 &
  local qp=$!
  local t0; t0=$(date +%s)
  while kill -0 "$qp" 2>/dev/null; do
    if grep -aqE "KTEST_ALL_PASS|KTEST_FAIL|KTEST PANIC" "$log" 2>/dev/null; then
      sleep 1
      break
    fi
    if [ $(( $(date +%s) - t0 )) -ge "$limit" ]; then break; fi
    sleep 1
  done
  kill -9 "$qp" 2>/dev/null || true
  wait "$qp" 2>/dev/null || true
}

if [ "$ARCH" = x86_64 ]; then
  pkill -9 qemu-system-x86_64 2>/dev/null || true
  run_qemu_until_done "$QEMU" "$LOG" "${KTEST_TIMEOUT:-90}" $QARGS -nographic -no-reboot \
    -global virtio-mmio.force-legacy=false \
    -initrd "$ELF" -kernel "$KERNEL"
  pkill -9 qemu-system-x86_64 2>/dev/null || true
else
  # Use a DTB with /chosen linux,initrd-start/end pointing at the loaded ELF.
  W="$OUT/run-$ARCH"; rm -rf "$W"; mkdir -p "$W"
  SZ=$(stat -c%s "$ELF")
  if [ "$ARCH" = aarch64 ]; then
    INITRD=0x44000000; DTB_ADDR=0x48000000
    # Use qemu's own virt DTB (it contains the virtio_mmio nodes the kernel's
    # platform scan enumerates) and patch in /chosen linux,initrd-start/end.
    qemu-system-aarch64 -machine "$AARCH64_MACHINE",dumpdtb="$W/base.dtb" -cpu "$AARCH64_CPU" -smp 2 -m 256M -nographic >/dev/null 2>&1 || true
    dtc -I dtb -O dts "$W/base.dtb" -o "$W/base.dts" 2>/dev/null
    sed "s|chosen {|chosen { linux,initrd-start = <0x44000000>; linux,initrd-end = <0x$(printf %x $((INITRD + SZ)))>;|" \
      "$W/base.dts" > "$W/t.dts"
    dtc -I dts -O dtb "$W/t.dts" -o "$W/t.dtb" 2>/dev/null
  else
    INITRD=0x84000000; DTB_ADDR=0x87000000
    qemu-system-riscv64 -machine virt,dumpdtb="$W/base.dtb" -bios none -smp 2 -m 512M >/dev/null 2>&1 || true
    dtc -I dtb -O dts "$W/base.dtb" -o "$W/base.dts" 2>/dev/null
    sed "s|chosen {|chosen { linux,initrd-start = <0x84000000>; linux,initrd-end = <0x$(printf %x $((INITRD + SZ)))>;|" \
      "$W/base.dts" > "$W/t.dts"
    dtc -I dts -O dtb "$W/t.dts" -o "$W/t.dtb" 2>/dev/null
  fi
  pkill -9 "$QEMU" 2>/dev/null || true; sleep 1
  run_qemu_until_done "$QEMU" "$LOG" "${KTEST_TIMEOUT:-600}" $QARGS -nographic -no-reboot -nic none \
    -device loader,file="$W/t.dtb",addr=$DTB_ADDR,force-raw=on \
    -device loader,file="$ELF",addr=$INITRD,force-raw=on \
    -kernel "$KERNEL"
  pkill -9 "$QEMU" 2>/dev/null || true
fi

echo "ktest[$ARCH] accelerator=$ACCEL"
python3 - "$LOG" <<'PY'
import sys, re
d = open(sys.argv[1], "rb").read().decode("latin1")
passes = re.findall(r"KTEST PASS (.+)", d)
fails = re.findall(r"KTEST FAIL (.+)", d)
all_ok = "KTEST_ALL_PASS" in d
print(f"ktest: {len(passes)} passed, {len(fails)} failed")
for f in fails:
    print("  FAIL:", f.strip())
if all_ok and not fails:
    print("KTEST_SUITE_PASS")
    sys.exit(0)
print("KTEST_SUITE_FAIL")
if "KTEST PANIC" in d:
    print("  (KTEST PANIC in serial log)")
sys.exit(1)
PY

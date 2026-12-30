#!/usr/bin/env bash
# smmu_smoke.sh — P4.15: aarch64 SMMUv3 real-device smoke test.
#
# Boots the aarch64 kernel + ktest under QEMU `-machine virt,iommu=smmuv3`
# (the QEMU arm-smmuv3 model at 0x9050000, DTB smmuv3@9050000). The kernel
# boot path builds an IOMMU domain (stage-2 root + STE table), writes a
# stage-2 STE, programs SMMU CR0/STRTAB_BASE/STRTAB_BASE_CFG, polls CR0ACK
# and prints "[mk-arm] SMMU_OK" plus the register readback. ktest must still
# print KTEST_ALL_PASS.
#
# Prints SMMU_SMOKE_PASS / SMMU_SMOKE_FAIL.
set -euo pipefail
cd "$(dirname "$0")/.."
[ -d /root/.cargo/bin ] && export PATH=/root/.cargo/bin:$PATH
W="${SMMU_SMOKE_OUT:-build/smmu-smoke}"; rm -rf "$W"; mkdir -p "$W"
bash scripts/build-full-arch.sh aarch64 >/dev/null
bash ktest/build.sh aarch64 >/dev/null 2>&1 || true
ELF=build/ktest/ktest-aarch64.elf
SZ=$(stat -c%s "$ELF")
qemu-system-aarch64 -machine virt,secure=on,iommu=smmuv3,dumpdtb="$W/base.dtb" -cpu cortex-a57 -smp 2 -m 256M -nographic >/dev/null 2>&1 || true
dtc -I dtb -O dts "$W/base.dtb" -o "$W/base.dts" 2>/dev/null
sed "s|chosen {|chosen { linux,initrd-start = <0x44000000>; linux,initrd-end = <0x$(printf %x $((0x44000000 + SZ)))>;|" "$W/base.dts" > "$W/t.dts"
dtc -I dts -O dtb "$W/t.dts" -o "$W/t.dtb" 2>/dev/null
timeout 120 qemu-system-aarch64 -machine virt,secure=on,iommu=smmuv3 -cpu cortex-a57 -smp 2 -m 256M \
  -nographic -no-reboot -nic none \
  -device loader,file="$W/t.dtb",addr=0x48000000,force-raw=on \
  -device loader,file="$ELF",addr=0x44000000,force-raw=on \
  -kernel build/kernel-aarch64.elf > "$W/serial.log" 2>&1 || true
grep -a "\[mk-arm\] SMMU" "$W/serial.log" | head -4 || true
if grep -aq "\[mk-arm\] SMMU_OK" "$W/serial.log" && grep -aq "KTEST_ALL_PASS" "$W/serial.log"; then
  echo "SMMU_SMOKE_PASS"; exit 0
fi
echo "SMMU_SMOKE_FAIL"; exit 1

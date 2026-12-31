#!/usr/bin/env bash
# smmu_e2e.sh — P2-8: end-to-end SMMU DMA translation check.
#
# Boots the aarch64 kernel + ktest under QEMU `-machine virt,iommu=smmuv3`
# with a virtio-pci block device behind the SMMU. Boot path:
#   1. builds an IOMMU domain (stage-2 root + global stream table),
#   2. writes a stage-2 STE for SID 0 with VMID 1 and programs the SMMU,
#   3. maps a DMA buffer page into the domain (stage-2 leaf) and issues
#      CMD_TLBI_S2_IPA + CMD_SYNC,
#   4. translates the IOVA via the stage-2 walk (must hit the HPA), then
#      unmaps and re-translates (must miss) — the device-side IOTLB
#      invalidation is issued on both transitions,
#   5. drains EVTQ: no translation fault events after the mapped access.
# Prints SMMU_E2E_PASS / SMMU_E2E_FAIL.
set -euo pipefail
cd "$(dirname "$0")/.."
[ -d /root/.cargo/bin ] && export PATH=/root/.cargo/bin:$PATH
W="${SMMU_E2E_OUT:-build/smmu-e2e}"; rm -rf "$W"; mkdir -p "$W"
bash scripts/build-full-arch.sh aarch64 >/dev/null
bash ktest/build.sh aarch64 >/dev/null 2>&1 || true
ELF=build/ktest/ktest-aarch64.elf
SZ=$(stat -c%s "$ELF")
qemu-system-aarch64 -machine virt,secure=on,iommu=smmuv3,dumpdtb="$W/base.dtb" -cpu cortex-a57 -smp 2 -m 256M -nographic >/dev/null 2>&1 || true
dtc -I dtb -O dts "$W/base.dtb" -o "$W/base.dts" 2>/dev/null
sed "s|chosen {|chosen { linux,initrd-start = <0x44000000>; linux,initrd-end = <0x$(printf %x $((0x44000000 + SZ)))>;|" "$W/base.dts" > "$W/t.dts"
dtc -I dts -O dtb "$W/t.dts" -o "$W/t.dtb" 2>/dev/null
truncate -s 1M "$W/disk.img"
timeout 120 qemu-system-aarch64 -machine virt,secure=on,iommu=smmuv3 -cpu cortex-a57 -smp 2 -m 256M \
  -nographic -no-reboot -nic none \
  -drive id=hd0,file="$W/disk.img",if=none,format=raw \
  -device virtio-blk-pci,drive=hd0 \
  -device loader,file="$W/t.dtb",addr=0x48000000,force-raw=on \
  -device loader,file="$ELF",addr=0x44000000,force-raw=on \
  -kernel build/kernel-aarch64.elf > "$W/serial.log" 2>&1 || true
grep -a "\[mk-arm\] SMMU" "$W/serial.log" | head -6 || true
if grep -aq "\[mk-arm\] SMMU_OK" "$W/serial.log" && grep -aq "KTEST_ALL_PASS" "$W/serial.log" \
   && grep -aq "cmdq cfgi=1 tlbi=1 evtq_n=0" "$W/serial.log"; then
  echo "SMMU_E2E_PASS"; exit 0
fi
echo "SMMU_E2E_FAIL"; exit 1

#!/usr/bin/env bash
# Build the freestanding static test ELF (the "server" image for the ELF loader)
# and embed the whole ELF file into a linkable object for the kernel.
set -euo pipefail
cd "$(dirname "$0")"

OUT=build
mkdir -p "$OUT"

echo "[testprog] compiling hello.c -> static non-PIE ELF @ 0x4000000"
gcc -ffreestanding -nostdlib -static -no-pie -O2 -mgeneral-regs-only \
    -Wl,-Ttext-segment=0x4000000 \
    -o "$OUT/hello.elf" hello.c

echo "[testprog] embedding hello.elf as an object blob"
ld -r -b binary -o "$OUT/hello_elf.o" "$OUT/hello.elf"

echo "[testprog] building a dynamic-linked ELF that the loader MUST reject"
echo 'int main(void){return 0;}' > "$OUT/dyn.c"
gcc -no-pie -o "$OUT/dynprog.elf" "$OUT/dyn.c" 2>/dev/null || gcc -o "$OUT/dynprog.elf" "$OUT/dyn.c"
ld -r -b binary -o "$OUT/dynprog_elf.o" "$OUT/dynprog.elf"

echo "[testprog] building ring-3 user program @ 0x8000000000 (512 GiB, PML4[1])"
gcc -ffreestanding -nostdlib -static -no-pie -O2 -mgeneral-regs-only \
    -Wl,-Ttext-segment=0x8000000000 \
    -o "$OUT/user.elf" user.c
ld -r -b binary -o "$OUT/user_elf.o" "$OUT/user.elf"

echo "[testprog] building M4 sender + receiver (both @ 0x8000000000)"
gcc -ffreestanding -nostdlib -static -no-pie -O2 -mgeneral-regs-only -Wl,-Ttext-segment=0x8000000000 \
    -o "$OUT/sender.elf" sender.c
gcc -ffreestanding -nostdlib -static -no-pie -O2 -mgeneral-regs-only -Wl,-Ttext-segment=0x8000000000 \
    -o "$OUT/receiver.elf" receiver.c
gcc -ffreestanding -nostdlib -static -no-pie -O2 -mgeneral-regs-only -Wl,-Ttext-segment=0x8000000000 \
    -o "$OUT/spinner.elf" spinner.c
gcc -ffreestanding -nostdlib -static -no-pie -O2 -mgeneral-regs-only -Wl,-Ttext-segment=0x8000000000 \
    -o "$OUT/clockclient.elf" clockclient.c
gcc -ffreestanding -nostdlib -static -no-pie -O2 -mgeneral-regs-only -Wl,-Ttext-segment=0x8000000000 \
    -o "$OUT/randomsrv.elf" randomsrv.c
gcc -ffreestanding -nostdlib -static -no-pie -O2 -mgeneral-regs-only -Wl,-Ttext-segment=0x8000000000 \
    -o "$OUT/randomcli.elf" randomcli.c
gcc -ffreestanding -nostdlib -static -no-pie -O2 -mgeneral-regs-only -Wl,-Ttext-segment=0x8000000000 \
    -o "$OUT/objectdemo.elf" objectdemo.c
gcc -ffreestanding -nostdlib -static -no-pie -O2 -mgeneral-regs-only -Wl,-Ttext-segment=0x8000000000 \
    -o "$OUT/topoclient.elf" topoclient.c
gcc -ffreestanding -nostdlib -static -no-pie -O2 -mgeneral-regs-only -Wl,-Ttext-segment=0x8000000000 \
    -o "$OUT/shmwriter.elf" shmwriter.c
gcc -ffreestanding -nostdlib -static -no-pie -O2 -mgeneral-regs-only -Wl,-Ttext-segment=0x8000000000 \
    -o "$OUT/shmreader.elf" shmreader.c
gcc -ffreestanding -nostdlib -static -no-pie -O2 -mgeneral-regs-only -Wl,-Ttext-segment=0x8000000000 \
    -o "$OUT/fsserver.elf" fsserver.c
gcc -ffreestanding -nostdlib -static -no-pie -O2 -mgeneral-regs-only -Wl,-Ttext-segment=0x8000000000 \
    -o "$OUT/fsclient.elf" fsclient.c
gcc -ffreestanding -nostdlib -static -no-pie -O2 -mgeneral-regs-only -Wl,-Ttext-segment=0x8000000000 \
    -o "$OUT/shell.elf" shell.c
gcc -ffreestanding -nostdlib -static -no-pie -O2 -mgeneral-regs-only -Wl,-Ttext-segment=0x8000000000 \
    -o "$OUT/blkclient.elf" blkclient.c
gcc -ffreestanding -nostdlib -static -no-pie -O2 -mgeneral-regs-only -Wl,-Ttext-segment=0x8000000000 \
    -o "$OUT/fsdiskclient.elf" fsdiskclient.c
gcc -ffreestanding -nostdlib -static -no-pie -O2 -mgeneral-regs-only -Wl,-Ttext-segment=0x8000000000 \
    -o "$OUT/memfs.elf" memfs.c
gcc -ffreestanding -nostdlib -static -no-pie -O2 -mgeneral-regs-only -Wl,-Ttext-segment=0x8000000000 \
    -o "$OUT/mountdemo.elf" mountdemo.c
gcc -ffreestanding -nostdlib -static -no-pie -O2 -mgeneral-regs-only -Wl,-Ttext-segment=0x8000000000 \
    -o "$OUT/mountsrv.elf" mountsrv.c
gcc -ffreestanding -nostdlib -static -no-pie -O2 -mgeneral-regs-only -Wl,-Ttext-segment=0x8000000000 \
    -o "$OUT/mountclient.elf" mountclient.c
gcc -ffreestanding -nostdlib -static -no-pie -O2 -mgeneral-regs-only -Wl,-Ttext-segment=0x8000000000 \
    -o "$OUT/blkwrite.elf" blkwrite.c
gcc -ffreestanding -nostdlib -static -no-pie -O2 -mgeneral-regs-only -Wl,-Ttext-segment=0x8000000000 \
    -o "$OUT/fswrite.elf" fswrite.c
gcc -ffreestanding -nostdlib -static -no-pie -O2 -mgeneral-regs-only -Wl,-Ttext-segment=0x8000000000 \
    -o "$OUT/fswriteclient.elf" fswriteclient.c
gcc -ffreestanding -nostdlib -static -no-pie -O2 -mgeneral-regs-only -Wl,-Ttext-segment=0x8000000000 \
    -o "$OUT/shell2.elf" shell2.c
gcc -ffreestanding -nostdlib -static -no-pie -O2 -mgeneral-regs-only -Wl,-Ttext-segment=0x8000000000 \
    -o "$OUT/netclient.elf" netclient.c
gcc -ffreestanding -nostdlib -static -no-pie -O2 -mgeneral-regs-only -Wl,-Ttext-segment=0x8000000000 \
    -o "$OUT/p1child.elf" p1child.c
gcc -ffreestanding -nostdlib -static -no-pie -O2 -mgeneral-regs-only -Wl,-Ttext-segment=0x8000000000 \
    -o "$OUT/p1init.elf" p1init.c
gcc -ffreestanding -nostdlib -static -no-pie -O2 -mgeneral-regs-only -Wl,-Ttext-segment=0x8000000000 \
    -o "$OUT/p2notif.elf" p2notif.c
gcc -ffreestanding -nostdlib -static -no-pie -O2 -mgeneral-regs-only -Wl,-Ttext-segment=0x8000000000 \
    -o "$OUT/p4cap.elf" p4cap.c
gcc -ffreestanding -nostdlib -static -no-pie -O2 -mgeneral-regs-only -Wl,-Ttext-segment=0x8000000000 \
    -o "$OUT/p3loader.elf" p3loader.c
gcc -ffreestanding -nostdlib -static -no-pie -O2 -mgeneral-regs-only -Wl,-Ttext-segment=0x8000000000 \
    -o "$OUT/p3child.elf" p3child.c
gcc -ffreestanding -nostdlib -static -no-pie -O2 -mgeneral-regs-only -Wl,-Ttext-segment=0x8000000000 \
    -o "$OUT/apworker.elf" apworker.c
gcc -ffreestanding -nostdlib -static -no-pie -O2 -mgeneral-regs-only -Wl,-Ttext-segment=0x8000000000 \
    -o "$OUT/blkdrvclient.elf" blkdrvclient.c
gcc -ffreestanding -nostdlib -static -no-pie -O2 -Wl,-Ttext-segment=0x8000000000 \
    -o "$OUT/fputest.elf" fputest.c
ld -r -b binary -o "$OUT/fputest_elf.o" "$OUT/fputest.elf"
# Multi-word / queue IPC test: 3 distinct senders + 1 receiver.
gcc -ffreestanding -nostdlib -static -no-pie -O2 -mgeneral-regs-only -DSENDER -DDATA=0xA0 \
    -Wl,-Ttext-segment=0x8000000000 -o "$OUT/ipcsendA.elf" ipcqueue.c
gcc -ffreestanding -nostdlib -static -no-pie -O2 -mgeneral-regs-only -DSENDER -DDATA=0xB0 \
    -Wl,-Ttext-segment=0x8000000000 -o "$OUT/ipcsendB.elf" ipcqueue.c
gcc -ffreestanding -nostdlib -static -no-pie -O2 -mgeneral-regs-only -DSENDER -DDATA=0xC0 \
    -Wl,-Ttext-segment=0x8000000000 -o "$OUT/ipcsendC.elf" ipcqueue.c
gcc -ffreestanding -nostdlib -static -no-pie -O2 -mgeneral-regs-only \
    -Wl,-Ttext-segment=0x8000000000 -o "$OUT/ipcqueue.elf" ipcqueue.c
ld -r -b binary -o "$OUT/ipcsendA_elf.o" "$OUT/ipcsendA.elf"
ld -r -b binary -o "$OUT/ipcsendB_elf.o" "$OUT/ipcsendB.elf"
ld -r -b binary -o "$OUT/ipcsendC_elf.o" "$OUT/ipcsendC.elf"
ld -r -b binary -o "$OUT/ipcqueue_elf.o" "$OUT/ipcqueue.elf"
# IPC round-trip latency benchmark: client + server over ep6/ep7.
gcc -ffreestanding -nostdlib -static -no-pie -O2 -mgeneral-regs-only \
    -Wl,-Ttext-segment=0x8000000000 -o "$OUT/ipcbench.elf" ipcbench.c
gcc -ffreestanding -nostdlib -static -no-pie -O2 -mgeneral-regs-only -DSERVER \
    -Wl,-Ttext-segment=0x8000000000 -o "$OUT/ipcbench_srv.elf" ipcbench.c
ld -r -b binary -o "$OUT/ipcbench_elf.o" "$OUT/ipcbench.elf"
ld -r -b binary -o "$OUT/ipcbench_srv_elf.o" "$OUT/ipcbench_srv.elf"

echo "[testprog] building fair seL4-equivalent Call+Reply bench (2 syscalls/rt)"
gcc -ffreestanding -nostdlib -static -no-pie -O2 -mgeneral-regs-only \
    -Wl,-Ttext-segment=0x8000000000 -o "$OUT/callbench.elf" callbench.c
gcc -ffreestanding -nostdlib -static -no-pie -O2 -mgeneral-regs-only -DSERVER \
    -Wl,-Ttext-segment=0x8000000000 -o "$OUT/callbench_srv.elf" callbench.c
ld -r -b binary -o "$OUT/callbench_elf.o" "$OUT/callbench.elf"
ld -r -b binary -o "$OUT/callbench_srv_elf.o" "$OUT/callbench_srv.elf"

echo "[testprog] building syscall-fastpath Call+Reply bench"
gcc -ffreestanding -nostdlib -static -no-pie -O2 -mgeneral-regs-only \
    -Wl,-Ttext-segment=0x8000000000 -o "$OUT/syscallbench.elf" syscallbench.c
gcc -ffreestanding -nostdlib -static -no-pie -O2 -mgeneral-regs-only -DSERVER \
    -Wl,-Ttext-segment=0x8000000000 -o "$OUT/syscallbench_srv.elf" syscallbench.c
ld -r -b binary -o "$OUT/syscallbench_elf.o" "$OUT/syscallbench.elf"
ld -r -b binary -o "$OUT/syscallbench_srv_elf.o" "$OUT/syscallbench_srv.elf"

echo "[testprog] building syscall-fastpath pure-switch bench"
gcc -ffreestanding -nostdlib -static -no-pie -O2 -mgeneral-regs-only \
    -Wl,-Ttext-segment=0x8000000000 -o "$OUT/switchbench.elf" switchbench.c
gcc -ffreestanding -nostdlib -static -no-pie -O2 -mgeneral-regs-only -DPEER \
    -Wl,-Ttext-segment=0x8000000000 -o "$OUT/switchbench_peer.elf" switchbench.c
ld -r -b binary -o "$OUT/switchbench_elf.o" "$OUT/switchbench.elf"
ld -r -b binary -o "$OUT/switchbench_peer_elf.o" "$OUT/switchbench_peer.elf"

echo "[testprog] building syscall-fastpath entry-only ping bench"
gcc -ffreestanding -nostdlib -static -no-pie -O2 -mgeneral-regs-only \
    -Wl,-Ttext-segment=0x8000000000 -o "$OUT/pingfast.elf" pingfast.c
ld -r -b binary -o "$OUT/pingfast_elf.o" "$OUT/pingfast.elf"

echo "[testprog] building truest parity bench: Call + ReplyRecv (2 syscalls/rt)"
gcc -ffreestanding -nostdlib -static -no-pie -O2 -mgeneral-regs-only \
    -Wl,-Ttext-segment=0x8000000000 -o "$OUT/replyrecvbench.elf" replyrecvbench.c
gcc -ffreestanding -nostdlib -static -no-pie -O2 -mgeneral-regs-only -DSERVER \
    -Wl,-Ttext-segment=0x8000000000 -o "$OUT/replyrecvbench_srv.elf" replyrecvbench.c
ld -r -b binary -o "$OUT/replyrecvbench_elf.o" "$OUT/replyrecvbench.elf"
ld -r -b binary -o "$OUT/replyrecvbench_srv_elf.o" "$OUT/replyrecvbench_srv.elf"

gcc -ffreestanding -nostdlib -static -no-pie -O2 -mgeneral-regs-only -Wl,-Ttext-segment=0x8000000000 -o "$OUT/mcbench.elf" mcbench.c
ld -r -b binary -o "$OUT/mcbench_elf.o" "$OUT/mcbench.elf"
ld -r -b binary -o "$OUT/sender_elf.o" "$OUT/sender.elf"
ld -r -b binary -o "$OUT/receiver_elf.o" "$OUT/receiver.elf"
ld -r -b binary -o "$OUT/spinner_elf.o" "$OUT/spinner.elf"
ld -r -b binary -o "$OUT/clockclient_elf.o" "$OUT/clockclient.elf"
ld -r -b binary -o "$OUT/randomsrv_elf.o" "$OUT/randomsrv.elf"
ld -r -b binary -o "$OUT/randomcli_elf.o" "$OUT/randomcli.elf"
ld -r -b binary -o "$OUT/objectdemo_elf.o" "$OUT/objectdemo.elf"
ld -r -b binary -o "$OUT/topoclient_elf.o" "$OUT/topoclient.elf"
ld -r -b binary -o "$OUT/shmwriter_elf.o" "$OUT/shmwriter.elf"
ld -r -b binary -o "$OUT/shmreader_elf.o" "$OUT/shmreader.elf"
ld -r -b binary -o "$OUT/fsserver_elf.o" "$OUT/fsserver.elf"
ld -r -b binary -o "$OUT/fsclient_elf.o" "$OUT/fsclient.elf"
ld -r -b binary -o "$OUT/shell_elf.o" "$OUT/shell.elf"
ld -r -b binary -o "$OUT/blkclient_elf.o" "$OUT/blkclient.elf"
ld -r -b binary -o "$OUT/fsdiskclient_elf.o" "$OUT/fsdiskclient.elf"
ld -r -b binary -o "$OUT/memfs_elf.o" "$OUT/memfs.elf"
ld -r -b binary -o "$OUT/mountdemo_elf.o" "$OUT/mountdemo.elf"
ld -r -b binary -o "$OUT/mountsrv_elf.o" "$OUT/mountsrv.elf"
ld -r -b binary -o "$OUT/mountclient_elf.o" "$OUT/mountclient.elf"
ld -r -b binary -o "$OUT/blkwrite_elf.o" "$OUT/blkwrite.elf"
ld -r -b binary -o "$OUT/fswrite_elf.o" "$OUT/fswrite.elf"
ld -r -b binary -o "$OUT/fswriteclient_elf.o" "$OUT/fswriteclient.elf"
ld -r -b binary -o "$OUT/shell2_elf.o" "$OUT/shell2.elf"
ld -r -b binary -o "$OUT/netclient_elf.o" "$OUT/netclient.elf"
ld -r -b binary -o "$OUT/p1child_elf.o" "$OUT/p1child.elf"
ld -r -b binary -o "$OUT/p1init_elf.o" "$OUT/p1init.elf"
ld -r -b binary -o "$OUT/p2notif_elf.o" "$OUT/p2notif.elf"
ld -r -b binary -o "$OUT/p4cap_elf.o" "$OUT/p4cap.elf"
ld -r -b binary -o "$OUT/p3loader_elf.o" "$OUT/p3loader.elf"
ld -r -b binary -o "$OUT/p3child_elf.o" "$OUT/p3child.elf"
ld -r -b binary -o "$OUT/apworker_elf.o" "$OUT/apworker.elf"
ld -r -b binary -o "$OUT/blkdrvclient_elf.o" "$OUT/blkdrvclient.elf"

ls -l "$OUT/hello.elf" "$OUT/hello_elf.o"
readelf -h "$OUT/hello.elf" | grep -E "Type|Entry|Machine"
readelf -l "$OUT/hello.elf" | grep -E "LOAD|INTERP|DYNAMIC" || true
# Cheap-syscall cost benchmark (isolates int 0x80 + dispatch).
gcc -ffreestanding -nostdlib -static -no-pie -O2 -mgeneral-regs-only \
    -Wl,-Ttext-segment=0x8000000000 -o "$OUT/sysbench.elf" sysbench.c
ld -r -b binary -o "$OUT/sysbench_elf.o" "$OUT/sysbench.elf"
# Pure context-switch cost benchmark (yield ping-pong).
gcc -ffreestanding -nostdlib -static -no-pie -O2 -mgeneral-regs-only \
    -Wl,-Ttext-segment=0x8000000000 -o "$OUT/yieldbench.elf" yieldbench.c
gcc -ffreestanding -nostdlib -static -no-pie -O2 -mgeneral-regs-only -DPEER \
    -Wl,-Ttext-segment=0x8000000000 -o "$OUT/yieldbench_peer.elf" yieldbench.c
ld -r -b binary -o "$OUT/yieldbench_elf.o" "$OUT/yieldbench.elf"
ld -r -b binary -o "$OUT/yieldbench_peer_elf.o" "$OUT/yieldbench_peer.elf"
# Memory bandwidth microbenchmark.
gcc -ffreestanding -nostdlib -static -no-pie -O2 -mgeneral-regs-only \
    -Wl,-Ttext-segment=0x8000000000 -o "$OUT/membench.elf" membench.c
ld -r -b binary -o "$OUT/membench_elf.o" "$OUT/membench.elf"
# Minimal POSIX server + POSIX-workload benchmark (open/read/close over caps).
gcc -ffreestanding -nostdlib -static -no-pie -O2 -mgeneral-regs-only \
    -Wl,-Ttext-segment=0x8000000000 -o "$OUT/posixserver.elf" posixserver.c
gcc -ffreestanding -nostdlib -static -no-pie -O2 -mgeneral-regs-only \
    -Wl,-Ttext-segment=0x8000000000 -o "$OUT/posixbench.elf" posixbench.c
ld -r -b binary -o "$OUT/posixserver_elf.o" "$OUT/posixserver.elf"
ld -r -b binary -o "$OUT/posixbench_elf.o" "$OUT/posixbench.elf"
# Ring-3 console server + client (console policy in user space).
gcc -ffreestanding -nostdlib -static -no-pie -O2 -mgeneral-regs-only \
    -Wl,-Ttext-segment=0x8000000000 -o "$OUT/consoleserver.elf" consoleserver.c
gcc -ffreestanding -nostdlib -static -no-pie -O2 -mgeneral-regs-only \
    -Wl,-Ttext-segment=0x8000000000 -o "$OUT/consoleclient.elf" consoleclient.c
ld -r -b binary -o "$OUT/consoleserver_elf.o" "$OUT/consoleserver.elf"
ld -r -b binary -o "$OUT/consoleclient_elf.o" "$OUT/consoleclient.elf"
# Ring-3 timer server + client (IRQ + tick accounting in user space).
gcc -ffreestanding -nostdlib -static -no-pie -O2 -mgeneral-regs-only \
    -Wl,-Ttext-segment=0x8000000000 -o "$OUT/timerserver.elf" timerserver.c
gcc -ffreestanding -nostdlib -static -no-pie -O2 -mgeneral-regs-only \
    -Wl,-Ttext-segment=0x8000000000 -o "$OUT/timerclient.elf" timerclient.c
ld -r -b binary -o "$OUT/timerserver_elf.o" "$OUT/timerserver.elf"
ld -r -b binary -o "$OUT/timerclient_elf.o" "$OUT/timerclient.elf"
# Soak test: repeated spawn/wait (task-table + addrspace + cap teardown stress).
gcc -ffreestanding -nostdlib -static -no-pie -O2 -mgeneral-regs-only \
    -Wl,-Ttext-segment=0x8000000000 -o "$OUT/soakinit.elf" soakinit.c
ld -r -b binary -o "$OUT/soakinit_elf.o" "$OUT/soakinit.elf"
# Fault-injection: a task that faults; kernel must kill it and survive.
gcc -ffreestanding -nostdlib -static -no-pie -O2 -mgeneral-regs-only \
    -Wl,-Ttext-segment=0x8000000000 -o "$OUT/badtask.elf" badtask.c
ld -r -b binary -o "$OUT/badtask_elf.o" "$OUT/badtask.elf"
# init / service manager + a minimal supervised service.
gcc -ffreestanding -nostdlib -static -no-pie -O2 -mgeneral-regs-only \
    -Wl,-Ttext-segment=0x8000000000 -o "$OUT/init.elf" init.c
gcc -ffreestanding -nostdlib -static -no-pie -O2 -mgeneral-regs-only \
    -Wl,-Ttext-segment=0x8000000000 -o "$OUT/svc.elf" svc.c
ld -r -b binary -o "$OUT/init_elf.o" "$OUT/init.elf"
ld -r -b binary -o "$OUT/svc_elf.o" "$OUT/svc.elf"

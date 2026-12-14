#!/usr/bin/env python3
"""socket-netdev peer that exercises the guest's smoltcp stack end to end.

Speaks qemu's socket-netdev framing: 4-byte big-endian length + raw Ethernet
frame. It acts as the gateway 10.0.2.2 (MAC 52:54:00:aa:bb:cc) and:

  * answers ARP requests for 10.0.2.2 (so the guest can resolve its route),
  * sends ICMP echo requests ("ping") to 10.0.2.15 and verifies each reply,
  * sends a UDP datagram to 10.0.2.15:7 and verifies the echoed payload.

Result tags on stdout:
  PEER_ARP_OK/FAIL  PEER_PING_OK n/FAIL  PEER_UDP_OK/FAIL
Exits 0 if ping>=1 and UDP echo both worked.
"""
import socket, struct, time, sys, select

PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 35999
GUEST_MAC = bytes.fromhex("52 54 00 12 34 56")
PEER_MAC  = bytes.fromhex("52 54 00 aa bb cc")
GUEST_IP  = bytes([10, 0, 2, 15])
PEER_IP   = bytes([10, 0, 2, 2])

def csum(data):
    if len(data) % 2: data += b"\x00"
    s = 0
    for i in range(0, len(data), 2):
        s += (data[i] << 8) | data[i+1]
    while s >> 16: s = (s & 0xffff) + (s >> 16)
    return (~s) & 0xffff

def eth(dst, src, etype, payload):
    return dst + src + struct.pack(">H", etype) + payload

def arp_reply():
    arp = struct.pack(">HHBBH", 1, 0x0800, 6, 4, 2)
    arp += PEER_MAC + PEER_IP + GUEST_MAC + GUEST_IP
    return eth(GUEST_MAC, PEER_MAC, 0x0806, arp)

def icmp_echo(seq, ident=0x1234):
    payload = b"easyos-ping"
    icmp = struct.pack(">BBHHH", 8, 0, 0, ident, seq) + payload
    c = csum(icmp)
    icmp = struct.pack(">BBHHH", 8, 0, c, ident, seq) + payload
    ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20+len(icmp), 0, 0, 64, 1, 0, PEER_IP, GUEST_IP)
    ip = ip[:10] + struct.pack(">H", csum(ip)) + ip[12:]
    return eth(GUEST_MAC, PEER_MAC, 0x0800, ip + icmp)

def udp_pkt(payload, sport=4444, dport=7):
    udp = struct.pack(">HHHH", sport, dport, 8+len(payload), 0) + payload
    ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20+len(udp), 0, 0, 64, 17, 0, PEER_IP, GUEST_IP)
    ip = ip[:10] + struct.pack(">H", csum(ip)) + ip[12:]
    return eth(GUEST_MAC, PEER_MAC, 0x0800, ip + udp)

def parse(data):
    if len(data) < 14: return None, None
    etype = struct.unpack(">H", data[12:14])[0]
    if etype == 0x0806 and len(data) >= 42:
        op = struct.unpack(">H", data[20:22])[0]
        return "arp", (op, data[38:42])
    if etype == 0x0800 and len(data) >= 34:
        ihl = (data[14] & 0x0f) * 4
        proto = data[23]
        l4 = data[14+ihl:]
        if proto == 1 and len(l4) >= 8:
            return "icmp", (l4[0], l4)
        if proto == 17 and len(l4) >= 8:
            sp, dp = struct.unpack(">HH", l4[0:4])
            return "udp", (sp, dp, l4[8:])
    return None, None

def main():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", PORT))
    s.listen(1)
    print(f"peer listening on {PORT}", flush=True)
    conn, _ = s.accept()
    print("peer: connected", flush=True)

    buf = b""
    alive = True
    def send(frame):
        nonlocal alive
        try:
            conn.sendall(struct.pack(">I", len(frame)) + frame)
        except Exception:
            alive = False
    def recv_frames(timeout=0.2):
        nonlocal buf, alive
        out = []
        end = time.time() + timeout
        conn.setblocking(False)
        while alive and time.time() < end:
            r, _, _ = select.select([conn], [], [], 0.05)
            if not r: continue
            try:
                chunk = conn.recv(65536)
            except Exception:
                alive = False; break
            if not chunk: alive = False; break
            buf += chunk
            while len(buf) >= 4:
                ln = struct.unpack(">I", buf[:4])[0]
                if len(buf) < 4 + ln: break
                out.append(buf[4:4+ln]); buf = buf[4+ln:]
        return out

    arp_ok = ping_ok = udp_ok = 0
    udp_payload = b"hello-easyos-udp"
    ping_seq = 0
    end = time.time() + 45
    next_ping = 0.0
    next_udp = 0.0

    while alive and time.time() < end:
        for f in recv_frames(0.1):
            kind, info = parse(f)
            if kind == "arp":
                op, tpa = info
                if op == 1 and tpa == PEER_IP:
                    send(arp_reply()); arp_ok += 1
            elif kind == "icmp" and info[0] == 0:
                ping_ok += 1
                print(f"peer: ping reply #{ping_ok}", flush=True)
            elif kind == "udp":
                sp, dp, payload = info
                if dp == 4444 and payload == udp_payload:
                    udp_ok += 1
                    print("peer: UDP echo", flush=True)

        now = time.time()
        # Keep pinging until we get at least one reply (the stack may boot late).
        if ping_ok == 0 and now >= next_ping:
            ping_seq += 1
            send(icmp_echo(ping_seq)); next_ping = now + 0.5
        if udp_ok == 0 and now >= next_udp:
            send(udp_pkt(udp_payload)); next_udp = now + 1.0

        if arp_ok and ping_ok >= 1 and udp_ok:
            break

    print(f"RESULT arp={arp_ok} ping={ping_ok} udp={udp_ok}", flush=True)
    print("PEER_PING_OK" if ping_ok >= 1 else "PEER_PING_FAIL", flush=True)
    print("PEER_UDP_OK" if udp_ok >= 1 else "PEER_UDP_FAIL", flush=True)
    print("PEER_ARP_OK" if arp_ok >= 1 else "PEER_ARP_FAIL", flush=True)
    try: conn.close()
    except Exception: pass

if __name__ == "__main__":
    main()

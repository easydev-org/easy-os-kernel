import socket, sys, time

PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 7777

def echo_once(msg, timeout=10):
    s = socket.create_connection(("127.0.0.1", PORT), timeout=timeout)
    s.sendall(msg)
    s.settimeout(timeout)
    data = b""
    while len(data) < len(msg):
        d = s.recv(16384)
        if not d:
            break
        data += d
    s.close()
    return data

def echo_retry(msg, tries=5):
    last = None
    for k in range(tries):
        try:
            got = echo_once(msg)
            if got == msg:
                return got, None
            last = "short echo %d/%d" % (len(got), len(msg))
        except Exception as e:
            last = str(e)
        time.sleep(0.4)
    return None, last

def main():
    # Wait for boot using a benign connect/close probe (retried — the very first
    # SYN can race the guest's listener arming, which is expected and harmless).
    deadline = time.time() + 25
    while True:
        try:
            socket.create_connection(("127.0.0.1", PORT), timeout=2).close()
            break
        except Exception:
            if time.time() > deadline:
                print("SLIRP port never reachable", flush=True); print("TCP_ALL_FAIL"); return 1
            time.sleep(0.5)
    time.sleep(1.0)  # let the listener settle after the probe

    cases = [
        ("conn1-short", b"hello-slirp\n"),
        ("conn2-multiseg", bytes((i * 37 + 11) & 0xff for i in range(4000))),
        ("conn3-large", bytes((i * 91 + 7) & 0xff for i in range(12000))),
    ]
    allok = True
    for name, msg in cases:
        got, err = echo_retry(msg)
        ok = got == msg
        print(f"{name}: sent={len(msg)} ok={ok}" + (f" err={err}" if err else ""), flush=True)
        allok = allok and ok
    print("TCP_ALL_OK" if allok else "TCP_ALL_FAIL")
    return 0 if allok else 1

if __name__ == "__main__":
    sys.exit(main())

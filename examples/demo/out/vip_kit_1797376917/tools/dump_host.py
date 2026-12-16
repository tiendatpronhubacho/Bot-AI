#!/usr/bin/env python3
"""dump_host.py — nhận chunk từ dump.js và ghép thành binary đã giải mã.
Chạy: python3 dump_host.py <bundle_id> [out_path]
"""
import sys, os, frida, time

BUNDLE = sys.argv[1] if len(sys.argv) > 1 else None
OUT = sys.argv[2] if len(sys.argv) > 2 else "decrypted.bin"
chunks = {}

def on_message(msg, data):
    if msg.get("type") != "send":
        return
    p = msg.get("payload") or {}
    if p.get("tag") == "dump" and data:
        chunks[p["off"]] = bytes(data)
    elif p.get("tag") == "dump_done":
        print("[+] dump_done", p)
    elif p.get("tag") == "dump_fail":
        print("[!] dump_fail", p)

def main():
    dev = frida.get_usb_device(timeout=10)
    pid = dev.spawn([BUNDLE]) if BUNDLE else None
    sess = dev.attach(pid if pid is not None else BUNDLE)
    script = sess.create_script(open(os.path.join(os.path.dirname(__file__), "dump.js")).read())
    script.on("message", on_message)
    script.load()
    if pid is not None:
        dev.resume(pid)
    print("[*] chờ app chạy… Ctrl-C để ghi file")
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        pass
    if not chunks:
        print("[!] không nhận được chunk nào"); return
    total = max(chunks) + len(chunks[max(chunks)])
    buf = bytearray(total)
    for off, b in chunks.items():
        buf[off:off + len(b)] = b
    open(OUT, "wb").write(buf)
    print(f"[+] ghi {len(buf)} bytes → {OUT}")

if __name__ == "__main__":
    main()

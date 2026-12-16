#!/usr/bin/env python3
"""capture_host.py — chạy hook + ghi capture.jsonl + giải mã tự động.
Dùng: python3 capture_host.py <bundle|pid> [-l hook.js] [-o capture.jsonl]
"""
import argparse, base64, json, os, sys, time
import frida

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("target")
    ap.add_argument("-l", "--script", default=None)
    ap.add_argument("-o", "--out", default="capture.jsonl")
    ap.add_argument("--keys", default="", help="key hex, cách nhau bởi dấu phẩy")
    a = ap.parse_args()

    here = os.path.dirname(os.path.abspath(__file__))
    js_path = a.script or os.path.join(here, "..", "hooks", "full_hook.js")
    src = open(js_path, "r", encoding="utf-8").read()
    dev = frida.get_usb_device(timeout=10)
    sess = dev.attach(a.target)
    script = sess.create_script(src)
    fh = open(a.out, "a", encoding="utf-8", buffering=1)

    def on_message(msg, data):
        if msg.get("type") == "send":
            p = msg.get("payload") or {}
            fh.write(json.dumps(p, ensure_ascii=False) + "\n")
            tag = p.get("tag")
            if tag in ("resp", "req"):
                body = p.get("body") or ""
                if body:
                    print(f"[{tag}] {p.get('url','')[:90]} len={len(body)}")
            elif tag in ("crypto", "hmac", "sha_out", "verify", "verify_forced"):
                print(f"[{tag}] {json.dumps({k: v for k, v in p.items() if k in ('fn','key','iv','digest','alg')}, ensure_ascii=False)}")
            elif tag and tag.startswith("hook_fail"):
                print("[hook_fail]", p)
        else:
            print("[err]", msg.get("description", msg)[:200])

    script.on("message", on_message)
    script.load()
    print(f"[*] hook loaded → ghi vào {a.out}. Ctrl-C để dừng.")
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        pass
    fh.close()
    print("[*] xong. Giờ chạy: python3 decrypt_capture.py", a.out)

if __name__ == "__main__":
    main()

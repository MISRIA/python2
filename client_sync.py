import argparse
import hashlib
import os
import time
import requests
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from app.security import derive_content_key


def encrypt_file(path: str) -> tuple[bytes, bytes, bytes, bytes]:
    data = open(path, "rb").read()
    key = derive_content_key(data)
    aes = AESGCM(key)
    nonce = os.urandom(12)
    ct = aes.encrypt(nonce, data, None)
    return data, key, nonce, ct


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("folder")
    ap.add_argument("--server", default="http://localhost:5000")
    args = ap.parse_args()
    print("Watching", args.folder)
    seen = {}
    while True:
        for root, _, files in os.walk(args.folder):
            for fn in files:
                p = os.path.join(root, fn)
                mtime = os.path.getmtime(p)
                if seen.get(p) == mtime:
                    continue
                seen[p] = mtime
                data, key, nonce, ct = encrypt_file(p)
                print("Encrypted", fn, "size", len(data))
                # upload to server form endpoint
                try:
                    requests.post(args.server + "/upload", files={"file": (fn, data)})
                    print("Uploaded", fn)
                except Exception as e:
                    print("Upload failed:", e)
        time.sleep(2)


if __name__ == "__main__":
    main()



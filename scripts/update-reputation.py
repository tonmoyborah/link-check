"""Refresh the bundled public phishing index. Run from any directory."""
import hashlib
from pathlib import Path
import re
import struct
import time
import urllib.request

URL = "https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/master/phishing-domains-ACTIVE.txt"
DESTINATION = Path(__file__).resolve().parents[1] / "app/src/main/assets/phishing-sha256.bin"
with urllib.request.urlopen(URL, timeout=45) as response:
    data = response.read(40 * 1024 * 1024 + 1)
if len(data) > 40 * 1024 * 1024:
    raise ValueError("Feed exceeds limit")
hosts = {line.strip().lower() for line in data.decode("utf-8").splitlines()
         if re.fullmatch(r"[a-zA-Z0-9.-]{1,253}", line.strip()) and "." in line.strip()}
if not 1000 <= len(hosts) <= 750000:
    raise ValueError("Unexpected feed size")
hashes = sorted(hashlib.sha256(host.encode("ascii")).digest() for host in hosts)
DESTINATION.write_bytes(b"PH01" + struct.pack(">Q", int(time.time())) + b"".join(hashes))
print(f"Wrote {len(hashes)} domain hashes")

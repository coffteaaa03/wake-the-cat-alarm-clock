#!/usr/bin/env python3
"""World's Worst Alarm Clock: Wake the Cat (make.fun entry).

Writes one caption-free funny image to /output/entry.png: a giant
impossibly sleepy orange cat sleeps blissfully with one paw pressed down
on a tiny twin-bell alarm clock, squashing it wide and flat; the clock's
panicked face screams silently, bells bent, tiny arms flailing, sweat
flying, vibration lines showing frantic ringing that changes nothing.
No text and no numerals anywhere in the picture. The image asset
(entry.png, 1024x1024 PNG) ships in this repo and is copied
byte-for-byte after gate checks. Self-contained: no network, no secrets.
"""

import hashlib
import os
import struct
import zlib
from pathlib import Path

HERE = Path(__file__).resolve().parent
ASSET = HERE / "entry.png"
OUTPUT_PATH = Path(os.environ.get("ENTRY_OUT", "/output/entry.png"))
MAX_BYTES = 1024 * 1024  # bounty gate: at most 1 MiB
EXPECTED_SIZE = (1024, 1024)  # bounty gate: exactly 1024x1024


def check_asset(path: Path) -> bytes:
    """Verify the shipped asset passes the bounty image gate."""
    if not path.is_file():
        raise SystemExit(f"missing entry image asset: {path}")
    data = path.read_bytes()
    if not 0 < len(data) <= MAX_BYTES:
        raise SystemExit(f"entry image must be at most 1 MiB, got {len(data)}")
    if data[:8] != b"\x89PNG\r\n\x1a\n":
        raise SystemExit("entry image must be a PNG")
    width, height = struct.unpack(">II", data[16:24])
    if (width, height) != EXPECTED_SIZE:
        raise SystemExit(f"entry image must be 1024x1024, got {width}x{height}")
    # Walk every PNG chunk and verify its CRC, so a truncated or corrupted
    # asset fails here instead of at the sealed scorer.
    pos = 8
    saw_iend = False
    while pos + 8 <= len(data):
        (length,) = struct.unpack(">I", data[pos:pos + 4])
        tag = data[pos + 4:pos + 8]
        end = pos + 8 + length
        if end + 4 > len(data):
            raise SystemExit(f"truncated PNG chunk {tag!r}")
        (crc,) = struct.unpack(">I", data[end:end + 4])
        if zlib.crc32(data[pos + 4:end]) & 0xFFFFFFFF != crc:
            raise SystemExit(f"bad CRC in PNG chunk {tag!r}")
        saw_iend = saw_iend or tag == b"IEND"
        pos = end + 4
    if not saw_iend or pos != len(data):
        raise SystemExit("entry image is not a whole PNG")
    return data


def main() -> None:
    data = check_asset(ASSET)
    OUTPUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT_PATH.write_bytes(data)
    digest = hashlib.sha256(data).hexdigest()
    print(f"wrote {OUTPUT_PATH} ({len(data)} bytes, 1024x1024, sha256 {digest})")


if __name__ == "__main__":
    main()

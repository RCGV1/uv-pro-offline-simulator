"""Build offline P1 bitmap drawing records, NOT firmware or a proven boot path.

Plain PBM reference: https://netpbm.sourceforge.net/doc/pbm.html
This deliberately rejects trailing junk/multiple images rather than ignoring it.
No device, transport, resource replacement, setting, or firmware APIs are used.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import stat
import sys

MAX_INPUT_BYTES = 128 * 1024
MAX_WIDTH = 128
MAX_HEIGHT = 124
CANVAS_WIDTH = 155
CANVAS_HEIGHT = 124
STRIP_ROWS = 8
BATCH_BYTES = 510


def parse_p1(raw):
    """Return width, height, row-major MSB-first bytes; 1 means PBM black."""
    if not isinstance(raw, bytes) or len(raw) > MAX_INPUT_BYTES:
        raise ValueError("expected P1 bytes of at most 128 KiB")
    # CR and LF both terminate PBM comments. Compact pixel rows are legal.
    clean = re.sub(rb"#[^\r\n]*", b"", raw)
    match = re.fullmatch(
        rb"P1[ \t\r\n\v\f]+([0-9]{1,3})[ \t\r\n\v\f]+"
        rb"([0-9]{1,3})[ \t\r\n\v\f]+(.*)", clean, re.DOTALL)
    if match is None:
        raise ValueError("expected one ASCII P1 header and raster")
    width, height = int(match[1]), int(match[2])
    if not 8 <= width <= MAX_WIDTH or width % 8 or not 1 <= height <= MAX_HEIGHT:
        raise ValueError("offline policy: width 8..128 divisible by 8; height 1..124")
    pixels = re.sub(rb"[ \t\r\n\v\f]", b"", match[3])
    if len(pixels) != width * height or re.search(rb"[^01]", pixels):
        raise ValueError("expected exactly width*height binary pixels; no trailing data")
    packed = bytearray(len(pixels) // 8)
    for index, pixel in enumerate(pixels):
        if pixel == ord("1"):
            packed[index // 8] |= 0x80 >> (index % 8)
    return width, height, bytes(packed)


def frame_record(body):
    """Length counts opcode/body, not the one- or two-byte prefix."""
    if not isinstance(body, bytes) or not 1 <= len(body) <= 0x7FFF:
        raise ValueError("record body must contain 1..32767 bytes")
    length = len(body)
    prefix = bytes([length]) if length <= 127 else bytes([0x80 | (length >> 8), length & 255])
    return prefix + body


def build_bitmap(raw, *, x=0, y=0, invert=False):
    width, height, packed = parse_p1(raw)
    if type(x) is not int or type(y) is not int or type(invert) is not bool:
        raise ValueError("expected integer coordinates and boolean invert")
    if x < 0 or y < 0 or x + width > CANVAS_WIDTH or y + height > CANVAS_HEIGHT:
        raise ValueError("bitmap must fit the tooling-policy 155x124 logical canvas")
    if invert:
        packed = bytes(value ^ 255 for value in packed)
    stride = width // 8
    records = []
    for row in range(0, height, STRIP_ROWS):
        rows = min(STRIP_ROWS, height - row)
        bits = packed[row * stride:(row + rows) * stride]
        records.append(frame_record(bytes([0x1D, x, y + row, width, rows]) + bits))
    batches = []
    batch = b""
    for record in records:
        if len(batch) + len(record) > BATCH_BYTES:
            batches.append(batch)
            batch = b""
        batch += record
    if batch:
        batches.append(batch)
    manifest = {
        "kind": "OFFLINE_BITMAP_DRAWING_DATA_NOT_FIRMWARE",
        "inputSHA256": hashlib.sha256(raw).hexdigest(),
        "packedSHA256": hashlib.sha256(packed).hexdigest(),
        "width": width, "height": height, "x": x, "y": y, "invert": invert,
        "pixelBytes": len(packed), "recordCount": len(records),
        "recordBytes": [len(record) for record in records],
        "batchBytes": [len(batch) for batch in batches],
        "batchSHA256": [hashlib.sha256(batch).hexdigest() for batch in batches],
        "hardwareAccess": False, "protocolWritePerformed": False,
        "firmwareModified": False, "nativeBootObserved": False,
        "bootInvocationProven": False, "clearedToFlash": False,
        "limitations": [
            "Encoding matches static VM serializer/MCU consumer evidence; this is not a startup trace.",
            "PBM black maps to set/foreground bits unless inverted; physical colors/orientation are unverified.",
            "Dimensions, logical canvas and strip limits are conservative tooling policy, not native maxima.",
            "Batches contain only framed drawing records, no internal command/sequence or link envelope.",
            "Each batch needs established buffer-consumption/flow control; concatenating batches is unsafe.",
            "No clear/color/scale/origin commands are emitted; a future source hook must establish drawing state.",
            "No resource-file word swapping, VM hook, record-185 edit or executable firmware is produced.",
        ],
    }
    return packed, records, batches, manifest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("p1", type=Path)
    parser.add_argument("new_directory", type=Path)
    parser.add_argument("--x", type=int, default=0)
    parser.add_argument("--y", type=int, default=0)
    parser.add_argument("--invert", action="store_true")
    args = parser.parse_args()
    if not stat.S_ISREG(args.p1.stat().st_mode):
        parser.error("input must be an offline regular file")
    with args.p1.open("rb") as source:
        raw = source.read(MAX_INPUT_BYTES + 1)
    packed, records, batches, manifest = build_bitmap(raw, x=args.x, y=args.y, invert=args.invert)
    # Exclusive directory creation prevents overwriting prior offline work.
    args.new_directory.mkdir(exist_ok=False)
    (args.new_directory / "bitmap.packed-msb.bin").write_bytes(packed)
    for index, batch in enumerate(batches):
        (args.new_directory / f"drawing-batch-{index:02d}.bin").write_bytes(batch)
    (args.new_directory / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="ascii")
    print(f"Prepared {len(records)} bitmap records in {len(batches)} OFFLINE batches. NOT firmware; NOTHING SENT.")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError) as error:
        print(f"error: {error}", file=sys.stderr)
        raise SystemExit(2)

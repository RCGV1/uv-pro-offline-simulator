"""Prepare the pinned stock v147 corpus on Linux with the shared scatter decoder."""

import argparse
import ctypes as c
from pathlib import Path
from struct import unpack_from

from firmware_filesystem import FirmwareFilesystem


ROOT = Path(__file__).resolve().parent.parent


def normalize_words(raw):
    if len(raw) % 2:
        raise ValueError("Stock application data must contain complete 16-bit words.")
    normalized = bytearray(len(raw))
    normalized[::2], normalized[1::2] = raw[1::2], raw[::2]
    return normalized


def initial_ram(arm):
    # These coordinates are read only after FirmwareFilesystem pins the entire
    # stock container. They match V147RAMInitialization in the native preparer.
    flash_base = 0x08002800
    ram_base = 0x20000000
    source, destination, count, handler, _, zero_start, zero_count = unpack_from(
        "<7I", arm, 0x0801E7D8 - flash_base)
    source_offset = source - flash_base
    if (destination, count, handler, zero_start, zero_count) != (
            ram_base, 0x11E4, 0x08003A92, ram_base + 0x11E4, 0x3DAC
    ) or not 0 <= source_offset < len(arm):
        raise ValueError("Unexpected v147 scatter table.")
    core = c.CDLL(str(ROOT / ".local/uvpro_native.so"))
    decode = core.uvp_scatter_decode
    decode.argtypes = [c.c_char_p, c.c_size_t, c.c_void_p, c.c_size_t, c.POINTER(c.c_size_t)]
    decode.restype = c.c_int
    compressed = bytes(arm[source_offset:])
    destination = c.create_string_buffer(count + zero_count)
    consumed = c.c_size_t()
    status = decode(compressed, len(compressed), destination, count, c.byref(consumed))
    if status != 0:
        raise ValueError(f"Scatter initialization failed with status {status}.")
    return destination.raw


def prepare(source, output):
    with source.open("rb") as stock:
        raw = stock.read(2 * 1024 * 1024 + 1)
    files = FirmwareFilesystem(raw).files
    vm = normalize_words(files["vm.app"])
    arm = normalize_words(files["dis_firmware.bin"])
    ram = initial_ram(arm)
    output.mkdir()
    for name, data in (("stock-v147.bin", raw), ("vm.normalized.bin", vm),
                       ("dis_firmware.arm.bin", arm), ("initial-ram.bin", ram)):
        (output / name).write_bytes(data)
    for name, payload in files.items():
        path = output / "extracted" / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(payload)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("output", type=Path)
    arguments = parser.parse_args()
    try:
        prepare(arguments.source, arguments.output)
    except (OSError, ValueError) as error:
        parser.exit(1, f"Stock preparation: {error}\n")

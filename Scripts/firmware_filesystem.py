"""Read-only resource view of the pinned stock v147 OTA bytes.

Coordinates describe the OTA's iFel image, not a physical partition or a
successful runtime mount. Payloads retain the vendor's raw word order; no
normalization, decompression, execution, path I/O or candidate admission occurs.
Layout follows FirmwareResearch.swift's FirmwareContainer/FirmwareFilesystem
and the byte comparisons in .local/startup-filesystem-audit/audit.py.
"""

from dataclasses import dataclass
import hashlib
from types import MappingProxyType
from typing import Mapping


_MAX_BYTES = 2 * 1024 * 1024
_OTA_SHA256 = "7fa32533d2c974a8c5d57371a25aac4a9c204c5060359b76950f2bd1e602c97c"
_IMAGE_OFFSET = 0x800
_CSR_OFFSET = 0x3A
_CSR_LENGTH_OFFSET = _CSR_OFFSET + 10
_FILESYSTEM_DESCRIPTOR_LENGTH = 0x40E
_FILESYSTEM_WRAPPER = 0x774
# These exact shared extents exist in stock. No other overlap is admitted.
_STOCK_ALIASES = frozenset((
    frozenset(("headers/20.idx", "headers/41.idx")),
    frozenset(("headers/39.idx", "headers/40.idx")),
    frozenset(("prompts/20.prm", "prompts/41.prm")),
))


def _span(raw, start, size):
    if start < 0 or size < 0 or start > len(raw) or size > len(raw) - start:
        raise ValueError("truncated or out-of-bounds filesystem extent")
    return raw[start:start + size]


def _uint(raw, start, size):
    return int.from_bytes(_span(raw, start, size), "little")


def _pdp32(raw, start):
    value = _uint(raw, start, 4)
    return (value >> 16) | ((value & 0xffff) << 16)


@dataclass(frozen=True, slots=True)
class FirmwareFilesystemEntry:
    """Table index and full relative path (root is the empty path).

    File offset/size are iFel-relative bytes. Directories have offset None and
    size equal to their child count, not a payload length.
    """

    index: int
    path: str
    is_directory: bool
    offset: int | None
    size: int


def _parse_image(image):
    count = _uint(image, 8, 2)
    table_end = 10 + count * 12
    if not count or table_end > len(image):
        raise ValueError("invalid filesystem entry count")
    rows, names, metadata = [], {}, [(0, table_end)]
    for index in range(count):
        cursor = 10 + index * 12
        flags = _pdp32(image, cursor)
        offset = _pdp32(image, cursor + 4)
        size = _pdp32(image, cursor + 8)
        if flags & 0x3f000000:
            raise ValueError("unsupported filesystem entry flags")
        directory = bool(flags & 0x80000000)
        name_start = (flags & 0xffffff) * 2
        if index == 0:
            if name_start != 0 or not directory:
                raise ValueError("invalid filesystem root")
        else:
            if name_start < table_end:
                raise ValueError("name overlaps filesystem table")
            length = _uint(image, name_start, 2)
            name_end = name_start + 2 + length * 2
            if not length or name_end > len(image):
                raise ValueError("invalid or truncated filesystem name")
            names[index] = (name_start + 2, name_end)
            metadata.append((name_start, name_end))
        if directory:
            # Directory offsets are one-based table indexes, not byte offsets.
            first = offset - 1
            if first < 0 or first > count or size > count - first:
                raise ValueError("invalid directory child range")
        else:
            if offset * 2 < table_end or offset * 2 > len(image) or size > len(image) - offset * 2:
                raise ValueError("invalid file payload extent")
        rows.append((directory, offset, size))

    metadata.sort()
    if any(right[0] < left[1] for left, right in zip(metadata, metadata[1:])):
        raise ValueError("overlapping filesystem names or table")
    # Validate disjoint metadata before decoding, bounding total decoded text.
    decoded = {0: ""}
    for index, (start, end) in names.items():
        try:
            name = image[start:end].decode("utf-16-le", errors="strict")
        except UnicodeError as error:
            raise ValueError("invalid UTF-16 filesystem name") from error
        if name in ("", ".", "..") or any(char in name for char in ("/", "\\", "\0")):
            raise ValueError("unsafe filesystem name")
        decoded[index] = name

    entries, paths, visited, scheduled = {}, set(), set(), {0}
    pending = [(0, "", 0)]
    while pending:
        index, parent, depth = pending.pop()
        if depth > 64 or index in visited:
            raise ValueError("filesystem tree cycle, repeated child or excessive depth")
        visited.add(index)
        directory, offset, size = rows[index]
        name = decoded[index]
        path = parent + "/" + name if parent else name
        if path in paths:
            raise ValueError("duplicate filesystem path")
        paths.add(path)
        entries[index] = FirmwareFilesystemEntry(index, path, directory,
                                                 None if directory else offset * 2, size)
        if directory:
            for child in range(offset - 1, offset - 1 + size):
                if child in scheduled:
                    raise ValueError("filesystem tree cycle or repeated child")
                scheduled.add(child)
                pending.append((child, path, depth + 1))
    if len(visited) != count:
        raise ValueError("unreachable filesystem entries")

    extents = sorted((entry.offset, entry.offset + entry.size, entry.path)
                     for entry in entries.values() if not entry.is_directory and entry.size)
    # Merge metadata and payloads so files cannot alias names or the header.
    occupied = sorted([(start, end, None) for start, end in metadata] + extents,
                      key=lambda row: (row[0], row[1]))
    for left, right in zip(occupied, occupied[1:]):
        if right[0] < left[1]:
            if (left[:2] != right[:2] or left[2] is None or right[2] is None
                    or frozenset((left[2], right[2])) not in _STOCK_ALIASES):
                raise ValueError("overlapping filesystem extents")
    for entry in entries.values():
        if not entry.is_directory and not entry.size:
            if any(start <= entry.offset < end for start, end in metadata):
                raise ValueError("empty file offset overlaps metadata")
    files = {entry.path: _span(image, entry.offset, entry.size)
             for entry in entries.values() if not entry.is_directory}
    return tuple(entries[index] for index in range(count)), MappingProxyType(files)


def _ota_filesystem_image(rawbytes):
    if _span(rawbytes, 0, 8) != b"APPUHDR2":
        raise ValueError("invalid OTA container magic")
    csr = rawbytes.find(b"CSR-dfu")
    if csr != 0x3a:
        raise ValueError("invalid pinned CSR container offset")
    declared = _uint(rawbytes, csr + 10, 4)
    header = _uint(rawbytes, csr + 14, 2)
    if header < 80 or declared < header or declared > len(rawbytes) - csr:
        raise ValueError("invalid CSR container length")
    fs = rawbytes.find(b"fsr_dfu1", csr + header, csr + declared)
    if fs != 1908 or fs + 8 + 128 + 4 != _IMAGE_OFFSET:
        raise ValueError("invalid pinned resource filesystem offset")
    if _span(rawbytes, _IMAGE_OFFSET, 4) != b"iFel":
        raise ValueError("invalid iFel magic")
    image_size = _pdp32(rawbytes, _IMAGE_OFFSET + 4) * 2
    if image_size < 10 or image_size > csr + declared - _IMAGE_OFFSET:
        raise ValueError("invalid declared iFel image size")
    image = _span(rawbytes, _IMAGE_OFFSET, image_size)
    return image


@dataclass(frozen=True, slots=True, init=False)
class FirmwareFilesystem:
    """Accept exact immutable bytes, <=2MiB, of the pinned stock OTA only.

    sha256 covers the whole OTA; image_sha256 covers exactly image_bytes,
    starting at OTA 0x800 and ending at the iFel-declared word length.
    There are no path, configuration, hash override or output arguments.
    """

    sha256: str
    image_bytes: bytes
    image_sha256: str
    files: Mapping[str, bytes]
    entries: tuple[FirmwareFilesystemEntry, ...]

    def __init__(self, rawbytes):
        if type(rawbytes) is not bytes or not 1 <= len(rawbytes) <= _MAX_BYTES:
            raise ValueError("OTA must be exact immutable bytes within the 2MiB budget")
        sha256 = hashlib.sha256(rawbytes).hexdigest()
        if sha256 != _OTA_SHA256:
            raise ValueError("requires the pinned stock v147 OTA SHA256")
        image = _ota_filesystem_image(rawbytes)
        entries, files = _parse_image(image)
        object.__setattr__(self, "sha256", sha256)
        object.__setattr__(self, "image_bytes", image)
        object.__setattr__(self, "image_sha256", hashlib.sha256(image).hexdigest())
        object.__setattr__(self, "files", files)
        object.__setattr__(self, "entries", entries)

def inspect_mcu_update_package(stock, package, expected_mcu):
    """Check a supplied UV-Pro package against an independently built MCU image.

    This only inspects bytes. The stock updater still owns package validation
    and the loader decides whether a staged package can boot.
    """
    baseline = FirmwareFilesystem(stock)
    if type(package) is not bytes or not 0 < len(package) <= _MAX_BYTES:
        raise ValueError("OTA must be exact immutable bytes within the 2MiB budget")
    if (_span(package, 0, 12) != stock[:12] or _span(package, 12, 8) != stock[12:20]
            or _span(package, 42, 8) != b"PARTDATA" or _span(package, 54, 4) != stock[54:58]):
        raise ValueError("requires a UV-Pro OTA with the stock DFU partition layout")
    partition_end = 54 + int.from_bytes(_span(package, 50, 4), "big")
    if (partition_end <= _IMAGE_OFFSET or _span(package, partition_end, 8) != b"APPUPFTR"
            or int.from_bytes(_span(package, partition_end + 8, 4), "big") != len(package) - partition_end - 12):
        raise ValueError("invalid OTA partition or footer extent")
    image = _ota_filesystem_image(package)
    if (_IMAGE_OFFSET + len(image) > partition_end
            or _CSR_OFFSET + _uint(package, _CSR_LENGTH_OFFSET, 4) > partition_end):
        raise ValueError("resource filesystem extends beyond the OTA partition")
    filesystem_end = _IMAGE_OFFSET + len(image)
    if (filesystem_end + 20 != partition_end
            or _CSR_OFFSET + _uint(package, _CSR_LENGTH_OFFSET, 4) != filesystem_end + 4
            or _uint(package, _FILESYSTEM_DESCRIPTOR_LENGTH, 4) != filesystem_end - _FILESYSTEM_WRAPPER):
        raise ValueError("OTA filesystem and partition lengths disagree")
    # DFU headers and embedded persistent-store records match the baseline.
    # The two variable fields describe the changed application filesystem size.
    if (package[_CSR_OFFSET:_CSR_LENGTH_OFFSET] != stock[_CSR_OFFSET:_CSR_LENGTH_OFFSET]
            or package[_CSR_LENGTH_OFFSET + 4:_FILESYSTEM_DESCRIPTOR_LENGTH]
                != stock[_CSR_LENGTH_OFFSET + 4:_FILESYSTEM_DESCRIPTOR_LENGTH]
            or package[_FILESYSTEM_DESCRIPTOR_LENGTH + 4:_FILESYSTEM_WRAPPER]
                != stock[_FILESYSTEM_DESCRIPTOR_LENGTH + 4:_FILESYSTEM_WRAPPER]):
        raise ValueError("OTA replaces stock DFU configuration or persistent-store records")
    entries, files = _parse_image(image)
    if {(entry.path, entry.is_directory) for entry in entries} != {
            (entry.path, entry.is_directory) for entry in baseline.entries}:
        raise ValueError("OTA filesystem inventory differs from stock v147")
    mcu_path = "dis_firmware.bin"
    if any(contents != files[name] for name, contents in baseline.files.items() if name != mcu_path):
        raise ValueError("OTA replaces a stock companion resource")
    if type(expected_mcu) is not bytes or not expected_mcu or len(expected_mcu) % 2:
        raise ValueError("expected MCU image must contain complete 16-bit words")
    stored = files[mcu_path]
    if len(stored) != len(expected_mcu):
        raise ValueError("OTA MCU length differs from the independently built binary")
    mcu = bytearray(len(stored))
    mcu[::2], mcu[1::2] = stored[1::2], stored[::2]
    if mcu != expected_mcu:
        raise ValueError("OTA MCU bytes differ from the independently built binary")
    audit = {"packageSHA256": hashlib.sha256(package).hexdigest(),
             "mcuSHA256": hashlib.sha256(mcu).hexdigest(), "mcuBytes": len(mcu),
             "partitionEnd": partition_end, "companionFilesCompared": len(files) - 1,
             "persistentStorePayloadUnchanged": True}
    return audit, bytes(mcu)

"""Bounded admission of normalized images for offline emulation only.

admit_image(image, kind) accepts only the stock pin. Candidate admission needs
the pinned baseline bytes and explicit manifest JSON bytes (UTF-8, <=64KiB):
    {"schema": 1, "kind": "vm", "sourceBaseSHA256": "...",
     "candidateSHA256": "...", "changedRanges": [{"start": 50, "end": 51}],
     "provenance": {"label": "local experiment"}}
Ranges are maximal contiguous runs of differing bytes, in ascending file-byte
coordinates, with exclusive ends. They are not permission masks or addresses.
Provenance and hashes are audit metadata, not authentication or evidence that
stock ABI/runtime contracts survive changes. No input is executed or modified.
There is deliberately no path reader, candidate generator, CLI or output writer.
"""

from dataclasses import dataclass
import hashlib
import json
import re

from emulate_native_boot import IMAGE_BYTES as MCU_BYTES, IMAGE_SHA256 as MCU_SHA256
from xap2_trace import VM_HASH, load_vm


MAX_IMAGE_BYTES = 600000
MAX_MANIFEST_BYTES = 64 * 1024
MAX_CHANGED_RANGES = 1024
MAX_JSON_DEPTH = 8
VM_HEADER_BYTES = 48
# Protect architectural core vectors, not a claim about the external vector map.
MCU_PROTECTED_BYTES = 16 * 4


@dataclass(frozen=True)
class ChangedRange:
    start: int
    end: int
    before_sha256: str
    after_sha256: str
    regions: tuple[str, ...]


@dataclass(frozen=True)
class RegionImpact:
    region: str
    start: int
    end: int
    changed_bytes: int


@dataclass(frozen=True)
class ImageAdmission:
    kind: str
    mode: str
    image: bytes
    sha256: str
    source_base_sha256: str
    manifest_sha256: str | None
    changed_ranges: tuple[ChangedRange, ...]
    region_impacts: tuple[RegionImpact, ...]
    provenance: tuple[tuple[str, str], ...]
    experimental_code: bool
    runtime_compatibility_verified: bool = False
    recovered_abi_preserved: bool = False
    manifest_authenticated: bool = False

    def to_report(self):
        """Return fresh JSON-safe audit metadata, never firmware bytes."""
        return {
            "schema": 1, "kind": self.kind, "admissionMode": self.mode,
            "imageSHA256": self.sha256, "imageBytes": len(self.image),
            "sourceBaseSHA256": self.source_base_sha256,
            "manifestSHA256": self.manifest_sha256,
            "changedBytes": sum(row.end - row.start for row in self.changed_ranges),
            "changedRanges": [{"start": row.start, "end": row.end,
                               "beforeSHA256": row.before_sha256,
                               "afterSHA256": row.after_sha256,
                               "regions": list(row.regions)} for row in self.changed_ranges],
            "regionImpacts": [{"region": row.region, "start": row.start, "end": row.end,
                               "changedBytes": row.changed_bytes} for row in self.region_impacts],
            "provenance": dict(self.provenance), "experimentalCode": self.experimental_code,
            "runtimeCompatibilityVerified": self.runtime_compatibility_verified,
            "recoveredABIPreserved": self.recovered_abi_preserved,
            "manifestAuthenticated": self.manifest_authenticated, "offlineOnly": True,
        }


def _sha256(raw):
    return hashlib.sha256(raw).hexdigest()


def _kind(value):
    if type(value) is not str or len(value) > 16 or value.strip().lower() not in ("mcu", "vm"):
        raise ValueError("kind must be mcu or vm (normalized image bytes only)")
    return value.strip().lower()


def _image_bytes(raw):
    if type(raw) is not bytes or not 1 <= len(raw) <= MAX_IMAGE_BYTES:
        raise ValueError("image must be immutable bytes within the offline size budget")


def _regions(raw, kind):
    if kind == "vm":
        words, _ = load_vm(raw)
        constants_start = VM_HEADER_BYTES + 2 * len(words)
        return (("vm-header", 0, VM_HEADER_BYTES),
                ("vm-code", VM_HEADER_BYTES, constants_start),
                ("vm-constants", constants_start, len(raw)))
    if (len(raw) != MCU_BYTES or len(raw) < MCU_PROTECTED_BYTES
            or int.from_bytes(raw[:4], "little") != 0x20004F90
            or int.from_bytes(raw[4:8], "little") != 0x08002EB5):
        raise ValueError("invalid normalized MCU length or stock application vector")
    return (("mcu-core-vectors", 0, MCU_PROTECTED_BYTES),
            ("mcu-code-data-unknown", MCU_PROTECTED_BYTES, len(raw)))


def _pinned_baseline(raw, kind):
    _image_bytes(raw)
    expected = VM_HASH if kind == "vm" else MCU_SHA256
    if _sha256(raw) != expected or kind == "mcu" and len(raw) != MCU_BYTES:
        raise ValueError(f"requires the pinned normalized v147 {kind} baseline")
    return expected, _regions(raw, kind)


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate manifest field: {key}")
        result[key] = value
    return result


def _reject_constant(value):
    raise ValueError("non-finite JSON numbers are not permitted")


def _manifest(raw, image_length):
    if type(raw) is not bytes or not 1 <= len(raw) <= MAX_MANIFEST_BYTES:
        raise ValueError("manifest must be UTF-8 JSON bytes within the 64KiB budget")
    try:
        text = raw.decode("utf-8")
    except UnicodeError as error:
        raise ValueError("manifest must be UTF-8 JSON") from error
    # Bound nesting before invoking the JSON decoder, ignoring delimiters in strings.
    depth, quoted, escaped = 0, False, False
    for character in text:
        if quoted:
            if escaped:
                escaped = False
            elif character == "\\":
                escaped = True
            elif character == '"':
                quoted = False
        elif character == '"':
            quoted = True
        elif character in "[{":
            depth += 1
            if depth > MAX_JSON_DEPTH:
                raise ValueError("manifest exceeds the JSON nesting budget")
        elif character in "]}":
            depth -= 1
    try:
        spec = json.loads(text, object_pairs_hook=_unique_object, parse_constant=_reject_constant)
    except (ValueError, RecursionError) as error:
        raise ValueError(f"invalid manifest JSON: {error}") from error
    fields = {"schema", "kind", "sourceBaseSHA256", "candidateSHA256", "changedRanges", "provenance"}
    if type(spec) is not dict or set(spec) != fields:
        raise ValueError("manifest requires exactly schema, kind, source/candidate hashes, changedRanges and provenance")
    if type(spec["schema"]) is not int or spec["schema"] != 1:
        raise ValueError("unsupported candidate manifest schema")
    spec["kind"] = _kind(spec["kind"])
    for field in ("sourceBaseSHA256", "candidateSHA256"):
        if type(spec[field]) is not str or not re.fullmatch(r"[0-9a-f]{64}", spec[field]):
            raise ValueError(f"{field} must be a complete lowercase SHA256")
    provenance = spec["provenance"]
    if (type(provenance) is not dict or not 1 <= len(provenance) <= 32
            or any(type(key) is not str or not 1 <= len(key) <= 64
                   or type(value) is not str or not 1 <= len(value) <= 2048
                   for key, value in provenance.items())):
        raise ValueError("provenance must be a bounded, nonempty flat text object (not authentication)")
    ranges = spec["changedRanges"]
    if type(ranges) is not list or not 1 <= len(ranges) <= MAX_CHANGED_RANGES:
        raise ValueError("changedRanges must be a nonempty bounded list")
    previous_end = -1
    for row in ranges:
        if type(row) is not dict or set(row) != {"start", "end"}:
            raise ValueError("each changed range requires exactly start and end")
        start, end = row["start"], row["end"]
        if (type(start) is not int or type(end) is not int
                or not 0 <= start < end <= image_length or start <= previous_end):
            raise ValueError("changed ranges must be in bounds, sorted, disjoint and non-adjacent")
        previous_end = end
    return spec


def _changed_ranges(baseline, image):
    ranges, start = [], None
    for offset, (before, after) in enumerate(zip(baseline, image)):
        if before != after:
            if start is None:
                if len(ranges) >= MAX_CHANGED_RANGES:
                    raise ValueError("actual changes exceed the range budget")
                start = offset
        elif start is not None:
            ranges.append((start, offset))
            start = None
    if start is not None:
        ranges.append((start, len(image)))
    return tuple(ranges)


def admit_image(image, kind, *, baseline=None, manifest_json=None, experimental_code=False):
    """Validate immutable bytes without I/O; raise ValueError on failed admission.

    The baseline must always match a built-in stock pin, never merely a manifest
    hash. A manifest authorizes only its exact candidate and actual diff. A no-op
    candidate is rejected: admit stock bytes without candidate arguments instead.
    VM headers and MCU core vectors cannot change. All MCU changes are potentially
    code; VM code changes also require experimental_code=True. Even constants-only
    admission establishes neither semantic safety nor runtime/ABI compatibility.
    """
    kind = _kind(kind)
    _image_bytes(image)
    if type(experimental_code) is not bool:
        raise ValueError("experimental_code must be an explicit boolean")
    if manifest_json is None:
        if baseline is not None:
            raise ValueError("candidate baseline requires an explicit manifest")
        digest, regions = _pinned_baseline(image, kind)
        return ImageAdmission(kind, "pinned-baseline", image, digest, digest, None, (),
                              tuple(RegionImpact(name, start, end, 0) for name, start, end in regions),
                              (), experimental_code)
    if baseline is None:
        raise ValueError("candidate admission requires the pinned baseline bytes")
    base_digest, regions = _pinned_baseline(baseline, kind)
    if len(image) != len(baseline):
        raise ValueError("candidate length must equal baseline length; layout changes are unsupported")
    spec = _manifest(manifest_json, len(image))
    digest = _sha256(image)
    if spec["kind"] != kind:
        raise ValueError("manifest image kind does not match requested kind")
    if spec["sourceBaseSHA256"] != base_digest:
        raise ValueError("manifest sourceBaseSHA256 does not match the pinned baseline")
    if spec["candidateSHA256"] != digest:
        raise ValueError("manifest candidateSHA256 does not match the exact candidate bytes")
    protected_end = regions[0][2]
    if image[:protected_end] != baseline[:protected_end]:
        raise ValueError("header/core-vector changes are unsupported; preserve baseline layout")
    if _regions(image, kind) != regions:
        raise ValueError("candidate region layout differs from the validated baseline")
    changed = _changed_ranges(baseline, image)
    if not changed:
        raise ValueError("candidate is unchanged; admit pinned baseline without a manifest")
    declared = tuple((row["start"], row["end"]) for row in spec["changedRanges"])
    if changed != declared:
        raise ValueError("manifest changedRanges must exactly match actual changed byte runs")
    impacts = tuple(RegionImpact(name, start, end,
                                sum(max(0, min(b, end) - max(a, start)) for a, b in changed))
                    for name, start, end in regions)
    if (not experimental_code and any(row.changed_bytes and row.region in
                                     ("vm-code", "mcu-code-data-unknown") for row in impacts)):
        raise ValueError("code or unknown MCU code/data changes require experimental_code=True")
    audited = tuple(ChangedRange(start, end, _sha256(baseline[start:end]), _sha256(image[start:end]),
                                tuple(name for name, a, b in regions if start < b and end > a))
                    for start, end in changed)
    return ImageAdmission(kind, "audited-candidate", image, digest, base_digest, _sha256(manifest_json),
                          audited, impacts, tuple(sorted(spec["provenance"].items())), experimental_code)

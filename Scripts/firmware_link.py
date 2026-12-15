"""Bounded offline codec for v147's internal CSR-to-MCU UART, not BLE/GAIA.

Wire format: FF, big-endian u16 header, payload, payload-only XOR byte.
The header's low 12 bits are the payload length and bit 15 indicates the XOR;
bits 14..12 are ignored by the stock receive parser. Encoders leave them clear.
Sources: UVProRecoveredCore/link_frame.c, DisplayStream.internalLinkPayload,
and stock ARM routines 0x080166b4, 0x08017008 and 0x080128e0.

The 512-byte cap follows recovered C's safety policy, not a claim that stock
rejects all longer complete frames. No firmware commands are executed here.
Synthetic replay provenance means NOT an observed capture; a captured label
is caller-supplied provenance, not authentication of the bytes' origin.
"""

from __future__ import annotations

import base64
import binascii
from dataclasses import dataclass
from functools import reduce
import json
from operator import xor


MAX_PAYLOAD_BYTES = 512
MAX_DRAWING_BATCH_BYTES = MAX_PAYLOAD_BYTES - 2
MAX_FRAME_BYTES = MAX_PAYLOAD_BYTES + 4
MAX_FEED_BYTES = 65536
MAX_REPLAY_BYTES = 1 << 20
MAX_REPLAY_FRAMES = 4096
MAX_REPLAY_WIRE_BYTES = 65536
MAX_PROVENANCE_LABEL_BYTES = 128
REPLAY_KIND = "UVPRO_OFFLINE_UART_REPLAY"


class LinkError(ValueError):
    """Malformed, truncated, or over-budget offline link data."""


@dataclass(frozen=True)
class Frame:
    payload: bytes
    header: int

    @property
    def flags(self) -> int:
        return self.header & 0xf000

    @property
    def has_checksum(self) -> bool:
        return bool(self.header & 0x8000)


@dataclass(frozen=True)
class Replay:
    """Validated complete wire frames, with explicit unverified provenance."""

    frames: tuple[bytes, ...]
    provenance: dict[str, str]


def encode_frame(payload: bytes) -> bytes:
    """Encode up to 512 opaque payload bytes with the required checksum flag."""
    if not isinstance(payload, bytes):
        raise LinkError("payload must be bytes")
    if len(payload) > MAX_PAYLOAD_BYTES:
        raise LinkError("payload exceeds 512 bytes")
    header = (0x8000 | len(payload)).to_bytes(2, "big")
    return b"\xff" + header + payload + bytes([reduce(xor, payload, 0)])


def drawing_payload(sequence: int, batch: bytes) -> bytes:
    """Wrap opaque drawing records as command 0x0d and a single sequence byte.

    This only envelopes caller-supplied records; it does not validate drawing
    semantics, invent a scene, or imply that the firmware will accept a batch.
    """
    if type(sequence) is not int or not 0 <= sequence <= 255:
        raise LinkError("sequence must be an integer byte")
    if not isinstance(batch, bytes):
        raise LinkError("drawing batch must be bytes")
    if len(batch) > MAX_DRAWING_BATCH_BYTES:
        raise LinkError("drawing batch exceeds 510 bytes")
    return bytes([0x0d, sequence]) + batch


class LinkStreamDecoder:
    """Incremental decoder with at most 516 bytes of buffered frame state.

    Non-FF bytes between frames are noise and are skipped. Once an FF starts
    a frame, invalid headers/checksums fail closed rather than guessing a new
    boundary inside its payload. Incoming CSR-to-MCU policy requires bit 15.
    Opt out explicitly with require_incoming=False for TX inspection: a clear
    bit 15 then means no checksum byte, while a set bit still requires valid XOR.
    The stock TX builder at 0x08018c04 sets bit 15; this opt-in policy makes no
    claim that every unchecked header has been observed as native TX.
    Feed calls are bounded to 64 KiB; callers may split larger streams.
    After an error or successful finish, use a new decoder.
    """

    def __init__(self, *, require_incoming: bool = True) -> None:
        if type(require_incoming) is not bool:
            raise LinkError("require_incoming must be a boolean")
        self._require_incoming = require_incoming
        self._buffer = bytearray()
        self._frame_bytes = 0
        self._header = 0
        self._failed = False
        self._finished = False

    @property
    def require_incoming(self) -> bool:
        return self._require_incoming

    def _fail(self, message: str) -> None:
        self._failed = True
        self._buffer.clear()
        raise LinkError(message)

    def feed(self, data: bytes) -> list[Frame]:
        if self._failed or self._finished:
            raise LinkError("decoder is failed or finished; create a new decoder")
        if not isinstance(data, bytes):
            self._fail("stream input must be bytes")
        if len(data) > MAX_FEED_BYTES:
            self._fail("feed exceeds 65536 bytes; split the stream into chunks")
        frames = []
        for value in data:
            if not self._buffer and value != 0xff:
                continue
            self._buffer.append(value)
            if len(self._buffer) == 3:
                header = int.from_bytes(self._buffer[1:3], "big")
                length = header & 0x0fff
                if length > MAX_PAYLOAD_BYTES:
                    self._fail("payload exceeds 512 bytes")
                if self._require_incoming and not header & 0x8000:
                    self._fail("header is missing the payload XOR flag")
                self._header = header
                self._frame_bytes = length + 3 + bool(header & 0x8000)
            if self._frame_bytes and len(self._buffer) == self._frame_bytes:
                has_checksum = bool(self._header & 0x8000)
                payload = bytes(self._buffer[3:-1] if has_checksum else self._buffer[3:])
                if has_checksum and reduce(xor, payload, 0) != self._buffer[-1]:
                    self._fail("payload XOR mismatch")
                frames.append(Frame(payload=payload, header=self._header))
                self._buffer.clear()
                self._frame_bytes = 0
        return frames

    def finish(self) -> None:
        """End the stream, rejecting an incomplete FF/header/payload/checksum."""
        if self._failed:
            raise LinkError("decoder is failed; create a new decoder")
        if self._buffer:
            self._fail("truncated internal UART frame")
        self._finished = True


def _unique_object(pairs: list[tuple[str, object]]) -> dict:
    result = {}
    for key, value in pairs:
        if key in result:
            raise LinkError("duplicate JSON field")
        result[key] = value
    return result


def _reject_constant(value: str) -> None:
    raise LinkError("non-finite JSON constant")


def parse_replay(raw: bytes) -> Replay:
    """Parse strict schema-1 replay JSON without file, device or network access.

    Required fields are kind, schema, framesBase64 and provenance. Provenance
    has exactly kind ('synthetic-fixture' or 'captured-internal-uart') and label
    (1..128 printable ASCII characters, not all spaces). Each canonical base64
    entry holds exactly one complete wire frame, without surrounding noise.
    Limits: 1 MiB JSON, 4096 frames, 65536 total decoded wire bytes.
    """
    if not isinstance(raw, bytes):
        raise LinkError("replay JSON must be bytes")
    if len(raw) > MAX_REPLAY_BYTES:
        raise LinkError("replay JSON exceeds 1 MiB")
    try:
        spec = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_object,
                          parse_constant=_reject_constant)
    except (ValueError, RecursionError) as error:
        raise LinkError("invalid replay JSON") from error
    required = {"kind", "schema", "framesBase64", "provenance"}
    if not isinstance(spec, dict) or set(spec) != required:
        raise LinkError("replay fields must be exactly kind, schema, framesBase64, provenance")
    if spec["kind"] != REPLAY_KIND or type(spec["schema"]) is not int or spec["schema"] != 1:
        raise LinkError("expected UVPRO_OFFLINE_UART_REPLAY schema 1")
    provenance = spec["provenance"]
    if not isinstance(provenance, dict) or set(provenance) != {"kind", "label"}:
        raise LinkError("provenance fields must be exactly kind and label")
    if provenance["kind"] not in ("synthetic-fixture", "captured-internal-uart"):
        raise LinkError("invalid provenance kind")
    label = provenance["label"]
    if (not isinstance(label, str) or not 1 <= len(label) <= MAX_PROVENANCE_LABEL_BYTES
            or not label.strip() or any(not 0x20 <= ord(c) <= 0x7e for c in label)):
        raise LinkError("provenance label must be 1..128 printable ASCII characters")
    entries = spec["framesBase64"]
    if not isinstance(entries, list) or len(entries) > MAX_REPLAY_FRAMES:
        raise LinkError("framesBase64 must be a list of at most 4096 frames")
    frames = []
    wire_bytes = 0
    for index, entry in enumerate(entries):
        if not isinstance(entry, str) or len(entry) > ((MAX_FRAME_BYTES + 2) // 3) * 4:
            raise LinkError(f"frame {index}: invalid or oversized base64 entry")
        try:
            wire = base64.b64decode(entry, validate=True)
        except (ValueError, binascii.Error) as error:
            raise LinkError(f"frame {index}: invalid base64") from error
        if base64.b64encode(wire).decode("ascii") != entry:
            raise LinkError(f"frame {index}: noncanonical base64")
        wire_bytes += len(wire)
        if wire_bytes > MAX_REPLAY_WIRE_BYTES:
            raise LinkError("replay exceeds 65536 decoded wire bytes")
        if (len(wire) < 4 or wire[0] != 0xff
                or len(wire) != (int.from_bytes(wire[1:3], "big") & 0x0fff) + 4):
            raise LinkError(f"frame {index}: expected exactly one complete wire frame")
        decoder = LinkStreamDecoder()
        decoded = decoder.feed(wire)
        decoder.finish()
        if len(decoded) != 1:
            raise LinkError(f"frame {index}: expected exactly one complete wire frame")
        frames.append(wire)
    return Replay(frames=tuple(frames), provenance=dict(provenance))

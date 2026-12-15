"""Offline, TX-only adapter for original immutable VM UART flush chunks.

Calls must be serialized; append each flush exactly once, using the caller's
session cursor. Identical chunks are retained, never deduplicated. There is no
JSON input, firmware execution, device access, timing or RX/event model here.
`captured-internal-uart` is caller attribution, not authenticated provenance.
Neither firmware execution nor physical capture is proved by this adapter.
"""

import base64
import hashlib
import json

from firmware_link import (LinkError, LinkStreamDecoder, MAX_PROVENANCE_LABEL_BYTES,
                           MAX_REPLAY_BYTES, MAX_REPLAY_FRAMES,
                           MAX_REPLAY_WIRE_BYTES, REPLAY_KIND, parse_replay)


MAX_CAPTURE_BYTES = 1 << 20
MAX_CHUNKS = 4096


class VMUARTReplayCapture:
    """Bounded append-only capture with detached evidence and strict replay.

    append accepts exact bytes only, including empty flushes. Invalid types or
    capture-budget overflow reject atomically. Malformed frames instead remain
    evidence: decoding stops without resynchronizing and all subsequent bytes
    remain unexplained. Partial tails can be completed by later appends.
    replay_json raises LinkError for ineligible captures; to_report still works.
    No file I/O is performed and no wire bytes are generated or repaired.
    """

    def __init__(self, label, *, max_capture_bytes=MAX_CAPTURE_BYTES,
                 max_chunks=MAX_CHUNKS):
        if (type(label) is not str
                or not 1 <= len(label) <= MAX_PROVENANCE_LABEL_BYTES
                or not label.strip()
                or any(not 0x20 <= ord(c) <= 0x7e for c in label)):
            raise LinkError("label must be 1..128 printable ASCII characters")
        for name, value, cap in (("max_capture_bytes", max_capture_bytes, MAX_CAPTURE_BYTES),
                                 ("max_chunks", max_chunks, MAX_CHUNKS)):
            if type(value) is not int or not 1 <= value <= cap:
                raise LinkError(f"{name} must be an exact integer in 1..{cap}")
        self._label = label
        self._max_capture_bytes = max_capture_bytes
        self._max_chunks = max_chunks
        self._chunks = []
        self._wire = bytearray()
        self._frames = []
        self._unexplained = []
        self._pending_start = None
        self._error = None
        self._decoder = LinkStreamDecoder()

    def _unexplained_span(self, start, end, reason):
        if (self._unexplained and self._unexplained[-1][1] == start
                and self._unexplained[-1][2] == reason):
            self._unexplained[-1][1] = end
        else:
            self._unexplained.append([start, end, reason])

    def append(self, chunk):
        """Retain one original flush, then incrementally inspect its bytes."""
        if type(chunk) is not bytes:
            raise LinkError("transmission chunk must be exact immutable bytes")
        if len(self._chunks) >= self._max_chunks:
            raise LinkError("capture chunk budget exhausted")
        start = len(self._wire)
        if len(chunk) > self._max_capture_bytes - start:
            raise LinkError("capture byte budget exhausted")
        self._chunks.append(chunk)
        self._wire.extend(chunk)
        if self._error is not None:
            if chunk:
                self._unexplained_span(start, len(self._wire), "unparsed-after-error")
            return
        for offset, value in enumerate(chunk, start):
            # Feed one byte so skipped noise and frames preceding a later error
            # cannot disappear inside a multi-byte decoder call.
            if self._pending_start is None:
                if value != 0xff:
                    self._unexplained_span(offset, offset + 1, "noise")
                    continue
                self._pending_start = offset
            try:
                frames = self._decoder.feed(bytes((value,)))
                if frames and len(self._frames) >= MAX_REPLAY_FRAMES:
                    raise LinkError("complete frame budget exhausted")
            except LinkError as error:
                self._error = {"offset": offset, "message": str(error)}
                self._unexplained_span(self._pending_start, len(self._wire),
                                       "unparsed-after-error")
                self._pending_start = None
                return
            if frames:
                self._frames.append((self._pending_start, offset + 1))
                self._pending_start = None

    def captured_bytes(self):
        """Return the exact concatenation, independent of decoder outcome."""
        return bytes(self._wire)

    def _rejections(self):
        reasons = []
        if not self._wire:
            reasons.append("empty capture")
        if self._pending_start is not None:
            reasons.append("partial internal UART frame")
        if self._unexplained:
            reasons.append("unexplained bytes")
        if self._error is not None:
            reasons.append(self._error["message"])
        if len(self._wire) > MAX_REPLAY_WIRE_BYTES:
            reasons.append("replay exceeds 65536 decoded wire bytes")
        return reasons

    def to_report(self):
        """Return a fully detached, JSON-compatible lossless evidence report.

        Frame, partial-tail and unexplained spans partition the captured bytes;
        chunks separately retain original flush boundaries and hashes.
        """
        wire = self.captured_bytes()

        def span(start, end):
            data = wire[start:end]
            return {"offset": start, "length": len(data), "bytesHex": data.hex(),
                    "sha256": hashlib.sha256(data).hexdigest()}

        chunks = []
        offset = 0
        for index, chunk in enumerate(self._chunks):
            chunks.append(dict(span(offset, offset + len(chunk)), index=index))
            offset += len(chunk)
        reasons = self._rejections()
        return {"kind": "UVPRO_VM_UART_CAPTURE_REPORT", "schema": 1,
                "provenance": {"kind": "captured-internal-uart", "label": self._label},
                "provenanceAuthenticated": False, "firmwareExecutionProved": False,
                "physicalCaptureProved": False, "generatedPeerMessages": 0,
                "syntheticBytesAdded": 0, "transmittedBytes": len(wire),
                "captureSHA256": hashlib.sha256(wire).hexdigest(),
                "chunks": chunks, "frames": [span(a, b) for a, b in self._frames],
                "partialTail": (None if self._pending_start is None
                                else span(self._pending_start, len(wire))),
                "unexplained": [dict(span(a, b), reason=reason)
                                for a, b, reason in self._unexplained],
                "decodeError": None if self._error is None else dict(self._error),
                "replayEligible": not reasons, "replayRejections": reasons}

    def replay_json(self):
        """Emit the existing MCU schema only when every byte is replayable."""
        reasons = self._rejections()
        if reasons:
            raise LinkError("replay rejected: " + "; ".join(reasons))
        wire = self.captured_bytes()
        frames = tuple(wire[a:b] for a, b in self._frames)
        raw = json.dumps({"kind": REPLAY_KIND, "schema": 1,
                          "provenance": {"kind": "captured-internal-uart",
                                         "label": self._label},
                          "framesBase64": [base64.b64encode(f).decode("ascii")
                                           for f in frames]},
                         separators=(",", ":"), ensure_ascii=True).encode("ascii")
        if len(raw) > MAX_REPLAY_BYTES:
            raise LinkError("replay JSON exceeds 1 MiB")
        # Use the MCU's actual input parser, without importing its runtime.
        if parse_replay(raw).frames != frames or b"".join(frames) != wire:
            raise LinkError("replay failed byte conservation")
        return raw

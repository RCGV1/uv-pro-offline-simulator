"""Offline panel endpoint for observed stock command/data bytes, not a GUI.

The v147 table at 0x08018e78 supplies the setup-command lengths below, MADCTL
0x00 and COLMOD 0x05. The stock window writer at 0x0800bb2a sends 2A/2B/2C.
The private GPIO observer establishes byte order, not a physical controller ID.
This is an explicit DCS-like device *assumption*, not verified panel behavior.
There is no GPIO, CPU, filesystem, networking or hardware access in this module.
"""

from collections import deque
import struct
import zlib


MAX_COMMAND_TRACE = 128
MAX_ERROR_TRACE = 32
MAX_DATA_PREVIEW = 16
MAX_FRAME_PIXELS = 1_048_576
MAX_FRAME_DIMENSION = 4096

# Only lengths grounded in the stock table and the modeled DCS-like commands.
_COMMANDS = {
    0x00: ("NOP", 0), 0x01: ("SWRESET", 0),
    0x10: ("SLPIN", 0), 0x11: ("SLPOUT", 0),
    0x20: ("INVOFF", 0), 0x21: ("INVON", 0),
    0x28: ("DISPOFF", 0), 0x29: ("DISPON", 0),
    0x2A: ("CASET", 4), 0x2B: ("RASET", 4), 0x2C: ("RAMWR", None),
    0x36: ("MADCTL", 1), 0x3A: ("COLMOD", 1),
    0xB1: ("stock-frame-control-1", 3),
    0xB2: ("stock-frame-control-2", 3),
    0xB3: ("stock-frame-control-3", 6),
    0xB4: ("stock-inversion-control", 1),
    0xC0: ("stock-power-control-1", 3),
    0xC1: ("stock-power-control-2", 1),
    0xC2: ("stock-power-control-3", 2),
    0xC3: ("stock-power-control-4", 2),
    0xC4: ("stock-power-control-5", 2),
    0xC5: ("stock-vcom-control", 1),
    0xE0: ("stock-positive-gamma", 16),
    0xE1: ("stock-negative-gamma", 16),
}


class FirmwarePanel:
    """Consume 8-bit bus transactions; retain only observed RGB565 RAM writes.

    Protocol errors are counted in snapshot(), rather than raised, so an offline
    CPU runner can continue to capture diagnostics. Invalid API types/ranges
    raise ValueError without consuming a transaction. All storage is bounded by
    constructor geometry or constants, never by wire-supplied window extents.

    PNG is a RAM view, even while display output is off/unknown. Unwritten or
    invalidated pixels are black placeholders, not observed black writes.
    """

    def __init__(self, width=128, height=160):
        if (type(width) is not int or type(height) is not int or
                not 1 <= width <= MAX_FRAME_DIMENSION or
                not 1 <= height <= MAX_FRAME_DIMENSION or
                width * height > MAX_FRAME_PIXELS):
            raise ValueError("frame dimensions must be bounded positive integers")
        self._width = width
        self._height = height
        self._ram = bytearray(width * height * 2)
        self._valid = bytearray(width * height)
        self._valid_pixels = 0
        self._nonblack_pixels = 0
        self._pixel_writes = 0
        self._commands = 0
        self._data_bytes = 0
        self._rejected_pixels = 0
        self._rejected_ram_bytes = 0
        self._wraps = 0
        self._resets = 0
        self._errors = 0
        self._error_counts = {}
        self._error_trace = deque(maxlen=MAX_ERROR_TRACE)
        self._trace = deque(maxlen=MAX_COMMAND_TRACE)
        self._command = None
        self._expected = None
        self._received = 0
        self._params = bytearray()
        self._pending_high = None
        self._cursor = None
        self._clear_registers()

    @property
    def ready(self):
        """The whole display has been written and the panel is awake and on."""
        return (self._valid_pixels == self._width * self._height
                and self._display_on is True and self._sleep_out is True)

    @property
    def pixel_writes(self):
        """Lifetime accepted complete pixels, including repeated/black writes."""
        return self._pixel_writes

    @property
    def commands(self):
        """Lifetime command bytes, including unknown commands and resets."""
        return self._commands

    def _clear_registers(self):
        # Reset defaults and retained physical GRAM contents are not established.
        self._columns = None
        self._rows = None
        self._pixel_format = None
        self._madctl = None
        self._display_on = None
        self._sleep_out = None
        self._inverted = None

    def _error(self, reason, **details):
        self._errors += 1
        self._error_counts[reason] = self._error_counts.get(reason, 0) + 1
        self._error_trace.append({"reason": reason, "command": self._command,
                                  "commandIndex": self._commands, **details})

    def _invalidate_parameter(self):
        if self._command == 0x2A:
            self._columns = None
        elif self._command == 0x2B:
            self._rows = None
        elif self._command == 0x36:
            self._madctl = None
        elif self._command == 0x3A:
            self._pixel_format = None

    def _orientation_known(self):
        return self._madctl is not None and not self._madctl & 0x03

    def _logical_size(self):
        if self._orientation_known() and self._madctl & 0x20:
            return self._height, self._width
        return self._width, self._height

    def write(self, is_data: bool, value: int) -> None:
        """Accept one actual command/data byte. Booleans are not byte values."""
        if type(is_data) is not bool or type(value) is not int or not 0 <= value <= 255:
            raise ValueError("is_data must be bool and value an integer byte, not bool")
        if not is_data:
            self._begin_command(value)
            return
        self._data_bytes += 1
        if self._command is None:
            self._error("data-before-command", value=value)
            return
        self._received += 1
        event = self._trace[-1]
        event["dataBytes"] += 1
        # A RAM stream is represented by counts, not a second pixel buffer.
        if self._command != 0x2C and len(event["dataPrefix"]) < MAX_DATA_PREVIEW:
            event["dataPrefix"].append(value)
        if self._command == 0x2C:
            self._ram_byte(value)
        elif self._expected is not None:
            if self._received > self._expected:
                self._invalidate_parameter()
                self._error("excess-command-data", received=self._received,
                            expected=self._expected)
            else:
                self._params.append(value)
                if self._received == self._expected:
                    self._apply_parameters()

    def _begin_command(self, value):
        if self._pending_high is not None:
            self._error("command-change-mid-pixel", highByte=self._pending_high)
            self._rejected_ram_bytes += 1
        if self._expected is not None and self._received < self._expected:
            self._error("incomplete-command-data", received=self._received,
                        expected=self._expected)
        self._commands += 1
        self._command = value
        name, self._expected = _COMMANDS.get(value, ("unknown", None))
        self._received = 0
        self._params.clear()
        self._pending_high = None
        self._cursor = None
        self._trace.append({"command": value, "name": name,
                            "dataBytes": 0, "dataPrefix": []})
        self._invalidate_parameter()
        if value == 0x01:
            self._resets += 1
            self._clear_registers()
            self._ram[:] = bytes(len(self._ram))
            self._valid[:] = bytes(len(self._valid))
            self._valid_pixels = 0
            self._nonblack_pixels = 0
        elif value in (0x10, 0x11):
            self._sleep_out = value == 0x11
        elif value in (0x20, 0x21):
            self._inverted = value == 0x21
        elif value in (0x28, 0x29):
            self._display_on = value == 0x29
        elif value == 0x2C:
            self._start_ram_write()
        elif value not in _COMMANDS:
            self._error("unmodeled-command")
            # Unknown register effects cannot silently reuse known coordinates.
            self._columns = self._rows = self._madctl = self._pixel_format = None

    def _apply_parameters(self):
        if self._command in (0x2A, 0x2B):
            first = (self._params[0] << 8) | self._params[1]
            last = (self._params[2] << 8) | self._params[3]
            if first > last:
                self._error("reversed-window", first=first, last=last)
                return
            if self._command == 0x2A:
                self._columns = (first, last)
            else:
                self._rows = (first, last)
        elif self._command == 0x36:
            self._madctl = self._params[0]
            if not self._orientation_known():
                self._error("unsupported-madctl-reserved-bits", value=self._madctl)
        elif self._command == 0x3A:
            self._pixel_format = self._params[0]
            if self._pixel_format not in (0x05, 0x55):
                self._error("unsupported-pixel-format", value=self._pixel_format)

    def _start_ram_write(self):
        blocked = False
        if self._pixel_format not in (0x05, 0x55):
            self._error("ram-write-without-rgb565-format")
            blocked = True
        if not self._orientation_known():
            self._error("ram-write-without-known-madctl")
            blocked = True
        if self._columns is None or self._rows is None:
            self._error("ram-write-without-complete-window")
            blocked = True
        else:
            columns, rows = self._logical_size()
            if self._columns[1] >= columns or self._rows[1] >= rows:
                self._error("window-outside-frame", logicalWidth=columns,
                            logicalHeight=rows)
                blocked = True
        if not blocked:
            self._cursor = (self._columns[0], self._rows[0])

    def _ram_byte(self, value):
        if self._pixel_format not in (0x05, 0x55):
            self._rejected_ram_bytes += 1
            return
        if self._pending_high is None:
            self._pending_high = value
            return
        word = (self._pending_high << 8) | value
        self._pending_high = None
        if self._cursor is None:
            self._rejected_pixels += 1
            self._rejected_ram_bytes += 2
            return
        column, row = self._cursor
        columns, rows = self._logical_size()
        # Assumed logical addressing: mirror column/page, then MV swaps axes.
        x = columns - 1 - column if self._madctl & 0x40 else column
        y = rows - 1 - row if self._madctl & 0x80 else row
        if self._madctl & 0x20:
            x, y = y, x
        if not (0 <= x < self._width and 0 <= y < self._height):
            self._error("mapped-pixel-outside-frame")
            self._cursor = None
            self._rejected_pixels += 1
            self._rejected_ram_bytes += 2
            return
        if self._madctl & 0x08:
            word = ((word & 31) << 11) | (word & 0x07E0) | (word >> 11)
        index = y * self._width + x
        offset = index * 2
        was_nonblack = self._valid[index] and (self._ram[offset] or self._ram[offset + 1])
        if not self._valid[index]:
            self._valid_pixels += 1
            self._valid[index] = 1
        self._nonblack_pixels += int(word != 0) - int(bool(was_nonblack))
        self._ram[offset] = word >> 8
        self._ram[offset + 1] = word & 255
        self._pixel_writes += 1
        column += 1
        if column > self._columns[1]:
            column = self._columns[0]
            row += 1
            if row > self._rows[1]:
                row = self._rows[0]
                self._wraps += 1
        self._cursor = column, row

    def snapshot(self) -> dict:
        """Return bounded JSON-ready diagnostics, never a framebuffer or mask.

        visiblePixels is the nonblack RAM count gated by observed DISPON and
        SLPOUT, not measured light. PNG deliberately ignores that gate and any
        inversion/gamma/power effects. validPixels includes observed black writes.
        """
        visible = self._display_on is True and self._sleep_out is True
        return {
            "width": self._width, "height": self._height,
            "commands": self._commands, "dataBytes": self._data_bytes,
            "pixelWrites": self._pixel_writes, "validPixels": self._valid_pixels,
            "unwrittenPixels": self._width * self._height - self._valid_pixels,
            "nonBlackPixels": self._nonblack_pixels,
            "visiblePixels": self._nonblack_pixels if visible else 0,
            "displayOn": self._display_on, "sleepOut": self._sleep_out,
            "inverted": self._inverted, "pixelFormat": self._pixel_format,
            "madctl": self._madctl,
            "columnWindow": list(self._columns) if self._columns is not None else None,
            "rowWindow": list(self._rows) if self._rows is not None else None,
            "cursor": list(self._cursor) if self._cursor is not None else None,
            "pendingPixelBytes": int(self._pending_high is not None),
            "rejectedPixelWrites": self._rejected_pixels,
            "rejectedRAMDataBytes": self._rejected_ram_bytes,
            "windowWraps": self._wraps, "softwareResets": self._resets,
            "errorCount": self._errors, "errorCounts": dict(self._error_counts),
            "errors": [dict(event) for event in self._error_trace],
            "errorTraceDropped": max(0, self._errors - MAX_ERROR_TRACE),
            "commandTrace": [{**event, "dataPrefix": list(event["dataPrefix"])}
                             for event in self._trace],
            "commandTraceDropped": max(0, self._commands - MAX_COMMAND_TRACE),
            "physicalModel": "unknown; assumed DCS-like RGB565 panel",
            "physicalOrientationVerified": False,
            "physicalColorOrderVerified": False,
            "assumptions": [
                "Dimensions are caller supplied; no hidden panel offsets are invented.",
                "CASET/RASET are inclusive big-endian ranges; RAMWR is MSB-first RGB565.",
                "COLMOD 0x05/0x55 mean RGB565; an explicit format and MADCTL are required.",
                "MADCTL MX/MY mirror logical column/page before MV swaps axes; ML/MH are refresh-only.",
                "MADCTL BGR swaps red/blue on ingress; existing RAM is not recolored or rotated.",
                "Windows outside the modeled frame are rejected, not clipped or allocated.",
                "RAMWR advances columns then rows and wraps within the explicit window.",
                "SWRESET invalidates all pixel evidence and leaves register defaults unknown.",
                "PNG shows observed RAM only; unwritten is black, not evidence of a clear.",
                "visiblePixels requires observed DISPON and SLPOUT; physical visibility is unverified.",
                "Power, gamma, refresh timing and inversion effects are trace-only, not rendered.",
            ],
            "hardwareAccess": False, "firmwareModified": False, "inventedUI": False,
        }

    def png(self, *, logical=False) -> bytes:
        """Encode observed RAM, optionally in the current command-address axes.

        Logical axes invert the declared MADCTL address mapping, not physical
        panel orientation. No pixels, glyphs, scaling or overlays are invented.
        """
        if type(logical) is not bool or logical and not self._orientation_known():
            raise ValueError("logical view requires observed supported MADCTL")
        width, height = self._logical_size() if logical else (self._width, self._height)
        stride = width * 3 + 1
        scanlines = bytearray(stride * height)
        for y in range(height):
            for x in range(width):
                px, py = x, y
                if logical:
                    px = width - 1 - x if self._madctl & 0x40 else x
                    py = height - 1 - y if self._madctl & 0x80 else y
                    if self._madctl & 0x20:
                        px, py = py, px
                index = py * self._width + px
                if not self._valid[index]:
                    continue
                word = (self._ram[index * 2] << 8) | self._ram[index * 2 + 1]
                red, green, blue = word >> 11, (word >> 5) & 63, word & 31
                offset = y * stride + 1 + x * 3
                scanlines[offset] = (red << 3) | (red >> 2)
                scanlines[offset + 1] = (green << 2) | (green >> 4)
                scanlines[offset + 2] = (blue << 3) | (blue >> 2)

        def chunk(kind, payload):
            return (struct.pack(">I", len(payload)) + kind + payload +
                    struct.pack(">I", zlib.crc32(kind + payload) & 0xFFFFFFFF))

        return (b"\x89PNG\r\n\x1a\n" +
                chunk(b"IHDR", struct.pack(">IIBBBBB", width, height,
                                            8, 2, 0, 0, 0)) +
                chunk(b"IDAT", zlib.compress(scanlines)) + chunk(b"IEND", b""))

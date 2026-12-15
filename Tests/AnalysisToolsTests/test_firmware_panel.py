"""Byte-stream fixtures test the panel endpoint, not stock CPU/boot execution."""

import hashlib
import json
from pathlib import Path
import struct
import unittest
import zlib

from firmware_panel import FirmwarePanel, MAX_COMMAND_TRACE, MAX_DATA_PREVIEW


ROOT = Path(__file__).resolve().parents[2]
IMAGE = ROOT / ".local/decoded-v147/dis_firmware.arm.bin"
IMAGE_SHA256 = "088004bfd0494d405354ed8a4ce31ed6349f52d48dd71906a0e7b40d55cbba00"


def command(panel, code, data=()):
    panel.write(False, code)
    for value in data:
        panel.write(True, value)


def window(panel, first_x, last_x, first_y, last_y):
    command(panel, 0x2A, struct.pack(">HH", first_x, last_x))
    command(panel, 0x2B, struct.pack(">HH", first_y, last_y))


def configure(panel, madctl=0, pixel_format=0x05):
    command(panel, 0x36, (madctl,))
    command(panel, 0x3A, (pixel_format,))


def ram_pixels(panel, *words):
    command(panel, 0x2C)
    for word in words:
        panel.write(True, word >> 8)
        panel.write(True, word & 255)


def decode_png(test, raw):
    """Independently verify chunk framing, CRCs, IHDR and unfiltered RGB rows."""
    test.assertEqual(raw[:8], b"\x89PNG\r\n\x1a\n")
    offset, chunks = 8, []
    while offset < len(raw):
        length, = struct.unpack_from(">I", raw, offset)
        kind = raw[offset + 4:offset + 8]
        data = raw[offset + 8:offset + 8 + length]
        crc, = struct.unpack_from(">I", raw, offset + 8 + length)
        test.assertEqual(crc, zlib.crc32(kind + data) & 0xFFFFFFFF)
        chunks.append((kind, data))
        offset += length + 12
    test.assertEqual(offset, len(raw))
    test.assertEqual([kind for kind, _ in chunks], [b"IHDR", b"IDAT", b"IEND"])
    width, height, depth, color, compression, filtering, interlace = struct.unpack(
        ">IIBBBBB", chunks[0][1])
    test.assertEqual((depth, color, compression, filtering, interlace), (8, 2, 0, 0, 0))
    test.assertEqual(chunks[-1][1], b"")
    scanlines = zlib.decompress(chunks[1][1])
    stride = width * 3 + 1
    test.assertEqual(len(scanlines), stride * height)
    rows = []
    for y in range(height):
        test.assertEqual(scanlines[y * stride], 0)
        rows.append(scanlines[y * stride + 1:(y + 1) * stride])
    return width, height, b"".join(rows)


class FirmwarePanelTests(unittest.TestCase):
    def pixels(self, panel):
        return decode_png(self, panel.png())[2]

    def test_logical_address_view_preserves_only_observed_pixels(self):
        panel = FirmwarePanel(2, 3)
        with self.assertRaises(ValueError):
            panel.png(logical=True)
        configure(panel, madctl=0x60)
        window(panel, 0, 2, 0, 1)
        ram_pixels(panel, 0xF800, 0x07E0, 0x001F, 0, 0, 0)
        width, height, pixels = decode_png(self, panel.png(logical=True))
        self.assertEqual((width, height), (3, 2))
        self.assertEqual(pixels[:9], b"\xff\x00\x00\x00\xff\x00\x00\x00\xff")
        self.assertEqual(pixels[9:], bytes(9))
        self.assertEqual(panel.snapshot()["nonBlackPixels"], 3)

    def test_default_is_black_but_no_pixel_was_observed(self):
        panel = FirmwarePanel()
        report = panel.snapshot()
        self.assertEqual((report["width"], report["height"]), (128, 160))
        self.assertEqual(report["unwrittenPixels"], 128 * 160)
        self.assertEqual(report["validPixels"], 0)
        self.assertIsNone(report["displayOn"])
        self.assertIsNone(report["sleepOut"])
        self.assertFalse(report["physicalOrientationVerified"])
        self.assertFalse(report["physicalColorOrderVerified"])
        self.assertEqual(self.pixels(panel), bytes(128 * 160 * 3))
        self.assertEqual(panel.pixel_writes, 0)
        self.assertEqual(panel.commands, 0)
        self.assertNotIn("ram", report)
        self.assertNotIn("mask", report)
        json.dumps(report)

    def test_real_rgb565_bytes_and_explicit_black_evidence(self):
        panel = FirmwarePanel(4, 2)
        configure(panel)
        window(panel, 0, 3, 0, 0)
        command(panel, 0x2C, b"\xf8\x00\x07\xe0\x00\x1f\x00\x00")
        expected = b"\xff\x00\x00\x00\xff\x00\x00\x00\xff" + bytes(15)
        self.assertEqual(self.pixels(panel), expected)
        report = panel.snapshot()
        self.assertEqual(panel.pixel_writes, 4)
        self.assertEqual(report["validPixels"], 4)
        self.assertEqual(report["unwrittenPixels"], 4)
        self.assertEqual(report["nonBlackPixels"], 3)
        self.assertEqual(report["visiblePixels"], 0)
        self.assertEqual(report["errorCount"], 0)
        command(panel, 0x11)
        command(panel, 0x29)
        self.assertEqual(panel.snapshot()["visiblePixels"], 3)
        command(panel, 0x28)
        self.assertEqual(panel.snapshot()["visiblePixels"], 0)
        self.assertFalse(panel.snapshot()["displayOn"])
        self.assertEqual(self.pixels(panel), expected)
        command(panel, 0x29)
        command(panel, 0x10)
        self.assertEqual(panel.snapshot()["visiblePixels"], 0)
        self.assertEqual(self.pixels(panel), expected)

    def test_observed_full_panel_zero_stream_is_not_an_unwritten_frame(self):
        panel = FirmwarePanel()
        empty_png = panel.png()
        configure(panel)
        window(panel, 0, 127, 0, 159)
        # Byte fixture for a clear, not a claim that stock CPU execution ran it.
        command(panel, 0x2C, bytes(128 * 160 * 2))
        report = panel.snapshot()
        self.assertEqual(panel.pixel_writes, 128 * 160)
        self.assertEqual(report["validPixels"], 128 * 160)
        self.assertEqual(report["unwrittenPixels"], 0)
        self.assertEqual(report["nonBlackPixels"], 0)
        self.assertEqual(report["windowWraps"], 1)
        self.assertEqual(report["errorCount"], 0)
        self.assertEqual(panel.png(), empty_png)

    def test_inclusive_nonzero_window_and_repeated_wrap_are_bounded(self):
        panel = FirmwarePanel(4, 3)
        configure(panel)
        window(panel, 1, 2, 1, 2)
        ram_pixels(panel, 0xF800, 0x07E0, 0x001F, 0xFFFF, 0)
        pixels = self.pixels(panel)
        expected = bytearray(4 * 3 * 3)
        expected[(1 * 4 + 2) * 3:(1 * 4 + 2) * 3 + 3] = b"\x00\xff\x00"
        expected[(2 * 4 + 1) * 3:(2 * 4 + 1) * 3 + 3] = b"\x00\x00\xff"
        expected[(2 * 4 + 2) * 3:(2 * 4 + 2) * 3 + 3] = b"\xff\xff\xff"
        self.assertEqual(pixels, expected)
        report = panel.snapshot()
        self.assertEqual((panel.pixel_writes, report["validPixels"]), (5, 4))
        self.assertEqual(report["windowWraps"], 1)
        self.assertEqual(report["cursor"], [2, 1])
        self.assertEqual(report["nonBlackPixels"], 3)
        command(panel, 0x2C, b"\xf8\x00" * 4000)
        self.assertEqual(panel.snapshot()["validPixels"], 4)
        self.assertEqual(panel.snapshot()["windowWraps"], 1001)
        self.assertEqual(panel.snapshot()["commandTrace"][-1]["dataPrefix"], [])

    def test_partial_bytes_do_not_paint_and_command_changes_report_loss(self):
        panel = FirmwarePanel(2, 1)
        configure(panel)
        window(panel, 0, 1, 0, 0)
        command(panel, 0x2C, (0xF8,))
        self.assertEqual(panel.snapshot()["pendingPixelBytes"], 1)
        self.assertEqual(self.pixels(panel), bytes(6))
        self.assertEqual(panel.pixel_writes, 0)
        panel.write(True, 0)
        panel.write(True, 0x07)
        self.assertEqual(panel.pixel_writes, 1)
        command(panel, 0x29)
        self.assertEqual(panel.snapshot()["pendingPixelBytes"], 0)
        self.assertEqual(panel.snapshot()["errorCounts"]["command-change-mid-pixel"], 1)
        self.assertEqual(panel.snapshot()["rejectedRAMDataBytes"], 1)
        self.assertEqual(self.pixels(panel), b"\xff\x00\x00\x00\x00\x00")
        command(panel, 0x2C, b"\x00\x1f")
        self.assertEqual(self.pixels(panel), b"\x00\x00\xff\x00\x00\x00")

    def test_both_supported_formats_and_reset_invalidate_not_fabricate(self):
        panel = FirmwarePanel(1, 1)
        for pixel_format in (0x05, 0x55):
            configure(panel, pixel_format=pixel_format)
            window(panel, 0, 0, 0, 0)
            ram_pixels(panel, 0x07E0)
            self.assertEqual(self.pixels(panel), b"\x00\xff\x00")
        self.assertEqual(panel.pixel_writes, 2)
        command(panel, 0x01)
        report = panel.snapshot()
        self.assertEqual(report["validPixels"], 0)
        self.assertEqual(report["unwrittenPixels"], 1)
        self.assertEqual(report["softwareResets"], 1)
        self.assertEqual(panel.pixel_writes, 2)
        self.assertIsNone(report["pixelFormat"])
        self.assertIsNone(report["madctl"])
        self.assertIsNone(report["columnWindow"])
        self.assertEqual(self.pixels(panel), bytes(3))
        window(panel, 0, 0, 0, 0)
        ram_pixels(panel, 0xFFFF)
        self.assertEqual(panel.pixel_writes, 2)
        self.assertEqual(self.pixels(panel), bytes(3))
        configure(panel)
        ram_pixels(panel, 0xF800)
        self.assertEqual(panel.pixel_writes, 3)

    def test_unsupported_formats_never_infer_pixel_boundaries(self):
        panel = FirmwarePanel(1, 1)
        configure(panel, pixel_format=0x66)
        window(panel, 0, 0, 0, 0)
        command(panel, 0x2C, b"\xff\x00\xff")
        report = panel.snapshot()
        self.assertEqual(report["pixelFormat"], 0x66)
        self.assertEqual(report["pendingPixelBytes"], 0)
        self.assertEqual(report["rejectedRAMDataBytes"], 3)
        self.assertEqual(panel.pixel_writes, 0)
        self.assertEqual(self.pixels(panel), bytes(3))
        command(panel, 0x3A, (0x55,))
        ram_pixels(panel, 0x001F)
        self.assertEqual(self.pixels(panel), b"\x00\x00\xff")

    def test_reset_mid_pixel_discards_pending_byte_before_recovery(self):
        panel = FirmwarePanel(1, 1)
        configure(panel)
        window(panel, 0, 0, 0, 0)
        command(panel, 0x2C, b"\xf8")
        command(panel, 0x01)
        report = panel.snapshot()
        self.assertEqual(report["pendingPixelBytes"], 0)
        self.assertEqual(report["errorCounts"]["command-change-mid-pixel"], 1)
        self.assertEqual(report["rejectedRAMDataBytes"], 1)
        self.assertEqual(panel.pixel_writes, 0)
        configure(panel)
        window(panel, 0, 0, 0, 0)
        command(panel, 0x2C, b"\x00\x1f")
        self.assertEqual(self.pixels(panel), b"\x00\x00\xff")
        self.assertEqual(panel.pixel_writes, 1)

    def test_madctl_policy_is_explicit_for_all_axis_mirrors_and_bgr(self):
        for mv in (0, 0x20):
            for mx in (0, 0x40):
                for my in (0, 0x80):
                    for bgr in (0, 0x08):
                        with self.subTest(mv=mv, mx=mx, my=my, bgr=bgr):
                            panel = FirmwarePanel(2, 3)
                            configure(panel, mv | mx | my | bgr)
                            window(panel, 0, 0, 0, 0)
                            ram_pixels(panel, 0xF800)
                            # Independent corner mapping of the declared logical policy.
                            if mv:
                                x, y = (1 if my else 0), (2 if mx else 0)
                            else:
                                x, y = (1 if mx else 0), (2 if my else 0)
                            expected = bytearray(18)
                            offset = (y * 2 + x) * 3
                            expected[offset:offset + 3] = (b"\x00\x00\xff" if bgr
                                                          else b"\xff\x00\x00")
                            self.assertEqual(self.pixels(panel), expected)
                            self.assertEqual(panel.snapshot()["validPixels"], 1)
                            self.assertFalse(panel.snapshot()["physicalOrientationVerified"])
                            self.assertEqual(panel.snapshot()["errorCount"], 0)

    def test_madctl_swapped_frame_bounds_refresh_bits_and_ingress_only(self):
        panel = FirmwarePanel(2, 3)
        configure(panel, 0x20 | 0x10 | 0x04)
        window(panel, 2, 2, 1, 1)
        ram_pixels(panel, 0xF800)
        self.assertEqual(self.pixels(panel), bytes(15) + b"\xff\x00\x00")
        command(panel, 0x36, (0x28,))
        self.assertEqual(self.pixels(panel), bytes(15) + b"\xff\x00\x00")
        ram_pixels(panel, 0xF800)
        self.assertEqual(self.pixels(panel), bytes(15) + b"\x00\x00\xff")
        window(panel, 0, 0, 2, 2)
        ram_pixels(panel, 0xFFFF)
        self.assertEqual(panel.pixel_writes, 2)
        self.assertIn("window-outside-frame", panel.snapshot()["errorCounts"])
        command(panel, 0x36, (0x01,))
        window(panel, 0, 0, 0, 0)
        ram_pixels(panel, 0xFFFF)
        self.assertEqual(panel.pixel_writes, 2)
        self.assertIn("ram-write-without-known-madctl", panel.snapshot()["errorCounts"])

    def test_unknown_madctl_or_missing_window_never_invent_coordinates(self):
        for missing in (0x36, 0x2A, 0x2B):
            with self.subTest(missing=missing):
                panel = FirmwarePanel(1, 1)
                for code, data in ((0x36, b"\x00"), (0x3A, b"\x05"),
                                   (0x2A, bytes(4)), (0x2B, bytes(4))):
                    if code != missing:
                        command(panel, code, data)
                ram_pixels(panel, 0xFFFF)
                self.assertEqual(panel.pixel_writes, 0)
                self.assertEqual(self.pixels(panel), bytes(3))
                self.assertEqual(panel.snapshot()["rejectedPixelWrites"], 1)

    def test_malformed_window_partial_extra_reversed_or_out_of_bounds(self):
        cases = (b"\x00\x00\x00", bytes(5), b"\x00\x01\x00\x00",
                 b"\x00\x00\x00\x02", b"\xff\xfe\xff\xff")
        for code in (0x2A, 0x2B):
            for payload in cases:
                with self.subTest(code=code, payload=payload):
                    panel = FirmwarePanel(2, 2)
                    configure(panel)
                    window(panel, 0, 0, 0, 0)
                    ram_pixels(panel, 0xF800)
                    command(panel, code, payload)
                    ram_pixels(panel, 0xFFFF)
                    self.assertEqual(panel.pixel_writes, 1)
                    self.assertEqual(panel.snapshot()["validPixels"], 1)
                    self.assertEqual(self.pixels(panel), b"\xff\x00\x00" + bytes(9))
                    self.assertGreater(panel.snapshot()["errorCount"], 0)
                    self.assertIsNone(panel.snapshot()["cursor"])

    def test_partial_or_excess_format_or_madctl_invalidates_prior_state(self):
        for code in (0x36, 0x3A):
            for payload in (b"", b"\x05\x00"):
                with self.subTest(code=code, payload=payload):
                    panel = FirmwarePanel(1, 1)
                    configure(panel)
                    window(panel, 0, 0, 0, 0)
                    command(panel, code, payload)
                    ram_pixels(panel, 0xFFFF)
                    self.assertEqual(panel.pixel_writes, 0)
                    self.assertGreater(panel.snapshot()["errorCount"], 0)

    def test_setup_commands_only_trace_never_paint_or_invent_clear(self):
        panel = FirmwarePanel(1, 1)
        configure(panel)
        window(panel, 0, 0, 0, 0)
        ram_pixels(panel, 0xF800)
        for code, length in ((0xB1, 3), (0xB2, 3), (0xB3, 6), (0xB4, 1),
                             (0xC0, 3), (0xC1, 1), (0xC2, 2), (0xC3, 2),
                             (0xC4, 2), (0xC5, 1), (0xE0, 16), (0xE1, 16)):
            command(panel, code, b"\xff" * length)
        command(panel, 0x21)
        self.assertEqual(panel.pixel_writes, 1)
        self.assertEqual(self.pixels(panel), b"\xff\x00\x00")
        self.assertTrue(panel.snapshot()["inverted"])
        self.assertEqual(panel.snapshot()["errorCount"], 0)
        command(panel, 0x20)
        self.assertFalse(panel.snapshot()["inverted"])

    def test_unknown_commands_and_stray_data_are_bounded_diagnostics_only(self):
        panel = FirmwarePanel(1, 1)
        panel.write(True, 0xF8)
        configure(panel)
        window(panel, 0, 0, 0, 0)
        command(panel, 0xFF, b"\xf8\x00" * 1000)
        report = panel.snapshot()
        self.assertEqual(report["commandTrace"][-1]["dataBytes"], 2000)
        self.assertEqual(len(report["commandTrace"][-1]["dataPrefix"]), MAX_DATA_PREVIEW)
        self.assertIn("data-before-command", report["errorCounts"])
        self.assertIn("unmodeled-command", report["errorCounts"])
        ram_pixels(panel, 0xFFFF)
        self.assertEqual(panel.pixel_writes, 0)
        self.assertEqual(self.pixels(panel), bytes(3))
        for _ in range(1000):
            command(panel, 0x00, (0xFF,))
        report = panel.snapshot()
        self.assertEqual(len(report["commandTrace"]), MAX_COMMAND_TRACE)
        self.assertEqual(report["commandTraceDropped"], panel.commands - MAX_COMMAND_TRACE)
        self.assertEqual(len(report["errors"]), 32)
        self.assertEqual(report["errorTraceDropped"], report["errorCount"] - 32)
        self.assertTrue(all(len(e["dataPrefix"]) <= MAX_DATA_PREVIEW for e in report["commandTrace"]))
        report["commandTrace"][-1]["dataPrefix"].append(12)
        report["errors"][-1]["reason"] = "mutated-copy"
        report["errorCounts"].clear()
        self.assertEqual(panel.snapshot()["commandTrace"][-1]["dataPrefix"], [255])
        self.assertNotEqual(panel.snapshot()["errors"][-1]["reason"], "mutated-copy")
        self.assertTrue(panel.snapshot()["errorCounts"])

    def test_api_validation_is_strict_and_does_not_consume_invalid_values(self):
        panel = FirmwarePanel(1, 1)
        for flag, value in ((True, True), (False, False), (True, -1), (True, 256),
                            (True, 1.0), (True, "1"), (1, 1), (None, 1), (True, None)):
            with self.subTest(flag=flag, value=value), self.assertRaises(ValueError):
                panel.write(flag, value)
        self.assertEqual(panel.snapshot()["dataBytes"], 0)
        self.assertEqual(panel.commands, 0)
        for dimensions in ((True, 1), (1, False), (1.0, 1), (0, 1), (1, -1),
                           (65535, 65535), (4096, 4096), (1, "2")):
            with self.subTest(dimensions=dimensions), self.assertRaises(ValueError):
                FirmwarePanel(*dimensions)

    def test_png_all_channel_levels_match_independent_rgb565_expansion(self):
        panel = FirmwarePanel(256, 1)
        configure(panel, pixel_format=0x55)
        window(panel, 0, 255, 0, 0)
        words = [((i % 32) << 11) | ((i % 64) << 5) | ((31 - i) % 32)
                 for i in range(256)]
        ram_pixels(panel, *words)
        expected = bytearray()
        for word in words:
            expected.extend((round((word >> 11) * 255 / 31),
                             round(((word >> 5) & 63) * 255 / 63),
                             round((word & 31) * 255 / 31)))
        # Bit replication differs from nearest scaling by at most one at midtones.
        observed = self.pixels(panel)
        self.assertTrue(all(abs(a - b) <= 1 for a, b in zip(observed, expected)))
        exact = bytes(channel for word in words for channel in
                      (((word >> 11) << 3) | (word >> 13),
                       (((word >> 5) & 63) << 2) | (((word >> 5) & 63) >> 4),
                       ((word & 31) << 3) | ((word & 31) >> 2)))
        self.assertEqual(observed, exact)
        self.assertEqual(panel.png(), panel.png())
        self.assertEqual(panel.snapshot()["validPixels"], 256)

    @unittest.skipUnless(IMAGE.is_file(), "requires local pinned stock corpus")
    def test_pinned_stock_setup_table_has_no_ram_pixels(self):
        image = IMAGE.read_bytes()
        self.assertEqual(len(image), 114900)
        self.assertEqual(hashlib.sha256(image).hexdigest(), IMAGE_SHA256)
        table = image[0x08018E78 - 0x08002800:0x08018ED8 - 0x08002800]
        self.assertEqual(len(table), 96)
        self.assertEqual(table[0], 17)
        panel = FirmwarePanel()
        offset, seen, delays = 1, [], []
        for _ in range(table[0]):
            code, count = table[offset:offset + 2]
            offset += 2
            length = count & 127
            data = table[offset:offset + length]
            offset += length
            # Stock 0x0800ba1c skips command 0x00 (delay-only table record).
            if code:
                command(panel, code, data)
                seen.append(code)
            if count & 128:
                delays.append(table[offset])
                offset += 1
        self.assertEqual(offset, 96)
        self.assertEqual(delays, [50, 150, 150])
        self.assertEqual(seen, [0x01, 0x11, 0xB1, 0xB2, 0xB3, 0xB4, 0xC0,
                                0xC1, 0xC2, 0xC3, 0xC4, 0xC5, 0x36, 0x3A, 0xE0, 0xE1])
        report = panel.snapshot()
        self.assertEqual(panel.commands, 16)
        self.assertEqual(report["errorCount"], 0)
        self.assertEqual(report["madctl"], 0)
        self.assertEqual(report["pixelFormat"], 5)
        self.assertEqual(report["unwrittenPixels"], 128 * 160)
        self.assertTrue(report["sleepOut"])
        self.assertIsNone(report["displayOn"])
        self.assertEqual(panel.pixel_writes, 0)
        self.assertEqual(self.pixels(panel), bytes(128 * 160 * 3))


if __name__ == "__main__":
    unittest.main()

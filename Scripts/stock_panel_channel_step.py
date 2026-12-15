"""Verified stock CH Switch channel contacts on the retained VM and MCU."""

from contextlib import closing
from unittest.mock import patch

from mcu_down_key import DownKeyContact, GPIOC, ROW_MASK, SCAN_RETURN
from mcu_menu_key import GPIOA, SCANNER_READ
from mcu_back_key import GPIOB
from radio_mcu_devices import BoardModelError
from vm_menu_pio import MenuPioNotification


NEXT_BITMAP, PREVIOUS_BITMAP = 1 << 7, 1 << 6


class _ChannelStepContact(DownKeyContact):
    def _read(self, address, size):
        value = self._original_read(address, size)
        if (address, size) != (self.PORT + 8, 4):
            return value
        row_mode = self._board.gpio[GPIOA][4] >> 4 & 15
        col_mode = self._board.gpio[self.PORT][4] >> self.SHIFT & 15
        if self._pressed and (not row_mode & 3 or row_mode & 8 or col_mode & 3):
            raise BoardModelError("channel step requires PA9 output and an input column")
        if self._board.gpio[GPIOA][12] & ROW_MASK:
            return value
        if self._pressed:
            value &= ~self.PIN
        mu, r = self._runner.mu, self._runner.r
        if (mu.reg_read(r.UC_ARM_REG_PC) == SCANNER_READ
                and mu.reg_read(r.UC_ARM_REG_LR) & ~1 == SCAN_RETURN
                and mu.reg_read(r.UC_ARM_REG_R1) == self.PIN):
            self.scanner_reads["high" if value & self.PIN else "low"] += 1
        return value


class NextContact(_ChannelStepContact):
    PORT, SHIFT, PIN = GPIOB, 20, 1 << 13


class PreviousContact(_ChannelStepContact):
    PORT, SHIFT, PIN = GPIOC, 24, 1 << 14


def tap_channel_step(live, direction):
    """Drive one read-only step; return its stock trace and completed panel PNG."""
    from stock_panel_session import HOLD_MS, _key_bitmap, _ui_state

    if direction not in ("next", "previous"):
        raise ValueError("unsupported channel direction")
    vm = live.vm
    if (_ui_state(vm), _key_bitmap(vm), live.key_packets) != (8, 0, None):
        raise ValueError("channel step requires an idle CH Switch screen")
    contact_type, bitmap, expected_al, label = (
        (NextContact, NEXT_BITMAP, 1, b"CH02:") if direction == "next"
        else (PreviousContact, PREVIOUS_BITMAP, 0xffff, b"CH01:"))
    before = live.mcu.panel.png(logical=True)
    eeprom = bytes(vm.i2c_eeprom_diagnostic)
    start, first_frame = live.now, live.frame_cursor
    wire, keys, trace = [], [0], []
    release = None
    original_step = vm.step

    def observe():
        if vm.pc == 0x289 and (vm.reg["X"] == 23 or
                vm.reg["X"] == 149 and vm.frame_entry_words[-2:] == [0x18ba1, 0x1cf]):
            raise RuntimeError("persistent write outside the read-only channel step")
        if vm.pc == 0x1a2b6:
            trace.append(vm.reg["AL"])
        return original_step()

    with closing(contact_type(live.mcu)) as contact, patch.object(vm, "step", observe):
        notice = MenuPioNotification(vm, wire)
        notice.EDGE_BITMAPS = (bitmap, 0)
        live.key_packets = wire
        try:
            contact.set_pressed(True)
            for _ in range(90):
                live.tick()
                key = _key_bitmap(vm)
                if key != keys[-1]:
                    keys.append(key)
                if release is None and live.now >= start + HOLD_MS and notice.freed == [bitmap]:
                    if live.now - start >= 500:
                        raise RuntimeError("channel press exceeded the short-contact budget")
                    contact.set_pressed(False)
                    release = live.now
                elif release is None and live.now >= start + 500:
                    raise RuntimeError("channel press did not finish before release")
                if release is None or notice.freed != [bitmap, 0]:
                    continue
                draws = (live.frames[i] for i in range(first_frame, live.frame_cursor)
                         if live.mcu.replay_opcodes[i] == 0x0d)
                if any(label in frame for frame in draws):
                    break
            else:
                raise RuntimeError("stock channel did not draw the requested slot")
            png = live.wait_for_draw(live.frame_cursor)
            if ((_ui_state(vm), _key_bitmap(vm)) != (8, 0)
                    or keys != [0, bitmap, 0]
                    or [row["bitmap"] for row in wire] != [bitmap, 0]
                    or notice.sent != notice.freed
                    or not all(contact.scanner_reads.values())
                    or trace != [expected_al] or png == before
                    or bytes(vm.i2c_eeprom_diagnostic) != eeprom):
                raise RuntimeError("channel step lacks its stock trace or changed stored channels")
            return {"direction": direction, "guestStepAL": trace[0],
                    "wirePackets": wire, "guestKeyBitmaps": keys,
                    "scannerReads": dict(contact.scanner_reads),
                    "stockPioNoticesFreed": list(notice.freed),
                    "guestFramesQueued": live.frame_cursor,
                    "mcuFramesAccepted": live.mcu.replay_accepted,
                    "eepromUnchanged": True}, png
        finally:
            notice.close()
            live.key_packets = None

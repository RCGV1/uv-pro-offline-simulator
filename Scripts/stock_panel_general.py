"""Measured PA8 path from the v147 Main Menu to the Bluetooth inquiry screen."""
from hashlib import sha256
import struct
import zlib

from mcu_menu_key import KEY_OPCODE, MENU_BITMAP, MenuKeyPin
from mcu_back_key import BACK_BITMAP, BackKeyContact, BackPioNotification
from vm_menu_pio import MenuPioNotification


MAIN_MENU_ID, GENERAL_MENU_ID, BLUETOOTH_OPTION = 0x83, 0x25, 0x5e
BLUETOOTH_SCENE, OPEN_OPTION = 17, 12
GENERAL_LABELS = (b"General Settings", b"Bluetooth Settings", b"Signaling Settings",
                  b"APRS Settings", b"KISS TNC", b"OK", b"Return")
BLUETOOTH_LABELS = (b"Bluetooth Settings", b"Pairing", b"Available Devices",
                    b"Scanning ...", b"Paired Devices", b"Select", b"Return")

# Unfiltered logical RGB scanlines (17..127) from the independent cold MCU run.
# Ignore the status bar, but pin the title, options, highlight and softkeys.
_GENERAL_RGB = "d04c402d80f4026a49c31cd88a202dcfedfe60154fd622cd86e10d508c61851c"
_BLUETOOTH_RGB = "90eda72c95ff07c16db756984e9d8759df49b33e9cb9aed351877db1d78523cf"


def menu_id(vm):
    return vm.read(0x667) >> 8


def _image_matches(png, digest):
    if (png[:16] != b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR"
            or png[16:29] != struct.pack(">IIBBBBB", 160, 128, 8, 2, 0, 0, 0)
            or png[37:41] != b"IDAT"):
        return False
    size, = struct.unpack_from(">I", png, 33)
    raw = zlib.decompress(png[41:41 + size])
    stride = 1 + 160 * 3
    return (len(raw) == stride * 128 and not any(raw[::stride])
            and sha256(raw[17 * stride:]).hexdigest() == digest)


def _general_entry(vm):
    from stock_panel_session import MENU_STATE, _ui_state

    # 0x66a holds the parent menu and row; 0x665 contains the cursor and scroll offset.
    return (_ui_state(vm) == MENU_STATE and menu_id(vm) == GENERAL_MENU_ID
            and vm.read(0x66a) == (3 << 8 | MAIN_MENU_ID) and not (vm.read(0x665) & 0x7fe0)
            and vm.read(0x66e) == BLUETOOTH_OPTION)


def general_panel(vm, png):
    return _general_entry(vm) and _image_matches(png, _GENERAL_RGB)


def bluetooth_panel(vm, png):
    from stock_panel_session import MENU_STATE, _ui_state

    return (_ui_state(vm) == BLUETOOTH_SCENE and (vm.read(0x663) >> 5 & 31) == MENU_STATE
            and vm.read(0x666) >> 8 == BLUETOOTH_OPTION and menu_id(vm) == GENERAL_MENU_ID
            and _image_matches(png, _BLUETOOTH_RGB))


class _SelectNotice(MenuPioNotification):
    """Observe the key handler's request; the stock queue retains ownership."""

    def _dispatch(self, selector, call):
        from stock_panel_session import DISPLAY_TASK

        vm = self._vm
        if selector == 16 and (vm.reg["AL"], vm.reg["AH"]) == (DISPLAY_TASK, self.message):
            payload = vm.read(vm.reg["Y"] + 3)
            if (self._wire_packets and self._wire_packets[0]["bitmap"] == MENU_BITMAP
                    and self._at_wrapper(16, self.entries, 0x64, self.returns)
                    and self.matches_request(vm, payload)):
                super()._dispatch(selector, call)
                call["stockSettingsSelect"] = True
                return
        return super()._dispatch(selector, call)


class _GeneralSelect(_SelectNotice):
    message = 1
    entries = [0x1545e, 0x15339, 0x11a65, 0x1680d, 0x167f7, 0x62]
    returns = (0x1680c, 0x16811, 0x11af5)

    @staticmethod
    def matches_request(vm, payload):
        return payload == 0 and menu_id(vm) == GENERAL_MENU_ID


class _BluetoothSelect(_SelectNotice):
    message = OPEN_OPTION
    entries = [0x1545e, 0x15339, 0x11a65, 0x11667, 0x14243, 0x1420e, 0x3d8b8, 0x62]
    returns = (0x3d8c1, 0x14242, 0x14246, 0x116a7)

    @staticmethod
    def matches_request(vm, payload):
        return vm.buffer_valid(payload, 2) and (vm.read(payload), vm.read(payload + 1)) == (BLUETOOTH_OPTION, 1)


class _SettingsBack(BackPioNotification):
    def __init__(self, vm, wire_packets, bluetooth):
        super().__init__(vm, wire_packets)
        self.bluetooth = bluetooth
        self.request = None
        self.frames_before_request = None

    def _dispatch(self, selector, call):
        vm = self._vm
        message = 2 if self.bluetooth else 1
        if (selector == 16 and (vm.reg["AL"], vm.reg["AH"]) == (0x9470, message)
                and self._wire_packets and self._wire_packets[0]["bitmap"] == BACK_BITMAP):
            payload = vm.read(vm.reg["Y"] + 3)
            entries = [0x1c277, 0x1c249, 0x1545e, 0x15339]
            entries += ([0x13d6c, 0x137ef, 0x11e06, 0x141ac, 0x141a1, 0x141b3, 0x3d8b8, 0x62]
                        if self.bluetooth else [0x11a65, 0x1680d, 0x167f7, 0x62])
            expected = (vm.buffer_valid(payload, 2) and (vm.read(payload), vm.read(payload + 1)) == (4, 0x8003)
                        if self.bluetooth else payload == 0 and menu_id(vm) == MAIN_MENU_ID)
            if expected and self._at_wrapper(16, entries, 0x64, ()):
                self.request = payload
                self.frames_before_request = len(vm.uart.transmissions)
        return super()._dispatch(selector, call)


def tap_settings_back(live, *, bluetooth):
    """Drive PB15 and verify its original display request and completed parent screen."""
    from stock_panel_session import HOLD_MS, MENU_STATE, _key_bitmap, _selection, _ui_state

    vm = live.vm
    before = live.mcu.panel.png(logical=True)
    source_panel = bluetooth_panel if bluetooth else general_panel
    if not live.mcu.live_uart or live.key_packets is not None or _key_bitmap(vm) or not source_panel(vm, before):
        raise ValueError("Settings Back requires its live released stock screen")

    start = live.now
    wire, keys = [], [0]
    released = target = None
    accepted = live.mcu.replay_accepted
    progress = 0
    complete = False
    with BackKeyContact(live.mcu) as contact:
        notice = _SettingsBack(vm, wire, bluetooth)
        live.key_packets = wire
        try:
            contact.set_pressed(True)
            for tick in range(480):
                live.tick()
                if live.mcu.replay_accepted != accepted:
                    accepted, progress = live.mcu.replay_accepted, tick
                bitmap = _key_bitmap(vm)
                if bitmap != keys[-1]:
                    keys.append(bitmap)
                if released is None and live.now >= start + HOLD_MS:
                    contact.set_pressed(False)
                    released = live.now
                if tick - progress >= 100:
                    break
                if notice.request is None or released is None or notice.freed != [BACK_BITMAP, 0]:
                    continue
                if target is None and live.frame_cursor > notice.frames_before_request:
                    target = notice.frames_before_request + 1
                if target is None or not live.ready(target):
                    continue
                png = live.mcu.panel.png(logical=True)
                if bluetooth:
                    complete = general_panel(vm, png)
                else:
                    if _ui_state(vm) == MENU_STATE and menu_id(vm) == MAIN_MENU_ID and _selection(vm) == 3:
                        try:
                            complete = live.menu_highlight(png) == "General Settings"
                        except ValueError:
                            # The stock draw may straddle multiple ready UART batches.
                            complete = False
                if complete:
                    break
            if (not complete or keys != [0, BACK_BITMAP, 0] or [item["bitmap"] for item in wire] != [BACK_BITMAP, 0]
                    or notice.sent != notice.freed or not all(contact.scanner_reads.values()) or png == before):
                raise RuntimeError(f"Settings Back did not complete its stock redraw "
                                   f"(scene {_ui_state(vm)}, menu {menu_id(vm):#x}, accepted {accepted}, target {target})")
            return {"pressMilliseconds": start, "releaseMilliseconds": released,
                    "wirePackets": wire, "guestKeyBitmaps": keys,
                    "scannerReads": dict(contact.scanner_reads), "stockPioNoticesFreed": list(notice.freed),
                    "drawTargetFrame": target}, png
        finally:
            live.key_packets = None
            notice.close()


def _check_draw(live, dispatch, first_call, labels):
    request = [r for r in live.vm.hle_calls[first_call:] if r.get("stockSettingsSelect")]
    draws = [live.frames[i - 1] for i in dispatch["drawingFrames"]]
    if (len(request) != 1 or any(request[0][key] != dispatch[key] for key in ("task", "messageID", "payload"))
            or not all(any(label in frame for frame in draws) for label in labels)):
        raise RuntimeError("missing PA8-produced settings dispatch or stock option draws")


def tap_general(live):
    from stock_panel_session import MENU_STATE, REDRAW_MESSAGE, _selection, _ui_state

    vm = live.vm
    if (not live.mcu.live_uart or live.key_packets is not None or _ui_state(vm) != MENU_STATE
            or menu_id(vm) != MAIN_MENU_ID or _selection(vm) != 3
            or live.menu_highlight(live.mcu.panel.png(logical=True)) != "General Settings"):
        raise ValueError("General Settings requires its highlighted Main Menu entry")
    first = len(vm.hle_calls)
    action = live.tap(MenuKeyPin, _GeneralSelect, MENU_BITMAP, REDRAW_MESSAGE, 0)
    dispatch = action["displayDispatch"]
    _check_draw(live, dispatch, first, GENERAL_LABELS)
    png = live.wait_for_draw(dispatch["drawingFrames"][-1])
    if not general_panel(vm, png):
        raise RuntimeError("General Settings did not render its highlighted Bluetooth Settings entry")
    return action, png


def _inquiry(vm, before):
    request = vm.controller_boundary
    return (request is not None and request is not before and request["selector"] == 118
            and request["words"] == [0x0401, 6, 0x9e, 0x8b33, 4, 2]
            and (request["status"] == "queued-by-original-native-instructions" or
                 request["status"] == "native-confirmation-transferred-to-vm"
                 and request.get("confirmationTransferredToVM") is True)
            and request["nativeControllerExecuted"])


def _terminal_data_stop(stop, fault):
    # Keep already-drawn pixels when the controller runs out of mapped data.
    # This must not turn a fault into a guest return or hide an unrelated VM stop.
    pc, address, kind = fault.get("pcWord"), fault.get("address"), fault.get("kind")
    if (type(pc) is not int or not 0 <= pc < (1 << 24) or type(address) is not int
            or not 0 <= address <= 0xffff or fault.get("space") != "data"
            or kind not in ("undeclared-data", "unimplemented-register-or-MMIO")):
        return False
    detail = f"{kind}: data word {address:#x}"
    return (fault.get("message") == detail and stop ==
            {"reason": "unsupported-runtime-boundary", "word": 0x289, "detail": detail})


def _drain_at_inquiry(live, stop, dispatch, previous_request):
    """Only drain already-emitted UART frames, never resume the stopped guest."""
    vm = live.vm
    fault = live.native.cpu._fault or {}
    if (not dispatch or not _inquiry(vm, previous_request)
            or not _terminal_data_stop(stop, fault)
            or (vm.pending_trap or {}).get("selector") != 18 or live.frame_cursor != len(vm.uart.transmissions)):
        return None
    live.report = live.mcu.finish_live_replay(guest_elapsed_ticks=live.now - live.epoch + 2000)
    if (live.report["stop"]["reason"] != "native-UART-replay-consumed-and-GUI-waiting"
            or not live.ready(live.frame_cursor)):
        raise RuntimeError("inquiry stopped before the stock Bluetooth panel finished drawing")
    return {"guestStop": stop["detail"], "nativePC": fault["pcWord"], "inquiryOpcode": 0x0401,
            "guestKeyBitmap": vm.read(0x767) << 16 | vm.read(0x768),
            "guestResumed": False, "panelSealed": True, "phoneDiscovered": False}


def tap_bluetooth(live):
    from stock_panel_session import GuestExecutionStop, HOLD_MS, UART3, _display_dispatch, _key_bitmap

    vm = live.vm
    if (not live.mcu.live_uart or live.key_packets is not None or _key_bitmap(vm)
            or not general_panel(vm, live.mcu.panel.png(logical=True))):
        raise ValueError("Bluetooth Settings requires its highlighted General Settings entry")
    press, first, previous_request = live.now, len(vm.hle_calls), vm.controller_boundary
    wire, keys = [], [0]
    dispatch = release = boundary = None
    inquiry_seen = False
    with MenuKeyPin(live.mcu) as contact:
        notice = _BluetoothSelect(vm, wire)
        live.key_packets = wire
        try:
            contact.set_pressed(True)
            for _ in range(96):
                try:
                    stop = live.tick(OPEN_OPTION if dispatch is None else None)
                except GuestExecutionStop as error:
                    if release is None:
                        contact.set_pressed(False)
                        release = live.now
                    boundary = _drain_at_inquiry(live, error.stop, dispatch, previous_request)
                    if boundary is None:
                        raise
                    break
                current = _key_bitmap(vm)
                inquiry_seen = inquiry_seen or _inquiry(vm, previous_request)
                if current != keys[-1]:
                    keys.append(current)
                if stop["reason"] == "message-dispatch-checkpoint":
                    dispatch = _display_dispatch(vm.hle_calls, stop, first, live.mcu.replay_opcodes, OPEN_OPTION)
                    _check_draw(live, dispatch, first, BLUETOOTH_LABELS)
                if release is None and live.now >= press + HOLD_MS:
                    contact.set_pressed(False)
                    release = live.now
                if dispatch and inquiry_seen and release is not None and notice.freed == [MENU_BITMAP, 0]:
                    break
            else:
                raise RuntimeError(f"Bluetooth input deadline: wire={wire}, latch={keys}, freed={notice.freed}, "
                                   f"inquiry={inquiry_seen}, dispatch={dispatch is not None}")
            png = (live.mcu.panel.png(logical=True) if boundary
                   else live.wait_for_draw(dispatch["drawingFrames"][-1]))
            delivered = [r["bitmap"] for r in wire]
            # A sealed MCU can scan the release after the guest has stopped. Record
            # its actual UART output separately; it is NOT a delivered guest edge.
            remaining = [] if not boundary else [
                int.from_bytes(f.payload[1:], "big")
                for f in live.decoder.feed(bytes(live.mcu.board.tx[UART3][live.tx_cursor:]))
                if len(f.payload) == 5 and f.payload[0] == KEY_OPCODE]
            if (not bluetooth_panel(vm, png) or not all(contact.scanner_reads.values())
                    or delivered + remaining != [MENU_BITMAP, 0] or notice.sent != notice.freed
                    or keys != [0, *notice.freed] or keys[-1] != _key_bitmap(vm)
                    or MENU_BITMAP not in notice.freed or (not boundary and keys[-1])):
                raise RuntimeError("Bluetooth Settings lacks its stock framebuffer or keypad evidence")
            action = {"displayDispatch": dispatch, "pressMilliseconds": press, "releaseMilliseconds": release,
                      "scannerReads": dict(contact.scanner_reads), "wirePackets": wire,
                      "guestKeyBitmaps": keys, "stockPioNoticesFreed": list(notice.freed),
                      "undeliveredKeyBitmaps": remaining, "inquiryOpcode": 0x0401}
            if boundary:
                boundary["releaseConsumedByGuest"] = notice.freed == [MENU_BITMAP, 0]
                action["discoveryBoundary"] = boundary
            return action, png
        finally:
            notice.close()
            live.key_packets = None

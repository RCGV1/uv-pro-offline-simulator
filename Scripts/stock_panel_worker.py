"""A local pipe to one retained VM/MCU pair, with an optional local viewer."""

import argparse
import base64
from contextlib import ExitStack, closing
from errno import EADDRINUSE
import json
import os
from pathlib import Path
import signal
import struct
import sys

from stock_panel_rf import RF_COMMANDS, VirtualRF
from stock_panel_lookahead import RejectedPanelInput


ADC_ENVIRONMENT = {
    "UVPRO_PANEL_ADC_VREF_RAW": "vrefRaw",
    "UVPRO_PANEL_ADC_SOURCE6_RAW": "sourceSixRaw",
    "UVPRO_PANEL_ADC_SOURCE1_RAW": "sourceOneRaw",
    "UVPRO_PANEL_ADC_SOURCE7_RAW": "sourceSevenRaw",
    "UVPRO_PANEL_VREF_CONSTANT_MV": "vrefConstantMillivolts",
}


def _adc_fixture_from_environment(environ):
    present = [name for name in ADC_ENVIRONMENT if name in environ]
    if not present:
        return None
    if len(present) != len(ADC_ENVIRONMENT):
        raise ValueError("panel ADC fixture requires all five environment values")
    try:
        return {key: int(environ[name], 0) for name, key in ADC_ENVIRONMENT.items()}
    except (TypeError, ValueError) as error:
        raise ValueError("panel ADC environment values must be integers") from error


def _panel(png, state):
    if (not isinstance(png, bytes) or len(png) < 33 or len(png) > 128 * 1024
            or png[:16] != b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR"
            or struct.unpack_from(">II", png, 16) != (160, 128)):
        raise ValueError("display MCU did not produce a logical 160x128 PNG")
    if (not isinstance(state.get("phase"), str)
            or any(type(state.get(k)) is not int or state[k] < 0
                   for k in ("guestMilliseconds", "acceptedFrames", "parserErrors"))
            or state["parserErrors"] != 0 or not isinstance(state.get("keys"), list)
            or any(type(k) is not str or not k.isascii() or not k.isalpha() or not k.islower()
                   for k in state["keys"])):
        raise ValueError("invalid stock panel state")
    return {"type": "panel", "state": state, "png": base64.b64encode(png).decode("ascii")}


def serve(input_stream, emit, factory, *, inspect_on_boot=False):
    emit({"type": "status", "message": "Cold boot: executing stock v147 VM and display MCU..."})
    with closing(factory()) as session:
        _drive(input_stream, emit, session, inspect_on_boot=inspect_on_boot)


def _drive(input_stream, emit, session, *, inspect_on_boot=False):
    rf = VirtualRF()

    def progress(milliseconds, frames):
        emit({"type": "status", "message": f"Booting: {milliseconds:,} scheduler ms; "
              f"{frames:,} frames accepted by the display MCU."})

    png = session.boot(on_startup_panel=lambda png, state: emit(_panel(png, state)), on_progress=progress)
    state = session.state()
    # The pinned offline home fixture tunes CH01 at 144.625 MHz.
    rf.set_channel(144_625_000)

    def publish():
        tuned = (state.get("firmwareRF") or {}).get("frequencyHz")
        if type(tuned) is int and tuned > 0 and tuned != rf.state()["channelHz"]:
            rf.set_channel(tuned)
        emit(_panel(png, {**state, "virtualRF": rf.state()}))

    publish()
    if inspect_on_boot and state.get("canInspectGatt") is True:
        emit({"type": "status", "message": "Reading firmware GATT services…"})
        png = session.inspect_firmware_gatt()
        state = session.state()
        publish()
    while True:
        line = input_stream.readline(64)
        if not line or line == b"quit\n":
            return
        if not line.endswith(b"\n"):
            raise ValueError("incomplete or oversized panel command")
        key = line[:-1].decode("ascii", errors="replace")
        if key in RF_COMMANDS:
            received = rf.state()["handset"] == "rx"
            rf.transmit(*RF_COMMANDS[key])
            receiving = rf.state()["handset"] == "rx"
            if state.get("hasFirmwareRF") is True and receiving != received:
                png = session.update_rf_input(receiving)
                state = session.state()
            publish()
            continue
        if key == "advance":
            if state.get("canAdvanceClock") is True:
                png = session.advance_clock()
                state = session.state()
                publish()
            else:
                emit({"type": "rejected", "message": "The clock cannot advance on this screen."})
            continue
        if key == "connect-peer":
            if state.get("canConnectVirtualPeer") is True:
                emit({"type": "status", "message": "Connecting one synthetic LE peer inside the offline controller..."})
                png = session.connect_virtual_le_peer()
                state = session.state()
                publish()
            else:
                emit({"type": "rejected", "message": "A virtual LE peer is not available on this screen."})
            continue
        if key == "inspect-gatt":
            if state.get("canInspectGatt") is True:
                emit({"type": "status", "message": "Executing firmware ATT service discovery and reads on the local bearer..."})
                png = session.inspect_firmware_gatt()
                state = session.state()
                publish()
            else:
                emit({"type": "rejected", "message": "Firmware GATT inspection is not available on this screen."})
            continue
        raw_key = key[4:] if key.startswith("raw-") else None
        if key not in state["keys"] and raw_key not in state.get("rawKeys", ()):
            emit({"type": "rejected", "message": "Key is not available on this screen."})
            continue
        emit({"type": "status", "message": f"Pressing {(raw_key or key).upper()} on the simulated keypad..."})
        try:
            png = session.press_raw(raw_key) if raw_key is not None else session.tap(key)
        except RejectedPanelInput as error:
            emit({"type": "rejected", "message": str(error)})
            continue
        state = session.state()
        publish()


def main(*, browser=False):
    def terminate(_signum, _frame):
        raise SystemExit(0)

    def emit(event):
        if not browser:
            print(json.dumps(event, separators=(",", ":")), flush=True)
        elif event["type"] == "bridge":
            print(f"Open http://127.0.0.1:{event['port']}/ in a browser. Press Ctrl+C to stop.",
                  flush=True)
        elif event["type"] != "panel":
            print(event["message"], file=sys.stderr if event["type"] == "error" else sys.stdout,
                  flush=True)

    def new_session():
        from emulate_radio_mcu import read_regular
        from stock_panel_session import StockPanelSession
        from vm_assisted_hle import PersistentInput
        eeprom = os.environ.get("UVPRO_PANEL_EEPROM_IMAGE")
        ps = os.environ.get("UVPRO_PANEL_VM_PS")
        return StockPanelSession(os.environ.get("UVPRO_PANEL_AUDIO_PROFILE", "auto-none"),
                                 native_le_connection=os.environ.get("UVPRO_PANEL_BLE_DRIVER") == "1",
                                 native_guest_entry_replay=os.environ.get("UVPRO_PANEL_NATIVE_ENTRY") == "1",
                                 reference_native_uart=os.environ.get("UVPRO_PANEL_NATIVE_UART") == "1",
                                 monitor_storage=bool(port),
                                 eeprom_image=read_regular(Path(eeprom), 65536) if eeprom else None,
                                 vm_ps_input=PersistentInput(read_regular(Path(ps), 1 << 20)) if ps else None,
                                 adc_fixture=_adc_fixture_from_environment(os.environ))

    previous = signal.signal(signal.SIGTERM, terminate)
    previous_interrupt = signal.signal(signal.SIGINT, terminate) if browser else None
    try:
        from stock_panel_local_view import local_panel_view
        port = os.environ.get("UVPRO_FIELDHT_PORT")
        if browser and not port:
            port = "auto"
        with ExitStack() as stack:
            factory = new_session
            if (os.environ.get("UVPRO_PANEL_LOOKAHEAD") == "1"
                    and os.environ.get("UVPRO_PANEL_AUDIO_PROFILE", "auto-none") == "auto-none"
                    and not any(os.environ.get(name) == "1" for name in (
                        "UVPRO_PANEL_NATIVE_ENTRY", "UVPRO_PANEL_NATIVE_UART", "UVPRO_PANEL_BLE_DRIVER"
                    ))):
                # Fork before the HTTP viewer starts a thread. Radio and
                # native controller state stay inside the isolated process.
                from stock_panel_lookahead import LookaheadPanel
                panel = stack.enter_context(closing(LookaheadPanel(new_session)))
                factory = lambda: panel
            requested = 8770 if port == "auto" else int(port) if port else None
            source = None if browser else sys.stdin.buffer
            try:
                publish, source, bound_port = stack.enter_context(
                    local_panel_view(requested, emit, source, browser=browser))
            except OSError as error:
                if port != "auto" or error.errno != EADDRINUSE:
                    raise
                publish, source, bound_port = stack.enter_context(
                    local_panel_view(0, emit, source, browser=browser))
            if bound_port is not None:
                emit({"type": "bridge", "port": bound_port})
            try:
                serve(source, publish, factory,
                      inspect_on_boot=bool(port) and os.environ.get("UVPRO_FIELDHT_INSPECT_GATT") == "1")
            except BrokenPipeError:
                raise
            except Exception as error:
                publish({"type": "error", "message": str(error) or type(error).__name__})
                return 1
    except BrokenPipeError:
        return 0
    except Exception as error:
        emit({"type": "error", "message": str(error) or type(error).__name__})
        return 1
    finally:
        signal.signal(signal.SIGTERM, previous)
        if browser:
            signal.signal(signal.SIGINT, previous_interrupt)
    return 0


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--browser", action="store_true", help="Serve the handset without a native app.")
    sys.exit(main(browser=parser.parse_args().browser))

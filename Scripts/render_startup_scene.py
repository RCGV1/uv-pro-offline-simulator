"""Execute the v147 startup-name scene in isolation and capture the stock MCU panel."""
import argparse
import base64
import json
from pathlib import Path

from emulate_radio_mcu import RadioMCURunner
from firmware_link import REPLAY_KIND
from native_clock_input import NativeClockRandomInput
from native_controller_runtime import NativeControllerRuntime
from native_copy_contract import CompilerBlockCopyContract
from probe_native_dm import reference_tables
from probe_vm_boot import pinned_sections
from vm_assisted_hle import AssistedMemoryVM, PersistentInput
from vm_uart_stream import VirtualUARTInput
from xap2_trace import VM_HASH


CORPUS = Path(__file__).resolve().parents[1] / ".local"
UART_APIS = {105: "StreamUartConfigure", 104: "StreamUartSink", 81: "StreamSourceFromSink",
            82: "StreamSinkFromSource", 61: "MessageSinkTask", 59: "PioGetCts",
            64: "SinkClaim", 65: "SinkMap", 66: "SinkFlush"}


def make_scene_vm(root, vm_type=AssistedMemoryVM, *, extra_apis=None, **profile):
    words, _, constants = pinned_sections((root / "decoded-v147/vm.normalized.bin").read_bytes())
    code, data = reference_tables(*((root / ("native-rom-followup/sdk199-gordon-stack." + ext))
                                    .read_bytes() for ext in ("xpv", "xdv")))
    contract = CompilerBlockCopyContract((root /
        "vm-full-frame-research/csr-gcc-3.3.3-xap-patch.tar.gz").read_bytes())
    clock = NativeClockRandomInput((root / "native-clock-random-input-2026-11-22.json").read_bytes())
    uart = VirtualUARTInput((root / "virtual-uart-input-2026-11-22.json").read_bytes())
    native = NativeControllerRuntime(code, data, block_copy_contract=contract,
        rom_defaults_only=True, onchip_hci_client=True, native_vm_messages=True,
        experimental_rfcomm_tasks=True, native_version_messages=True, clock_random_input=clock)
    native.initialize_reference_controller()
    native.initialize_reference_protocols()
    store = PersistentInput(json.dumps({"kind": "UVPRO_OFFLINE_PERSISTENT_INPUT", "schema": 1,
        "records": {"185": []}, "complete": False, "provenance": {"kind": "synthetic-fixture",
        "label": "Empty startup-text record 185; other records unknown"}}).encode())
    vm = vm_type(words, constants, {**AssistedMemoryVM.IMPLEMENTED,
        **AssistedMemoryVM.QUEUE_APIS, **UART_APIS, 34: "VmGetClock", **(extra_apis or {})},
        native_controller=native, logical_stack_contract=True, virtual_scheduler=True,
        persistent_input=store, uart_input=uart, **profile)
    return vm, clock, uart


def invoke_guest(vm, entry, al=0, ah=0, args=(), *, stop=0x3fff0):
    if vm.frame_stack:
        raise RuntimeError("cannot start an isolated call inside a live guest frame")
    vm.pc = entry
    vm.reg.update(XH=3, X=0xfff0, AL=al, AH=ah)
    for index, value in enumerate(args):
        vm.write(vm.reg["Y"] + index, value)
    for _ in range(50000):
        if vm.pc == stop:
            return
        vm.step()
    raise RuntimeError(f"scene instruction budget at {vm.pc:#x}")


def validate_name(name):
    if (type(name) is not str or not 1 <= len(name) <= 29
            or any(not 32 <= ord(ch) <= 126 for ch in name)):
        raise ValueError("fixture name must contain 1..29 printable ASCII characters")


def execute_scene(root, name, *, screen_state=1):
    validate_name(name)
    if type(screen_state) is not int or not 0 <= screen_state <= 31:
        raise ValueError("invalid UI state")
    vm, clock, uart = make_scene_vm(root)

    # Only the idle drawing transport globals and selected scene are supplied.
    for address in (0x6c0, 0x6c1, 0x6c2, 0x8aa, 0x85e, 0x85f, 0x860, 0x861):
        vm.write(address, 0)
    vm.write(0x663, screen_state << 10)
    ptr = vm.heap.allocate(len(name))
    for index, char in enumerate(name):
        vm.write(ptr + index, ord(char))
    invoke_guest(vm, 0x210db)  # StreamUartConfigure and register guest UART task.
    invoke_guest(vm, 0x17761)  # Select normal drawing transport, no resource source.
    invoke_guest(vm, 0x17a68, 1)  # Guest display-enable command.
    invoke_guest(vm, 0x2b140, 0x9470, 0, (ptr, len(name)))  # Guest constructs and sends 0x5007.
    invoke_guest(vm, 0x3d8d3, stop=0x3d8f4)  # One guest dispatch through MessageFree.
    delivery = [call["selector"] for call in vm.hle_calls if call.get("messageID") == 0x5007]
    if delivery != [16, 18, 20] or vm.messages.pending or vm.delivered_messages:
        raise RuntimeError("startup response did not complete one send/wait/free cycle")
    frames = vm.uart.transmissions
    replay = {"kind": REPLAY_KIND, "schema": 1,
        "framesBase64": [base64.b64encode(frame).decode("ascii") for frame in frames],
        "provenance": {"kind": "synthetic-fixture",
            "label": "Executed v147 UI response with supplied name, scene and empty record 185"}}
    return json.dumps(replay).encode("ascii"), {"kind": "ISOLATED_V147_STARTUP_NAME_SCENE",
        "imageSHA256": VM_HASH, "fixtureName": name, "fixtureScreenState": screen_state,
        "fixtureRecord185": [], "guestInstructions": vm.steps,
        "messageSelectors": delivery, "guestUARTFrames": [f.hex() for f in frames],
        "clockInputSHA256": clock.sha256, "uartInputSHA256": uart.sha256,
        "naturalStartupVerified": False, "physicalRadioAccess": False}


def capture_scene(directory, replay, guest, *, instruction_limit):
    runner = RadioMCURunner((CORPUS / "decoded-v147/dis_firmware.arm.bin").read_bytes(),
        uart_replay_json=replay, instruction_limit=instruction_limit, seconds=180)
    report = runner.run()
    directory.mkdir(mode=0o700, parents=True, exist_ok=False)
    for filename, record in (("vm-scene.json", guest), ("mcu-execution.json", report)):
        (directory / filename).write_text(json.dumps(record, indent=2) + "\n")
    (directory / "replay.json").write_bytes(replay)
    rx, panel = report["uartReplay"], report["panel"]
    if (not rx["complete"] or rx["nativeAcceptedFrames"] != len(guest["guestUARTFrames"])
            or rx["nativeState"]["parserErrors"] or rx["nativeState"]["drawingSequenceGaps"]
            or panel["errorCount"] or not panel["displayOn"] or not panel["sleepOut"]
            or not panel["visiblePixels"] or not rx["nativeState"]["drawingBufferEmpty"]
            or report["stop"]["reason"] != "native-UART-replay-consumed-and-GUI-waiting"
            or panel["validPixels"] != panel["width"] * panel["height"]):
        raise RuntimeError(f"stock panel capture incomplete: {report['stop']}")
    (directory / "observed-panel.png").write_bytes(runner.panel.png())
    (directory / "observed-addressing-view.png").write_bytes(runner.panel.png(logical=True))
    print(f"Isolated stock scene: {rx['nativeAcceptedFrames']} guest frames, "
          f"{panel['nonBlackPixels']} nonblack pixels. Not a cold boot.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("new_directory", type=Path)
    parser.add_argument("--name", default="UV-PRO", help="synthetic controller-name input")
    args = parser.parse_args()
    if args.new_directory.exists():
        parser.error("output directory must be new")
    replay, guest = execute_scene(CORPUS, args.name)
    capture_scene(args.new_directory, replay, guest, instruction_limit=7000000)


if __name__ == "__main__":
    main()

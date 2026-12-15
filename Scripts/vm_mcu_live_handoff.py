"""Bounded offline interleaving of the pinned guest VM and unchanged MCU.

This is an abstract event scheduler, not synchronized silicon clocks or BLE.
Only bytes emitted by one executing firmware component reach the other.
"""
from emulate_radio_mcu import RadioMCURunner
from vm_assisted_hle import HLESession
from xap2_trace import VM_HASH


def interleave_guest_and_stock_mcu(session, mcu_image, *, guest_steps=100000,
                                   guest_slice=1000, mcu_slice=100000,
                                   mcu_instruction_limit=8000000, seconds_per_mcu_slice=180,
                                   stop_before_service=None, capture_first_screen=False,
                                   capture_last_screen=False, capture_home=False, guest_timed=False,
                                   native_uart_transmit=None, native_uart_receive=None):
    if sum((capture_first_screen, capture_last_screen, capture_home)) > 1:
        raise ValueError("choose one panel boundary")
    if native_uart_transmit is not None and not callable(native_uart_transmit):
        raise ValueError("native UART transmitter must be callable")
    if native_uart_receive is not None and not callable(native_uart_receive):
        raise ValueError("native UART receiver must be callable")
    if (type(session) is not HLESession or session._metadata.get("imageSHA256") != VM_HASH
            or session._metadata.get("firmwareModified") is not False
            or session._terminal_stop is not None or session._stop["reason"] != "instruction-budget"
            or session.model.uart is None or session.model.uart.transmissions
            or not session.model.uart_rx_diagnostic_enabled
            or session.model.native_controller.guest_clock_diagnostic is None):
        raise ValueError("live handoff requires a resumable stock guest with explicit UART RX and clock")
    if (type(guest_steps) is not int or not 1 <= guest_steps <= session.MAX_ATTEMPTS
            or type(guest_slice) is not int or not 1 <= guest_slice <= 10000
            or type(mcu_slice) is not int or not 1 <= mcu_slice <= 1000000):
        raise ValueError("invalid bounded live handoff instruction slices")
    runner = RadioMCURunner(mcu_image, live_uart=True, instruction_limit=mcu_instruction_limit,
        seconds=seconds_per_mcu_slice)
    guest_uart = session.model.uart
    frame_cursor = len(guest_uart.transmissions)
    tx_cursor = 0
    exchanges = []
    from reset_home_frame import HomeDispatch
    home = HomeDispatch() if capture_home else None
    reached_home = False

    def deliver_mcu_output():
        nonlocal tx_cursor
        # Keep the suffix in the MCU's TX log until the guest makes room.
        output = bytes(runner.board.tx[0x40004800][tx_cursor:tx_cursor + guest_uart.rx_credit])
        if output:
            received = output if native_uart_receive is None else native_uart_receive(output)
            if type(received) is not bytes or received != output:
                raise ValueError("native UART receive differs from stock MCU output")
            session.deliver_mcu_uart_bytes(received)
            tx_cursor += len(output)
        return len(output)

    # Start the unchanged MCU to its real GUI wait state before attaching the
    # already-configured guest UART. The six boot status frames remain genuine.
    while not runner.gui_initialized and runner.count < mcu_instruction_limit:
        mcu = runner.advance_live(min(1000000, mcu_instruction_limit - runner.count))
        if mcu["stop"]["reason"] != "instruction-budget":
            break
    if not runner.gui_initialized:
        raise ValueError("stock MCU did not reach GUI initialization within the budget")
    if guest_timed:
        runner.enable_guest_elapsed_timing()
    origin = session.model.messages.now_ms
    live_stops = ("instruction-budget", "timing-budget") if guest_timed else ("instruction-budget",)
    boot_bytes = deliver_mcu_output()
    remaining = guest_steps
    while remaining and session._terminal_stop is None and runner.count < mcu_instruction_limit:
        count = min(guest_slice, remaining)
        attempts = session.attempts
        guest_stop = session.advance_boundary(count, stop_before_service=stop_before_service,
            stop_after_dispatch=(0x9470, 3) if capture_home else None)
        remaining -= session.attempts - attempts
        if ((native_uart_transmit is not None or native_uart_receive is not None)
                and session.model.native_controller.cpu._fault is not None):
            # A failed guest service owns the retained controller frames. Do
            # not reenter it to drain UART output and mask the original stop.
            break
        for frame in guest_uart.transmissions[frame_cursor:]:
            transferred = frame if native_uart_transmit is None else native_uart_transmit(frame)
            if type(transferred) is not bytes or transferred != frame:
                raise ValueError("native UART transfer differs from the stock guest frame")
            runner.queue_live_uart_frame(transferred)
            frame_cursor += 1
        if home is not None:
            home.observe(session.model.hle_calls, runner.replay_opcodes)
            reached_home = bool(home.completed and (session.model.read(0x663) >> 10) & 31 == 3
                and 0x0d not in runner.replay_opcodes[home.completed["drawingFrames"][-1]:])
        elapsed = session.model.messages.now_ms - origin if guest_timed else None
        mcu = runner.advance_live(min(mcu_slice, mcu_instruction_limit - runner.count), guest_elapsed_ticks=elapsed)
        stopped = guest_stop["reason"] != "instruction-budget"
        output_bytes = 0 if stopped else deliver_mcu_output()
        if frame_cursor or output_bytes:
            exchanges.append({"guestStep": session.model.steps, "mcuInstruction": runner.count,
                "guestFramesQueued": frame_cursor, "mcuFramesAccepted": runner.replay_accepted,
                "mcuBytesDelivered": tx_cursor})
        if ((capture_first_screen and 0x0d in runner.replay_opcodes or reached_home)
                and mcu["stop"]["reason"] in live_stops):
            break
        if stopped or mcu["stop"]["reason"] not in live_stops:
            break
    accepted_before_seal = runner.replay_accepted
    panel_png = None
    if ((capture_first_screen or capture_last_screen or reached_home) and 0x0d in runner.replay_opcodes
            and runner.stop and runner.stop["reason"] in live_stops
            and runner.count < mcu_instruction_limit):
        # The halted guest cannot advance this clock. Allow an explicit two
        # synthetic seconds for the MCU to finish its already-received work.
        ceiling = min(elapsed + 2000, 600000) if guest_timed else None
        mcu = runner.finish_live_replay(guest_elapsed_ticks=ceiling)
        rx, panel = mcu["uartReplay"], mcu["panel"]
        if (mcu["stop"]["reason"] == "native-UART-replay-consumed-and-GUI-waiting"
                and rx["nativeAcceptedFrames"] == frame_cursor and rx["complete"]
                and rx["nativeState"]["drawingBufferEmpty"] and not rx["nativeState"]["parserErrors"]
                and not rx["nativeState"]["drawingSequenceGaps"] and not panel["errorCount"]
                and panel["displayOn"] and panel["sleepOut"] and panel["nonBlackPixels"] > 0
                and panel["validPixels"] == panel["width"] * panel["height"]):
            panel_png = runner.panel.png(logical=True)
    return {"kind": "OFFLINE_LIVE_VM_MCU_HANDOFF", "hardwareAccess": False,
        "sharedClock": False, "syntheticGuestTiming": guest_timed,
        "nativeUARTTransferBridge": native_uart_transmit is not None,
        "nativeUARTReceiveBridge": native_uart_receive is not None,
        "fullRadioBootProven": False, "bootMCUBytesDelivered": boot_bytes,
        "guestStepsRequested": guest_steps, "guestStepsAdvanced": guest_steps - remaining,
        "guestBudgetExhausted": remaining == 0,
        "mcuBudgetExhausted": runner.count >= mcu_instruction_limit,
        "guestFramesQueued": frame_cursor, "mcuFramesAccepted": runner.replay_accepted,
        "guestFramesNotQueued": len(guest_uart.transmissions) - frame_cursor,
        "mcuFramesAcceptedBeforeSeal": accepted_before_seal,
        "mcuBytesNotDelivered": len(runner.board.tx[0x40004800]) - tx_cursor,
        "mcuBytesDelivered": tx_cursor, "exchanges": exchanges,
        "guest": session.snapshot(), "mcu": runner.report(),
        **({"firstScreenPNG": panel_png} if capture_first_screen else {}),
        **({"lastScreenPNG": panel_png} if capture_last_screen else {}),
        **({"homeDispatch": home.completed, "homePanelPNG": panel_png} if home else {})}

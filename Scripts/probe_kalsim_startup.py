"""Bounded, read-only Kalaccess probes for the stock CVSD KAP in Kalsim.

Run with the SDK's 32-bit Windows Python 2.7 and Kalaccess DLLs on PYTHONPATH.
Start the independently obtained simulator with -d -n -m -s 1 and the complete
stock CVSD KAP first. This script never accesses a physical radio.
"""

from __future__ import print_function

import argparse
import json
import sys
import time


MESSAGE_CALLS = (0x1789, 0x1797)
EVENT_WRITE = 0x075A
TIMER_SCHEDULE = 0x17A2
FAULT_READ = 0x0BDD
FAULT_INPUT = 0x0BD6
FAULT_SITES = {"cvsd": (FAULT_INPUT, FAULT_READ, 0xFDF26D),
               "16k": (0x0B9A, 0x0BA1, 0xFEAC99)}
BASELINE_ADDRESSES = (0xFF7D2A, 0xFF7D2B, 0xFF7D2C, 0xFF7D2D,
                      0xFF7D2E, 0xFF7D2F, 0x28F0, 0x28F1)
MESSAGE_WINDOW = tuple(range(0xFFE000, 0xFFE006))


def snapshot(kal, names):
    values = kal.reg.read_register_set(names)
    return dict(zip(names, values))


def print_snapshot(label, values):
    print("%s %s" % (label, " ".join(
        "%s=0x%x" % (name, values[name]) for name in sorted(values))))
    sys.stdout.flush()


def print_message_window(kal, label):
    words = []
    for address in MESSAGE_WINDOW:
        try:
            words.append("%04x" % (kal.dm[address] & 0xFFFF))
        except Exception as error:
            print("%s window unavailable at 0x%x: %s" % (label, address, error))
            sys.stdout.flush()
            return None
    print("%s ack_mcu=%s ack_dsp=%s payload=%s" %
          (label, words[0], words[1], ",".join(words[2:])))
    sys.stdout.flush()
    return {"ackFromMCU": int(words[0], 16), "ackFromDSP": int(words[1], 16),
            "payload": [int(word, 16) for word in words[2:]]}


def run_to_break(kal, timeout_seconds):
    kal.run()
    deadline = time.time() + timeout_seconds
    while time.time() < deadline:
        if kal.brk.is_pm_break_hit():
            return kal.pc
        time.sleep(0.02)
    raise RuntimeError("timed out waiting for DSP PM breakpoint")


def probe_messages(kal, timeout_seconds):
    for pc in MESSAGE_CALLS + (EVENT_WRITE,):
        kal.brk.set_pm_breakpoint(pc)
    expected = ((0x1789, "call-vm"), (EVENT_WRITE, "event-vm"),
                (0x1797, "call-firmware"), (EVENT_WRITE, "event-firmware"))
    events = []
    for pc, label in expected:
        actual = run_to_break(kal, timeout_seconds)
        if actual != pc:
            raise RuntimeError("%s: expected PC 0x%x, hit 0x%x" % (label, pc, actual))
        registers = snapshot(kal, ("PC", "R0", "R1", "R2", "R3"))
        print_snapshot(label, registers)
        if pc == EVENT_WRITE:
            before = print_message_window(kal, label + "-before")
        kal.step()
        if pc == EVENT_WRITE:
            after = print_message_window(kal, label + "-after")
            events.append({"id": registers["R0"] & 0xFFFF, "pc": pc,
                           "before": before, "after": after})
    return {"kind": "referenceKalsimDSPEventCapture", "events": events,
            "kapHashCheckedByProbe": False, "controllerDeliveryObserved": False,
            "physicalRadioObserved": False}


def probe_ready_boundary(kal, timeout_seconds):
    """Pause after the stock READY write and before its first timer setup."""
    for pc in (EVENT_WRITE, TIMER_SCHEDULE):
        kal.brk.set_pm_breakpoint(pc)
    events = []
    for expected_id in (0x1000, 0x8000):
        actual = run_to_break(kal, timeout_seconds)
        if actual != EVENT_WRITE:
            raise RuntimeError("expected READY event PC 0x%x, hit 0x%x" %
                               (EVENT_WRITE, actual))
        event_id = snapshot(kal, ("R0",))["R0"] & 0xFFFF
        if event_id != expected_id:
            raise RuntimeError("expected READY id 0x%x, got 0x%x" %
                               (expected_id, event_id))
        before = print_message_window(kal, "ready-%04x-before" % event_id)
        if before is None:
            raise RuntimeError("READY message window unavailable before event write")
        kal.step()
        after = print_message_window(kal, "ready-%04x-after" % event_id)
        if after is None:
            raise RuntimeError("READY message window unavailable after event write")
        events.append({"id": event_id, "before": before, "after": after})
    actual = run_to_break(kal, timeout_seconds)
    if actual != TIMER_SCHEDULE:
        raise RuntimeError("expected timer-schedule PC 0x%x, hit 0x%x" %
                           (TIMER_SCHEDULE, actual))
    addresses = (0xFF7D2D, 0x22D2, 0xFF7B73)
    words = {"0x%x" % address: kal.dm[address] for address in addresses}
    print("ready-boundary pc=0x%x %s" %
          (actual, " ".join("DM[%s]=0x%x" % (key, words[key])
                             for key in sorted(words))))
    sys.stdout.flush()
    return {"kind": "referenceKalsimReadyBoundary", "events": events,
            "pausePC": actual, "dataWords": words,
            "controllerDeliveryObserved": False, "physicalRadioObserved": False,
            "kapHashCheckedByProbe": False, "dspBootComplete": False}


def probe_controller_ack(kal, timeout_seconds, max_visits):
    store_pc, handler_pc, ack_address = 0x04ef, 0x159f, 0xffe001
    payload = [0, 0xb89e, 0x31bd, 2]
    kal.brk.set_pm_breakpoint(store_pc)
    for _ in range(max_visits):
        if run_to_break(kal, timeout_seconds) != store_pc:
            raise RuntimeError("unexpected ACK-store breakpoint")
        regs = kal.reg.read_register_set(("R0", "R1", "R2", "R3", "R4"))
        words = [word & 0xffff for word in regs]
        if words[0] != 0x2001:
            kal.step()
            continue
        if words[1:] != payload:
            raise RuntimeError("unexpected 0x2001 mailbox payload")
        before = kal.dm[ack_address] & 0xffff
        kal.step()
        after = kal.dm[ack_address] & 0xffff
        if after != (before + 1) & 0xffff:
            raise RuntimeError("DSP ACK did not increment across the stock store")
        kal.brk.set_pm_breakpoint(handler_pc)
        if run_to_break(kal, timeout_seconds) != handler_pc:
            raise RuntimeError("stock 0x2001 handler was not entered after ACK")
        return {"kind": "referenceKalsimControllerMessageACK", "id": words[0],
                "payload": words[1:], "storePC": store_pc, "handlerPC": handler_pc,
                "ackAddress": ack_address, "ackBefore": before, "ackAfter": after,
                "controllerReceivedACK": False, "physicalRadioObserved": False}
    raise RuntimeError("0x2001 not observed within ACK-store visit limit")


def probe_fault(kal, timeout_seconds, max_visits, variant="cvsd"):
    if variant not in FAULT_SITES:
        raise ValueError("unknown stock KAP variant")
    _, fault_read, fault_pointer = FAULT_SITES[variant]
    kal.brk.set_pm_breakpoint(fault_read)
    for visit in range(1, max_visits + 1):
        actual = run_to_break(kal, timeout_seconds)
        if actual != fault_read:
            raise RuntimeError("expected fault-read PC 0x%x, hit 0x%x" %
                               (fault_read, actual))
        values = snapshot(kal, ("PC", "R0", "R1", "R2", "R3", "R7", "R8"))
        print_snapshot("read-%d" % visit, values)
        if values["R0"] == fault_pointer:
            print("faulting pointer captured before read")
            return
        kal.step()
    raise RuntimeError("faulting pointer not reached within %d visits" % max_visits)


def probe_origin(kal, timeout_seconds, max_visits, variant="cvsd"):
    if variant not in FAULT_SITES:
        raise ValueError("unknown stock KAP variant")
    fault_input, fault_read, fault_pointer = FAULT_SITES[variant]
    for pc in (fault_input, fault_read):
        kal.brk.set_pm_breakpoint(pc)
    for visit in range(1, max_visits + 1):
        actual = run_to_break(kal, timeout_seconds)
        if actual not in (fault_input, fault_read):
            raise RuntimeError("unexpected origin-probe PC 0x%x" % actual)
        values = snapshot(kal, ("PC", "R0", "R1", "R2", "R7", "R8"))
        print_snapshot("origin-%d" % visit, values)
        if actual == fault_input:
            base = values["R8"]
            for offset in (0, 1):
                address = base + offset
                try:
                    print("DM[0x%x]=0x%x" % (address, kal.dm[address]))
                except Exception as error:
                    print("DM[0x%x] unavailable: %s" % (address, error))
            sys.stdout.flush()
        elif values["R0"] == fault_pointer:
            print("faulting pointer captured before read")
            return
        kal.step()
    raise RuntimeError("faulting input not reached within %d visits" % max_visits)


def probe_baseline(kal):
    if kal.pc != 0:
        raise RuntimeError("baseline probe requires Kalsim paused at initial PC 0")
    for address in BASELINE_ADDRESSES:
        print("DM[0x%x]=0x%x" % (address, kal.dm[address]))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("messages", "ready-boundary", "controller-ack", "fault",
                                         "origin", "baseline"))
    parser.add_argument("--variant", choices=("cvsd", "16k"), default="cvsd")
    parser.add_argument("--timeout", type=float, default=60.0)
    parser.add_argument("--max-visits", type=int, default=32)
    parser.add_argument("--json", action="store_true",
                        help="print one machine-readable event record after messages probe")
    args = parser.parse_args(argv)
    if args.timeout <= 0 or not 1 <= args.max_visits <= 256:
        parser.error("timeout must be positive and max-visits must be 1..256")
    if args.json and args.mode not in ("messages", "ready-boundary", "controller-ack"):
        parser.error("--json requires a message or boundary probe")
    if args.variant != "cvsd" and args.mode not in ("fault", "origin"):
        parser.error("16k variant is supported only with fault or origin")

    import kalaccess
    kal = kalaccess.Kalaccess()
    kal.connect("kalsim")
    print("connected pc=0x%x" % kal.pc)
    try:
        if args.mode == "messages":
            capture = probe_messages(kal, args.timeout)
            if args.json:
                print(json.dumps(capture, sort_keys=True))
        elif args.mode == "ready-boundary":
            capture = probe_ready_boundary(kal, args.timeout)
            if args.json:
                print(json.dumps(capture, sort_keys=True))
        elif args.mode == "controller-ack":
            record = probe_controller_ack(kal, args.timeout, args.max_visits)
            print(json.dumps(record, sort_keys=True) if args.json else record)
        elif args.mode == "fault":
            probe_fault(kal, args.timeout, args.max_visits, variant=args.variant)
        elif args.mode == "origin":
            probe_origin(kal, args.timeout, args.max_visits, variant=args.variant)
        else:
            probe_baseline(kal)
    finally:
        kal.disconnect()


if __name__ == "__main__":
    main()

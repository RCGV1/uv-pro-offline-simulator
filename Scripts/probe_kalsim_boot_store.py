"""Capture the outer CVSD store and bind it to the following nested capture.

Run with the SDK's Windows Python 2.7, Kalaccess on PYTHONPATH and no other
Kalsim listening. Inputs are read only; the simulator is a local child process.
"""

from __future__ import print_function

import argparse
import hashlib
import json
import os
import subprocess
import time


BINARY_SHA = "fecc337ebb96151e6f0e16f35175b51eebe4a30a7d9fe4f73ab8c56cf5e45877"
TEXT_SHA = "141183531df94ba73db0b19bbc5b6f2993c51c2f3fc4766f9353ada71628eab5"
SIM_SHA = "cc1af233da40b945861df65549342fb1f38cfeb528b8d4abc848f0bb30047805"


def record_digest(record):
    data = json.dumps(record, sort_keys=True, separators=(",", ":"), allow_nan=False)
    return hashlib.sha256(data.encode("ascii")).hexdigest()


def capture(kal):
    from probe_kalsim_startup import print_message_window, probe_ready_boundary, run_to_break

    if kal.pc != 0:
        raise ValueError("expected a fresh bootloader at PC zero")
    kal.brk.set_pm_breakpoint(0x2fd5)
    pc = run_to_break(kal, 30)
    if pc != 0x2fd5:
        raise ValueError("did not stop before the outer store")
    record = {"kind": "stockCVSDOuterBootStore", "binaryKapSHA256": BINARY_SHA,
              "textKapSHA256": TEXT_SHA, "simulatorSHA256": SIM_SHA,
              "storePC": pc, "storeOpcode": kal.pm[pc], "sourceR3": kal.reg.read_register_set(("R3",))[0],
              "eventRegister": 0xfffe1b, "registerBefore": kal.dm[0xfffe1b],
              "before": print_message_window(kal, "outer-before")}
    kal.step()
    record.update(nextPC=kal.pc, registerAfter=kal.dm[0xfffe1b],
                  after=print_message_window(kal, "outer-after"))
    if (record["nextPC"] != 0 or record["storeOpcode"] != 0x1950fe1b
            or record["sourceR3"] != record["registerAfter"] or record["registerAfter"] != 0x8000):
        raise ValueError("unexpected outer event store")
    # Bind the old two-event fixture to this very run, without duplicating it.
    record["nestedRecordSHA256"] = record_digest(probe_ready_boundary(kal, 30))
    return record


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("simulator", "binary_kap", "text_kap"):
        parser.add_argument(name)
    args = parser.parse_args()
    for path, expected in ((args.simulator, SIM_SHA), (args.binary_kap, BINARY_SHA),
                           (args.text_kap, TEXT_SHA)):
        with open(path, "rb") as source:
            if hashlib.sha256(source.read()).hexdigest() != expected:
                parser.error("input does not match the pinned file: " + path)
    import kalaccess
    child = subprocess.Popen([os.path.abspath(args.simulator), "-d", "--debug-bootloader",
                              "-n", "-m", "-s", "1", os.path.abspath(args.text_kap)])
    try:
        time.sleep(2)
        if child.poll() is not None:
            raise RuntimeError("local Kalsim exited before attach")
        kal = kalaccess.Kalaccess()
        kal.connect("kalsim")
        try:
            record = capture(kal)
        finally:
            kal.disconnect()
        print(json.dumps(record, sort_keys=True, separators=(",", ":")))
    finally:
        if child.poll() is None:
            child.terminate()
        child.wait()


if __name__ == "__main__":
    main()

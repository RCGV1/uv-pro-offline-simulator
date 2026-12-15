"""Time physical taps and emit deterministic stock-firmware checkpoints as JSONL."""
import argparse
from contextlib import closing
from hashlib import sha256
import json
import os
import sys
from time import monotonic

from stock_panel_session import StockPanelSession


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cycles", type=int, choices=range(1, 5), default=2)
    args = parser.parse_args()
    os.environ["UVPRO_PANEL_RF_PIO"] = "1"
    with closing(StockPanelSession("auto-none", native_le_connection=True,
                                  native_guest_entry_replay=True)) as session:
        keys = ("boot",) + ("menu", "down", "up", "back") * args.cycles
        for key in keys:
            started = monotonic()
            png = session.boot() if key == "boot" else session.press_raw(key)
            elapsed = monotonic() - started
            state = session.state()
            trace = [
                key, state, session._last_command, session._live.mcu.count,
                sha256(png).hexdigest(),
            ]
            print(json.dumps(trace, sort_keys=True), flush=True)
            print(f"{key:>4}  {elapsed:6.2f} s  {state['phase']}", file=sys.stderr, flush=True)


if __name__ == "__main__":
    main()

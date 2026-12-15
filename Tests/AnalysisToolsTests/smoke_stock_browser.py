"""Boot stock firmware in the standalone worker and exercise browser and MCP controls."""

import asyncio
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
from time import monotonic, sleep
from urllib.request import Request, urlopen

from test_mcp_stdio import check


ROOT = Path(__file__).resolve().parents[2]


def request(base, route, data=None):
    headers = {} if data is None else {"Content-Type": "application/json", "Origin": base}
    with urlopen(Request(base + route, data=data, headers=headers), timeout=5) as response:
        return json.load(response)


def wait_for(probe, worker, seconds):
    until = monotonic() + seconds
    while worker.poll() is None and monotonic() < until:
        result = probe()
        if result:
            return result
        sleep(0.2)
    raise RuntimeError("The stock worker exited or the simulator did not reach the expected state.")


def smoke(worker, log):
    def bridge():
        return re.search(r"^Open (http://127\.0\.0\.1:(\d+))/ ", log.read_text(), re.MULTILINE)

    base, port = wait_for(bridge, worker, 10).groups()
    with urlopen(base + "/", timeout=5) as response:
        assert b'aria-label="Numeric keypad"' in response.read()

    def home():
        panel = request(base, "/v1/panel")
        if panel.get("phase") == "home" and not panel["busy"]:
            return panel

    panel = wait_for(home, worker, 600)
    assert panel["png"] and panel["canAdvanceClock"]
    data = json.dumps({"key": "advance", "revision": panel["revision"],
                       "instance": panel["instance"]}).encode()
    accepted = request(base, "/v1/key", data)

    def command_result():
        result = request(base, "/v1/key-result/" + accepted["commandId"])
        if result["outcome"] != "pending":
            return result

    result = wait_for(command_result, worker, 45)
    assert result["outcome"] == "completed", result
    assert result["panel"]["phase"] == "home"
    assert result["panel"]["guestMilliseconds"] > panel["guestMilliseconds"]
    asyncio.run(check(int(port), live=True))


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as directory:
        log = Path(directory) / "stock-worker.log"
        with log.open("wb") as output, subprocess.Popen(
                ["bash", "Scripts/run-browser.sh"], cwd=ROOT,
                env={**os.environ, "UVPRO_FIELDHT_PORT": "0"}, stdin=subprocess.DEVNULL,
                stdout=output, stderr=subprocess.STDOUT) as worker:
            try:
                smoke(worker, log)
            except Exception:
                print(log.read_text())
                raise
            finally:
                if worker.poll() is None:
                    worker.terminate()
                    try:
                        worker.wait(timeout=10)
                    except subprocess.TimeoutExpired:
                        worker.kill()
                        worker.wait()
    print("Live stock v147 boot, browser input, MCP LCD/menu/return and storage checks passed.")

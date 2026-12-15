"""Exercise the local key protocol and the retained worker's input ordering."""
from contextlib import ExitStack
from concurrent.futures import ThreadPoolExecutor
import json
import os
from time import sleep
import unittest
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from stock_panel_local_view import local_panel_view


class LocalPanelViewTests(unittest.TestCase):
    def setUp(self):
        resources = self.enterContext(ExitStack())
        receiver, sender = os.pipe()
        source = resources.enter_context(os.fdopen(receiver, "rb"))
        self.pipe = resources.enter_context(os.fdopen(sender, "wb", buffering=0))
        self.emitted = []
        self.publish, self.input, port = resources.enter_context(local_panel_view(0, self.emitted.append, source))
        self.url = f"http://127.0.0.1:{port}/v1/"

    def panel(self, *keys, **extra):
        self.publish({"type": "panel", "png": "demo", "state": {
            "phase": "test", "guestMilliseconds": 0, "keys": list(keys), **extra,
        }})

    def request(self, route, payload=None, **headers):
        request = Request(self.url + route, headers=headers, data=payload)
        with urlopen(request, timeout=2) as response:
            return response.status, json.load(response)

    def press(self, key, revision, **headers):
        data = json.dumps({"key": key, "revision": revision}).encode()
        return self.request("key", data, **{"Content-Type": "application/json", **headers})

    def test_key_admission_is_single_flight_and_screen_scoped(self):
        self.panel("menu")
        _, state = self.request("panel")
        self.assertEqual(state["keys"], ["menu"])
        with self.assertRaises(HTTPError) as unavailable:
            self.press("quit", state["revision"])
        self.assertEqual(unavailable.exception.code, 409)
        self.assertEqual(self.press("menu", state["revision"])[0], 202)
        self.assertTrue(self.request("panel")[1]["busy"])
        with self.assertRaises(HTTPError) as duplicate:
            self.press("menu", state["revision"])
        self.assertEqual(duplicate.exception.code, 409)
        self.assertEqual(self.input.readline(64), b"menu\n")
        self.panel("down", "back", canInspectGatt=True)
        new = self.request("panel")[1]
        with self.assertRaises(HTTPError) as stale:
            self.press("down", state["revision"])
        self.assertEqual(stale.exception.code, 409)
        self.assertEqual(self.press("inspect-gatt", new["revision"])[0], 202)
        self.assertEqual(self.input.readline(64), b"inspect-gatt\n")

    def test_rejected_command_releases_the_pending_client_revision(self):
        self.panel("back")
        revision = self.request("panel")[1]["revision"]
        self.assertEqual(self.press("back", revision)[0], 202)
        self.assertEqual(self.input.readline(64), b"back\n")
        self.publish({"type": "rejected", "message": "The action is unavailable."})
        new = self.request("panel")[1]
        self.assertEqual(new["revision"], revision + 1)
        self.assertFalse(new["busy"])
        self.assertEqual(new["keys"], ["back"])
        self.assertEqual(self.press("back", new["revision"])[0], 202)

    def test_virtual_rf_is_an_explicit_capability_and_fault_clears_it(self):
        self.panel("menu")
        revision = self.request("panel")[1]["revision"]
        with self.assertRaises(HTTPError):
            self.press("rf-peer-on", revision)
        self.panel("menu", virtualRF={"handset": "idle", "peer": "idle", "channelHz": 144625000})
        revision = self.request("panel")[1]["revision"]
        self.assertEqual(self.press("rf-peer-on", revision)[0], 202)
        self.assertEqual(self.input.readline(64), b"rf-peer-on\n")
        self.publish({"type": "error", "message": "Worker stopped."})
        state = self.request("panel")[1]
        self.assertEqual(state["phase"], "fault")
        self.assertFalse(state["busy"])
        self.assertEqual(state["keys"], [])
        self.assertIsNone(state["virtualRF"])

    def test_command_result_retains_its_own_firmware_checkpoint(self):
        self.panel("menu", rawKeys=["menu"])
        panel = self.request("panel")[1]
        result = self.press("raw-menu", panel["revision"])[1]
        route = f"key-result/{result['commandId']}"
        self.assertEqual(self.request(route)[1]["outcome"], "pending")
        self.assertEqual(self.input.readline(64), b"raw-menu\n")
        self.publish({"type": "status", "message": "Pressing menu"})
        self.assertEqual(self.request(route)[0], 202)
        self.panel("back", menuSelection={"index": 0, "label": "CH Switch"})
        self.panel("menu")
        status, outcome = self.request(route)
        self.assertEqual(status, 200)
        self.assertEqual(outcome["outcome"], "completed")
        self.assertEqual(outcome["key"], "raw-menu")
        self.assertEqual(outcome["panel"]["keys"], ["back"])
        self.assertEqual(outcome["panel"]["menuSelection"]["label"], "CH Switch")
        self.assertEqual(outcome["panel"]["png"], "demo")

    def test_command_checks_instance_and_reports_superseded_input(self):
        self.panel("menu")
        panel = self.request("panel")[1]
        data = json.dumps({"key": "menu", "revision": panel["revision"], "instance": "earlier-instance"}).encode()
        with self.assertRaises(HTTPError) as stale:
            self.request("key", data, **{"Content-Type": "application/json"})
        self.assertEqual(stale.exception.code, 409)
        accepted = self.press("menu", panel["revision"])[1]
        self.pipe.write(b"menu\n")
        self.assertEqual(self.input.readline(64), b"menu\n")
        self.panel("back")
        route = f"key-result/{accepted['commandId']}"
        self.assertEqual(self.request(route)[1]["outcome"], "superseded")
        revision = self.request("panel")[1]["revision"]
        new = self.press("back", revision)[1]
        self.assertEqual(self.input.readline(64), b"back\n")
        self.publish({"type": "rejected", "message": "Stock contact unavailable"})
        self.assertEqual(self.request(f"key-result/{new['commandId']}")[1]["outcome"], "rejected")

    def test_clock_and_ble_actions_use_capability_flags(self):
        self.panel()
        for command, capability in (("advance", "canAdvanceClock"), ("connect-peer", "canConnectVirtualPeer")):
            with self.subTest(command=command):
                with self.assertRaises(HTTPError):
                    self.press(command, self.request("panel")[1]["revision"])
                self.panel(**{capability: True})
                self.press(command, self.request("panel")[1]["revision"])
                self.assertEqual(self.input.readline(64), command.encode() + b"\n")
                self.panel()

    def test_raw_contacts_are_independent_of_screen_actions(self):
        self.panel("menu", rawKeys=["back", "digit1"])
        state = self.request("panel")[1]
        self.assertEqual(state["keys"], ["menu"])
        self.assertEqual(self.press("raw-digit1", state["revision"])[0], 202)
        self.assertEqual(self.input.readline(64), b"raw-digit1\n")
        self.panel(rawKeys=["back", "digit1"])
        state = self.request("panel")[1]
        self.assertEqual(state["keys"], [])
        self.assertEqual(self.press("raw-back", state["revision"])[0], 202)
        self.assertEqual(self.input.readline(64), b"raw-back\n")

    def test_storage_snapshots_are_read_only_and_stay_off_the_panel_pipe(self):
        with self.assertRaises(HTTPError) as pending:
            self.request("storage")
        self.assertEqual(pending.exception.code, 503)
        report = {"revision": 1, "vmPS": {"records": [{"key": 27, "words": [42]}]},
                  "eeprom": {"bytes": 4, "base64": "AAEC/w==", "sha256": "example"}}
        self.panel("menu", storage=report)
        self.assertNotIn("storage", self.request("panel")[1])
        self.assertNotIn("storage", self.emitted[-1]["state"])
        with urlopen(self.url + "storage", timeout=2) as response:
            self.assertEqual(json.load(response), report)
            tag = response.headers["ETag"]
        with self.assertRaises(HTTPError) as unchanged:
            self.request("storage", **{"If-None-Match": tag})
        self.assertEqual(unchanged.exception.code, 304)
        _, metadata = self.request("storage?eeprom=metadata")
        self.assertNotIn("base64", metadata["eeprom"])
        request = Request(self.url + "storage/eeprom-image")
        with urlopen(request, timeout=2) as image:
            self.assertEqual(image.read(), b"\x00\x01\x02\xff")
            image_tag = image.headers["ETag"]
        request.add_header("If-None-Match", image_tag)
        with self.assertRaises(HTTPError) as image_unchanged:
            urlopen(request, timeout=2)
        self.assertEqual(image_unchanged.exception.code, 304)
        _, block = self.request("storage/eeprom?offset=2&length=2")
        self.assertEqual((block["offset"], block["hex"]), (2, "02ff"))
        with self.assertRaises(HTTPError) as out_of_range:
            self.request("storage/eeprom?offset=3&length=2")
        self.assertEqual(out_of_range.exception.code, 416)
        with self.assertRaises(HTTPError) as rejected:
            self.request("storage", b"{}", **{"Content-Type": "application/json"})
        self.assertEqual(rejected.exception.code, 403)
        self.panel("menu", storage={**report, "revision": 2})
        self.assertEqual(self.request("storage", **{"If-None-Match": tag})[1]["revision"], 2)

    def test_channel_routes_validate_positions_and_report_checkpoint(self):
        for route in ("storage/channel-slot?bank=0&slot=1",
                      "storage/channel-slot?bank=1&slot=1&slot=2", "storage/channel-slot?bank=1"):
            with self.subTest(route=route), self.assertRaises(HTTPError) as invalid:
                self.request(route)
            self.assertEqual(invalid.exception.code, 400)
        with self.assertRaises(HTTPError) as pending:
            self.request("storage/channel-banks")
        self.assertEqual(pending.exception.code, 503)
        self.panel("menu", storage={"revision": 3, "eeprom": {"base64": "", "sha256": "test"}})
        self.assertEqual(len(self.request("storage/channel-banks")[1]["banks"]), 6)
        _, report = self.request("storage/channel-slot?bank=6&slot=30")
        self.assertEqual((report["revision"], report["imageSHA256"], report["key"]), (3, "test", 75))
        self.assertEqual(report["status"], "directory-outside-image")

    def test_mac_pipe_keeps_order_and_stale_remote_input_is_discarded(self):
        self.panel("menu")
        revision = self.request("panel")[1]["revision"]
        self.press("menu", revision)
        self.pipe.write(b"menu\nadvance\n")
        self.assertEqual(self.input.readline(64), b"menu\n")
        self.panel("down")
        self.assertEqual(self.input.readline(64), b"advance\n")
        revision = self.request("panel")[1]["revision"]
        with self.assertRaises(HTTPError) as foreign:
            self.press("down", revision, Origin="https://example.com")
        self.assertEqual(foreign.exception.code, 403)
        with ThreadPoolExecutor(1) as pool:
            read = pool.submit(self.input.readline, 64)
            try:
                for _ in range(20):
                    try:
                        self.assertEqual(self.press("down", revision)[0], 202)
                        break
                    except HTTPError as error:
                        self.assertEqual(error.code, 409)
                        sleep(0.01)
                else:
                    self.fail("stale input blocked the new screen")
                self.assertEqual(read.result(timeout=2), b"down\n")
            finally:
                if not read.done():
                    self.pipe.write(b"quit\n")


class BrowserPanelViewTests(unittest.TestCase):
    def test_browser_runs_without_stdin_and_accepts_only_its_own_origin(self):
        with local_panel_view(0, lambda event: None, None, browser=True) as (publish, source, port):
            base = f"http://127.0.0.1:{port}"
            with urlopen(base + "/", timeout=2) as page:
                self.assertIn(b'aria-label="Numeric keypad"', page.read())
            with urlopen(base + "/panel.js", timeout=2) as script:
                self.assertIn("text/javascript", script.headers["Content-Type"])
            publish({"type": "panel", "png": "demo", "state": {
                "phase": "home", "guestMilliseconds": 0, "keys": [], "rawKeys": ["menu"],
            }})
            payload = json.dumps({"key": "raw-menu", "revision": 1}).encode()

            def press(origin):
                return urlopen(Request(base + "/v1/key", data=payload,
                    headers={"Content-Type": "application/json", "Origin": origin}), timeout=2)

            with self.assertRaises(HTTPError) as cross_origin:
                press(f"http://localhost:{port}")
            self.assertEqual(cross_origin.exception.code, 403)
            with press(base) as reply:
                self.assertEqual(reply.status, 202)
            self.assertEqual(source.readline(64), b"raw-menu\n")

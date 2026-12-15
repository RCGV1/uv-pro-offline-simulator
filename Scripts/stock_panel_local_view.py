"""Loopback panel snapshots and keypad input for a single retained worker."""
from base64 import b64decode
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
from select import select
from socket import socketpair
from threading import Lock, Thread
from urllib.parse import parse_qs, urlsplit
from stock_panel_channels import BANK_COUNT, SLOT_COUNT, list_channel_banks, read_channel_slot
from stock_panel_rf import RF_COMMANDS


class _PanelInput:
    """Wait for app or loopback input without executing firmware on the HTTP thread."""

    def __init__(self, source, wake, take_key):
        self.source = source.fileno() if source is not None else None
        self.wake = wake
        self.take_key = take_key
        self.inputs = [wake] if self.source is None else [self.source, wake]
        self.partial = b""

    def readline(self, limit):
        while True:
            end = self.partial.find(b"\n", 0, limit)
            if end >= 0 or len(self.partial) >= limit:
                count = end + 1 if end >= 0 else limit
                line, self.partial = self.partial[:count], self.partial[count:]
                return line
            ready, _, _ = select(self.inputs, [], [])
            if self.source in ready:
                incoming = os.read(self.source, limit - len(self.partial))
                if not incoming:
                    return self.partial
                self.partial += incoming
            elif not self.partial:
                self.wake.recv(1)
                key = self.take_key()
                if key is not None:
                    return key.encode("ascii") + b"\n"
            else:
                # Finish the bounded Mac command before consuming remote input.
                select([self.source], [], [])


@contextmanager
def local_panel_view(port, emit, source, *, browser=False):
    if port is None:
        yield emit, source, None
        return
    if port != 0 and not 1024 <= port <= 65535:
        raise ValueError("The simulator bridge requires a valid local port.")

    instance = os.urandom(8).hex()
    state = {"status": "Starting simulator", "keys": [], "busy": True, "revision": 0, "instance": instance}
    storage = None
    scripts = Path(__file__).parent
    monitor = (scripts / "stock_panel_storage.html").read_bytes()
    browser_assets = {
        "/": ((scripts / "stock_panel_browser.html").read_bytes(), "text/html; charset=utf-8"),
        "/panel.js": ((scripts / "stock_panel_browser.js").read_bytes(), "text/javascript; charset=utf-8"),
    } if browser else {}
    pending = in_flight = None
    command_results = {}
    wake_queued = False
    lock = Lock()

    def take_key():
        nonlocal pending, in_flight, wake_queued
        with lock:
            wake_queued = False
            in_flight, pending = pending, None
            return in_flight[1] if in_flight is not None else None

    class ViewHandler(BaseHTTPRequestHandler):
        timeout = 2

        def is_local(self):
            return self.headers.get("Host") in {
                f"{host}:{self.server.server_port}" for host in ("127.0.0.1", "localhost")
            }

        def send_body(self, status, body, content_type, etag=None, *, policy=None):
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Cache-Control", "no-store")
            if status != 304:
                self.send_header("Content-Length", str(len(body)))
            if etag is not None:
                self.send_header("ETag", etag)
            if policy is not None:
                self.send_header("Content-Security-Policy", policy)
            self.end_headers()
            try:
                self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError):
                pass

        def send_json(self, status, payload, etag=None):
            body = json.dumps(payload, separators=(",", ":")).encode()
            self.send_body(status, body, "application/json", etag)

        def do_GET(self):
            if not self.is_local():
                self.send_error(404)
                return
            if self.path == "/v1/panel":
                with lock:
                    snapshot = state.copy()
                self.send_json(200, snapshot)
            elif self.path.startswith("/v1/key-result/"):
                command_id = self.path.removeprefix("/v1/key-result/")
                with lock:
                    result = command_results.get(command_id)
                    waiting = any(entry and entry[0] == command_id for entry in (pending, in_flight))
                if result is not None:
                    self.send_json(200, result)
                elif waiting:
                    self.send_json(202, {"commandId": command_id, "outcome": "pending"})
                else:
                    self.send_json(404, {"status": "Command result expired or belongs to another simulator session"})
            elif self.path in ("/v1/storage", "/v1/storage?eeprom=metadata"):
                with lock:
                    snapshot = storage
                if snapshot is None:
                    self.send_json(503, {"status": "Waiting for a simulator storage checkpoint"})
                    return
                metadata_only = self.path.endswith("?eeprom=metadata")
                tag = f'"{instance}-{snapshot["revision"]}-{int(metadata_only)}"'
                if self.headers.get("If-None-Match") == tag:
                    self.send_body(304, b"", "application/json", tag)
                else:
                    if metadata_only and snapshot.get("eeprom"):
                        snapshot = {**snapshot, "eeprom": {
                            key: value for key, value in snapshot["eeprom"].items() if key != "base64"}}
                    self.send_json(200, snapshot, tag)
            elif self.path == "/v1/storage/eeprom-image":
                with lock:
                    snapshot = storage
                image = snapshot.get("eeprom") if snapshot else None
                if image is None:
                    self.send_json(503, {"status": "Waiting for a simulator EEPROM checkpoint"})
                    return
                tag = f'"{image["sha256"]}"'
                if self.headers.get("If-None-Match") == tag:
                    self.send_body(304, b"", "application/octet-stream", tag)
                else:
                    self.send_body(200, b64decode(image["base64"]), "application/octet-stream", tag)
            elif urlsplit(self.path).path in ("/v1/storage/channel-banks", "/v1/storage/channel-slot"):
                path = urlsplit(self.path)
                single_slot = path.path.endswith("/channel-slot")
                if single_slot:
                    try:
                        query = parse_qs(path.query, keep_blank_values=True, max_num_fields=2)
                        bank_raw, = query["bank"]
                        slot_raw, = query["slot"]
                        bank, slot = int(bank_raw), int(slot_raw)
                        if not 1 <= bank <= BANK_COUNT or not 1 <= slot <= SLOT_COUNT:
                            raise ValueError("invalid channel location")
                    except (KeyError, ValueError):
                        self.send_json(400, {"status": f"Supply bank 1–{BANK_COUNT} and slot 1–{SLOT_COUNT}"})
                        return
                with lock:
                    snapshot = storage
                image = snapshot.get("eeprom") if snapshot else None
                if image is None:
                    self.send_json(503, {"status": "Waiting for a simulator EEPROM checkpoint"})
                    return
                raw = b64decode(image["base64"])
                record = read_channel_slot(raw, bank, slot) if single_slot else {"banks": list_channel_banks(raw)}
                self.send_json(200, {"revision": snapshot["revision"], "imageSHA256": image["sha256"], **record})
            elif urlsplit(self.path).path == "/v1/storage/eeprom":
                try:
                    query = parse_qs(urlsplit(self.path).query, keep_blank_values=True, max_num_fields=2)
                    offset_raw, = query["offset"]
                    length_raw, = query["length"]
                    offset, length = int(offset_raw), int(length_raw)
                    if not 0 <= offset < 65536 or not 1 <= length <= 4096:
                        raise ValueError("range exceeds block limits")
                except (KeyError, ValueError):
                    self.send_json(400, {"status": "Supply a byte offset and a length of 1 to 4096"})
                    return
                with lock:
                    snapshot = storage
                image = snapshot.get("eeprom") if snapshot else None
                if image is None or offset + length > image["bytes"]:
                    self.send_json(416, {"status": "Range is outside the active simulated EEPROM"})
                    return
                raw = b64decode(image["base64"])[offset:offset + length]
                self.send_json(200, {"revision": snapshot["revision"], "offset": offset, "bytes": length,
                    "hex": raw.hex(), "imageSHA256": image["sha256"]})
            elif self.path == "/storage":
                self.send_body(200, monitor, "text/html; charset=utf-8")
            elif self.path in browser_assets:
                body, content_type = browser_assets[self.path]
                self.send_body(200, body, content_type,
                    policy="default-src 'self'; img-src data:; style-src 'unsafe-inline'; frame-ancestors 'none'")
            else:
                self.send_error(404)

        def do_POST(self):
            nonlocal pending, wake_queued
            origins = self.headers.get_all("Origin", [])
            allowed_origin = not origins or (browser and origins == [f"http://{self.headers.get('Host')}"])
            if (not self.is_local() or self.path != "/v1/key" or not allowed_origin
                    or self.headers.get("Content-Type") != "application/json"
                    or self.headers.get("Transfer-Encoding") is not None):
                self.send_error(403)
                return
            try:
                length = int(self.headers.get("Content-Length", "0"))
                if not 1 <= length <= 128:
                    raise ValueError("bad keypad request size")
                request = json.loads(self.rfile.read(length))
                key, revision = request["key"], request["revision"]
                requested_instance = request.get("instance")
                if (type(key) is not str or type(revision) is not int
                        or requested_instance is not None and type(requested_instance) is not str):
                    raise ValueError("bad keypad request fields")
            except (ValueError, TypeError, KeyError, TimeoutError):
                self.send_json(400, {"status": "Invalid keypad request"})
                return
            with lock:
                allowed = (key in state["keys"]
                           or key.startswith("raw-") and key[4:] in state.get("rawKeys", ())
                           or key == "inspect-gatt" and state.get("canInspectGatt") is True
                           or key == "advance" and state.get("canAdvanceClock") is True
                           or key == "connect-peer" and state.get("canConnectVirtualPeer") is True
                           or key in RF_COMMANDS and state.get("virtualRF") is not None)
                if state["busy"] or pending is not None:
                    result = 409, {"status": "The simulator is busy"}
                elif revision != state["revision"] or requested_instance not in (None, instance):
                    result = 409, {"status": "The simulator screen or session changed"}
                elif not allowed:
                    result = 409, {"status": "The requested control is unavailable"}
                else:
                    command_id = f"{instance}-{revision}"
                    pending = (command_id, key)
                    state.update(busy=True, status=f"Pressing {key.upper()}…")
                    if not wake_queued:
                        sender.sendall(b"\x01")
                        wake_queued = True
                    result = 202, {"status": state["status"], "commandId": command_id}
            self.send_json(*result)

        def log_message(self, format, *args):
            pass

    def publish(event):
        nonlocal storage, pending, in_flight
        with lock:
            if event["type"] == "panel":
                fields = event["state"]
                storage = fields.get("storage")
                state.update(png=event["png"], phase=fields["phase"],
                    guestMilliseconds=fields["guestMilliseconds"], keys=fields["keys"],
                    rawKeys=fields.get("rawKeys", []),
                    canInspectGatt=fields.get("canInspectGatt", False),
                    canAdvanceClock=fields.get("canAdvanceClock", False),
                    canConnectVirtualPeer=fields.get("canConnectVirtualPeer", False),
                    virtualLEPeerConnected=fields.get("virtualLEPeerConnected", False),
                    displayCatchingUp=fields.get("displayCatchingUp", False),
                    menuSelection=fields.get("menuSelection"),
                    adcRequestHistory=fields.get("adcRequestHistory"),
                    virtualRF=fields.get("virtualRF"), firmwareRF=fields.get("firmwareRF"),
                    services=(fields.get("firmwareGatt") or {}).get("services", []),
                    revision=state["revision"] + 1, busy=False, status="Connected to local simulator")
            elif event["type"] == "rejected":
                state.update(status=event["message"], busy=False, revision=state["revision"] + 1)
            elif event["type"] == "error":
                state.update(status=event["message"], phase="fault", keys=[], canInspectGatt=False,
                             rawKeys=[], virtualRF=None, firmwareRF=None, displayCatchingUp=False,
                             canAdvanceClock=False, canConnectVirtualPeer=False,
                             busy=False, revision=state["revision"] + 1)
            else:
                state.update(status=event["message"], busy=True)
            if event["type"] in ("panel", "rejected", "error"):
                command = in_flight or pending
                if command is not None:
                    command_id, key = command
                    outcome = {"panel": "completed", "rejected": "rejected", "error": "fault"}[event["type"]]
                    if in_flight is None and outcome != "fault":
                        outcome = "superseded"
                    command_results[command_id] = {"commandId": command_id, "key": key, "outcome": outcome,
                                                   "panel": state.copy()}
                    if len(command_results) > 8:
                        command_results.pop(next(iter(command_results)))
                    in_flight = pending = None
        if event["type"] == "panel" and "storage" in fields:
            event = {**event, "state": {key: value for key, value in fields.items() if key != "storage"}}
        emit(event)

    sender, wake = socketpair()
    with sender, wake, HTTPServer(("127.0.0.1", port), ViewHandler) as server:
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield publish, _PanelInput(source, wake, take_key), server.server_port
        finally:
            server.shutdown()
            thread.join()

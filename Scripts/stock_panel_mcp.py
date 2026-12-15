"""Local MCP tools for the v147 simulator panel and storage monitor."""

import argparse
from asyncio import to_thread
from http.client import HTTPConnection, HTTPException
import json
from struct import pack
from time import monotonic, sleep
from typing import Annotated, Any, Literal

from mcp.server.fastmcp import FastMCP
from mcp.types import CallToolResult, ImageContent, TextContent, ToolAnnotations
from pydantic import Field

from stock_panel_channels import BANK_COUNT, SLOT_COUNT, SLOT_WORDS
from stock_panel_rf import RF_COMMANDS
from vm_assisted_hle import PersistentInput


Store = Literal["vmPS", "csrPS"]
Word = Annotated[int, Field(strict=True, ge=0, le=65535)]
Bank = Annotated[int, Field(strict=True, ge=1, le=BANK_COUNT)]
Slot = Annotated[int, Field(strict=True, ge=1, le=SLOT_COUNT)]
ScreenID = Annotated[str, Field(pattern=r"^[a-f0-9]{16}-[0-9]{1,16}$")]
WaitSeconds = Annotated[int, Field(strict=True, ge=0, le=30)]
READ_ONLY = ToolAnnotations(readOnlyHint=True, destructiveHint=False, openWorldHint=False)
SIM_INPUT = ToolAnnotations(readOnlyHint=False, destructiveHint=False, idempotentHint=False, openWorldHint=False)


def make_server(port):
    server = FastMCP("UV-Pro Simulator",
        instructions="Controls the active offline v147 simulator and reads its storage. "
                     "Read radio_status or read_radio_display, then use a listed control. "
                     "Fixture tools produce drafts for offline use.")

    def request(path, *, keypad=None):
        conn = HTTPConnection("127.0.0.1", port, timeout=3)
        try:
            if keypad is None:
                conn.request("GET", path)
            else:
                conn.request("POST", path, json.dumps(keypad).encode(), {"Content-Type": "application/json"})
            response = conn.getresponse()
            body = response.read((1 << 20) + 1)
            if len(body) > (1 << 20):
                raise ValueError("Simulator reply exceeds the response budget.")
            report = json.loads(body)
            if response.status not in (200, 202):
                raise ValueError(report.get("status", f"Simulator returned HTTP {response.status}."))
            return report
        except (HTTPException, OSError) as error:
            message = f"Cannot reach the local simulator on port {port}."
            if keypad is not None:
                message += " Button delivery is unknown. Read the display before pressing again."
            raise ValueError(message) from error
        finally:
            conn.close()

    def storage():
        return request("/v1/storage?eeprom=metadata")

    def panel_status(panel):
        status = {key: value for key, value in panel.items() if key != "png"}
        status["screenId"] = f"{panel['instance']}-{panel['revision']}"
        status["availableActions"] = list(panel.get("keys", ()))
        for action, capability in (("advance", "canAdvanceClock"), ("inspect-gatt", "canInspectGatt"),
                                   ("connect-peer", "canConnectVirtualPeer")):
            if panel.get(capability):
                status["availableActions"].append(action)
        if panel.get("virtualRF") is not None:
            status["availableActions"].extend(RF_COMMANDS)
        return status

    def display_result(report, *, command=False):
        panel = report.get("panel") if command else report
        details = {k: v for k, v in report.items() if k != "panel"} if command else {}
        content = []
        if panel is not None:
            details["panel"] = panel_status(panel)
            if panel.get("png"):
                content.append(ImageContent(type="image", data=panel["png"], mimeType="image/png"))
        content.insert(0, TextContent(type="text", text=json.dumps(details)))
        return CallToolResult(content=content, structuredContent=details)

    def command_result(command_id):
        return request(f"/v1/key-result/{command_id}")

    def submit(key, expected_screen, wait_seconds):
        panel = request("/v1/panel")
        if panel["busy"]:
            raise ValueError("The simulator is busy. Read the display when it is ready.")
        if expected_screen is not None and panel_status(panel)["screenId"] != expected_screen:
            raise ValueError("The simulator screen or session changed. Read the display before pressing.")
        accepted = request("/v1/key", keypad={"key": key, "revision": panel["revision"], "instance": panel["instance"]})
        command_id = accepted["commandId"]
        deadline = monotonic() + wait_seconds
        while monotonic() < deadline:
            try:
                report = command_result(command_id)
            except ValueError as error:
                return display_result({"commandId": command_id, "key": key, "outcome": "unknown",
                                       "status": str(error)}, command=True)
            if report["outcome"] != "pending":
                return display_result(report, command=True)
            sleep(min(0.05, max(0, deadline - monotonic())))
        return display_result({"commandId": command_id, "key": key, "outcome": "pending"}, command=True)

    @server.tool(annotations=READ_ONLY)
    def radio_status() -> dict[str, Any]:
        """List the current screen ID, mapped physical buttons (rawKeys), and available simulator actions."""
        return panel_status(request("/v1/panel"))

    @server.tool(annotations=READ_ONLY)
    def read_radio_display() -> CallToolResult:
        """Read the latest firmware-drawn LCD as a PNG with the current screen ID and controls."""
        return display_result(request("/v1/panel"))

    @server.tool(annotations=SIM_INPUT)
    async def press_radio_button(button: Annotated[str, Field(min_length=1, max_length=16)],
                                 expected_screen: ScreenID | None = None, wait_seconds: WaitSeconds = 10
                                 ) -> CallToolResult:
        """Tap one physical radio button. Use rawKeys from radio_status, or a digit, OK, * or #.
        To guard against a changed screen, pass the last screenId as expected_screen.
        If pending, use radio_command_result with the returned commandId."""
        button = button.lower().strip()
        button = {"ok": "menu", "*": "star", "#": "hash"}.get(button, button)
        if len(button) == 1 and button in "0123456789":
            button = f"digit{button}"
        return await to_thread(submit, f"raw-{button}", expected_screen, wait_seconds)

    @server.tool(annotations=SIM_INPUT)
    async def run_radio_action(action: Annotated[str, Field(min_length=1, max_length=24)],
                               expected_screen: ScreenID | None = None, wait_seconds: WaitSeconds = 10
                               ) -> CallToolResult:
        """Run one action from availableActions, such as select, advance, inspect-gatt, or a virtual RF command.
        To guard against a changed screen, pass the last screenId as expected_screen.
        If pending, use radio_command_result with the returned commandId."""
        if action.startswith("raw-"):
            raise ValueError("Use press_radio_button for physical controls.")
        return await to_thread(submit, action, expected_screen, wait_seconds)

    @server.tool(annotations=READ_ONLY)
    def radio_command_result(command_id: ScreenID) -> CallToolResult:
        """Read the outcome and LCD checkpoint for a recent MCP input by command ID."""
        return display_result(command_result(command_id), command=True)

    @server.tool(annotations=READ_ONLY)
    def storage_summary() -> dict[str, Any]:
        """Read storage revision, EEPROM size and hashes, and persistent record counts."""
        report = storage()
        return {"revision": report["revision"], "scope": report["scope"], "eeprom": report["eeprom"],
            "records": {store: {"count": len(report[store]["records"]),
                "fixtureComplete": report[store]["fixtureComplete"]} for store in ("vmPS", "csrPS")}}

    @server.tool(annotations=READ_ONLY)
    def list_ps_records(store: Store = "vmPS", start_key: Word = 0,
                        limit: Annotated[int, Field(strict=True, ge=1, le=100)] = 32) -> dict[str, Any]:
        """List simulated persistent record keys and sizes. Use read_ps_record for values."""
        report = storage()
        rows = [row for row in report[store]["records"] if row["key"] >= start_key]
        return {"revision": report["revision"], "store": store, "fixtureComplete": report[store]["fixtureComplete"],
            "records": [{**{key: value for key, value in row.items() if key != "words"},
                         "wordCount": len(row["words"])} for row in rows[:limit]],
            "nextStartKey": rows[limit]["key"] if len(rows) > limit else None}

    @server.tool(annotations=READ_ONLY)
    def read_ps_record(key: Word, store: Store = "vmPS", offset: Word = 0,
                       limit: Annotated[int, Field(strict=True, ge=1, le=512)] = 128) -> dict[str, Any]:
        """Read an exact persistent record, with offsets and limits in 16-bit words."""
        report = storage()
        row = next((row for row in report[store]["records"] if row["key"] == key), None)
        if row is None:
            return {"revision": report["revision"], "store": store, "key": key, "available": False,
                    "fixtureComplete": report[store]["fixtureComplete"]}
        if offset > len(row["words"]):
            raise ValueError("Word offset is outside the record.")
        return {**row, "store": store, "revision": report["revision"], "available": True,
            "offset": offset, "totalWords": len(row["words"]), "words": row["words"][offset:offset + limit]}

    @server.tool(annotations=READ_ONLY)
    def read_eeprom(offset: Word, length: Annotated[int, Field(strict=True, ge=1, le=4096)] = 256) -> dict[str, Any]:
        """Read a byte range from the simulated EEPROM as hexadecimal."""
        return request(f"/v1/storage/eeprom?offset={offset}&length={length}")

    @server.tool(annotations=READ_ONLY)
    def list_channel_banks() -> dict[str, Any]:
        """List how the six ordinary v147 channel banks map to the EEPROM directory."""
        return request("/v1/storage/channel-banks")

    @server.tool(annotations=READ_ONLY)
    def read_channel_slot(bank: Bank, slot: Slot) -> dict[str, Any]:
        """Read a v147 channel slot as raw words and physical EEPROM spans. Bank and slot start at 1."""
        return request(f"/v1/storage/channel-slot?bank={bank}&slot={slot}")

    @server.tool(annotations=READ_ONLY)
    def prepare_channel_slot_patch(
        bank: Bank, slot: Slot, words: Annotated[list[Word], Field(min_length=SLOT_WORDS, max_length=SLOT_WORDS)]
    ) -> dict[str, Any]:
        """Prepare a byte patch for an offline EEPROM image. Match the image SHA-256 and old bytes before applying."""
        report = read_channel_slot(bank, slot)
        if report["status"] != "available":
            raise ValueError(f"Channel bank {bank}: {report['status']}")
        replacement = pack(f">{SLOT_WORDS}H", *words)
        patches = []
        start = 0
        for segment in report["segments"]:
            end = start + segment["length"]
            after = replacement[start:end].hex()
            if after != segment["hex"]:
                patches.append({"offset": segment["offset"], "beforeHex": segment["hex"], "afterHex": after})
            start = end
        return {"scope": "offline-draft", "bank": bank, "slot": slot, "revision": report["revision"],
                "imageSHA256": report["imageSHA256"], "patches": patches}

    @server.tool(annotations=READ_ONLY)
    def storage_activity(writes_only: bool = False,
                         store: Literal["all", "eeprom", "vm-ps", "csr-ps"] = "all",
                         limit: Annotated[int, Field(strict=True, ge=1, le=64)] = 32) -> dict[str, Any]:
        """Read recent firmware storage activity in chronological order."""
        report = storage()
        events = report["recentWrites" if writes_only else "recentAccesses"]
        if store != "all":
            events = [event for event in events if event["store"] == store]
        return {"revision": report["revision"], "events": events[-limit:]}

    @server.tool(annotations=READ_ONLY)
    def prepare_vm_ps_fixture(updates: Annotated[dict[str, Annotated[list[Word], Field(max_length=4096)]],
                                                Field(max_length=512)]) -> dict[str, Any]:
        """Validate and return a draft VM PS fixture. Load it on a later simulator boot."""
        report = storage()["vmPS"]
        records = {str(row["key"]): row["words"] for row in report["records"]}
        records.update(updates)
        fixture = {"kind": "UVPRO_OFFLINE_PERSISTENT_INPUT", "schema": 1,
            "complete": report["fixtureComplete"], "records": records,
            "provenance": {"kind": "synthetic-fixture", "label": "MCP simulator storage draft"}}
        PersistentInput(json.dumps(fixture).encode())
        return {"fixture": fixture, "launchEnvironmentVariable": "UVPRO_PANEL_VM_PS"}

    return server


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=8770, help="local simulator HTTP port")
    args = parser.parse_args()
    if not 1024 <= args.port <= 65535:
        parser.error("port must be in 1024..65535")
    make_server(args.port).run(transport="stdio")


if __name__ == "__main__":
    main()

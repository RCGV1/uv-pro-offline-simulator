"""Exercise the release's MCP subprocess and the same HTTP bridge as the app."""
from contextlib import ExitStack
from pathlib import Path
from threading import Thread
import argparse
import asyncio
import base64
import os
import sys
import unittest

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from stock_panel_local_view import local_panel_view


ROOT = Path(__file__).resolve().parents[2]
MCP = ROOT / "Scripts/stock_panel_mcp.py"
PNG = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+jS3sAAAAASUVORK5CYII="


async def check(port, *, live=False, capture_menu=None):
    spawn = StdioServerParameters(command=sys.executable, args=[str(MCP), "--port", str(port)])
    async with asyncio.timeout(50), stdio_client(spawn) as (read, write), ClientSession(read, write) as client:
        await client.initialize()
        tools = {tool.name for tool in (await client.list_tools()).tools}
        assert {"radio_status", "read_radio_display", "press_radio_button", "radio_command_result",
                "run_radio_action", "storage_summary", "list_channel_banks", "read_eeprom"} <= tools

        async def call(name, **args):
            result = await client.call_tool(name, args)
            assert not result.isError, str(result)
            return result

        status = (await call("radio_status")).structuredContent
        assert status["phase"] == "home", str(status)
        assert any(item.type == "image" for item in (await call("read_radio_display")).content)
        if live:
            summary = await call("storage_summary")
            assert summary.structuredContent
            assert (await call("list_channel_banks")).structuredContent["banks"]
            assert (await call("read_eeprom", offset=0, length=16)).structuredContent["bytes"] == 16
        for button, target in [("ok", "menu"), ("back", "home")]:
            reply = await call("press_radio_button", button=button, expected_screen=status["screenId"],
                               wait_seconds=20)
            result = reply.structuredContent
            assert result["outcome"] == "completed", result["outcome"]
            assert result["panel"]["phase"] == target, result["panel"]["phase"]
            status = result["panel"]
            if target == "menu" and capture_menu is not None:
                image = next(item for item in reply.content if item.type == "image")
                capture_menu.write_bytes(base64.b64decode(image.data, validate=True))


class MCPTests(unittest.TestCase):
    def test_stdio_round_trip(self):
        with ExitStack() as stack:
            read_fd, write_fd = os.pipe()
            reader = stack.enter_context(os.fdopen(read_fd, "rb"))
            writer = stack.enter_context(os.fdopen(write_fd, "wb"))
            publish, source, port = stack.enter_context(local_panel_view(0, lambda _: None, reader))

            def panel(phase):
                publish({"type": "panel", "png": PNG, "state": {
                    "phase": phase, "keys": [], "rawKeys": ["menu", "back"], "guestMilliseconds": 0}})

            def accept_commands():
                for command, phase in [(b"raw-menu\n", "menu"), (b"raw-back\n", "home")]:
                    if source.readline(50) != command:
                        return
                    panel(phase)

            panel("home")
            thread = Thread(target=accept_commands, daemon=True)
            thread.start()
            try:
                asyncio.run(check(port))
            finally:
                writer.close()
                thread.join(timeout=2)
            self.assertFalse(thread.is_alive())


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--live-port", required=True, type=int)
    parser.add_argument("--capture-menu", type=Path)
    args = parser.parse_args()
    asyncio.run(check(args.live_port, live=True, capture_menu=args.capture_menu))
    print("Live v147 MCP LCD, menu, return, channel list and EEPROM checks passed.")

# UV-Pro Offline Simulator

[**Sponsor on GitHub ♥**](https://github.com/sponsors/RCGV1) · [Download for macOS](https://github.com/RCGV1/uv-pro-offline-simulator/releases/latest) · [MCP setup](#connect-an-mcp-client) · [GPL-3.0](LICENSE)

A macOS companion for running stock BTECH UV-Pro v147 firmware on an emulated handset. The display comes from the stock VM and display MCU. Use the enlarged LCD and hardware-inspired keypad, or drive the same session from an MCP client.

![UV-Pro Offline Simulator showing the stock v147 home screen, handset controls and automation sidebar](docs/images/handset-home.png)

<details>
<summary>Firmware menu frame returned by MCP</summary>

![Stock v147 menu as returned by the MCP display tool](docs/images/firmware-menu.png)

</details>

## Quick start

1. Download and extract the macOS ZIP from [GitHub Releases](https://github.com/RCGV1/uv-pro-offline-simulator/releases/latest). Keep the app and its companion files in the same folder.
2. Install [uv](https://docs.astral.sh/uv/getting-started/installation/). In the extracted folder, run:

   ```sh
   bash Scripts/setup.sh --download-stock
   ```

   If you have the pinned stock image already, use `bash Scripts/setup.sh /path/to/stock-v147.bin`. Setup downloads hash-pinned controller reference inputs. The stock-download option also fetches the original patch and base from the vendor's public service and verifies the assembled v147 image. These inputs are cached under `.local/` and stay separate from the simulator source.

3. Open **UV-Pro Offline Simulator.app**. The release is ad-hoc signed. If macOS requires approval on first launch, use the system's per-app approval in Privacy & Security for this bundle. Once the firmware LCD reaches home, use **OK** to open the menu and the red Return key to leave it.

The release targets Apple silicon Macs running macOS 14 or later. From source, install Xcode 16 or later, clone the repository, then run the same setup command to build the app. Subsequent sessions use the local cache.

The handset follows the physical three-row keypad, including the `*`, `0`, and `#` column. The top knob controls simulated power. P1/P2, long-press behavior, volume, and live audio playback are outside the current fidelity. RF and the virtual BLE peer are confined to the emulator. Hardware firmware installation and physical Bluetooth pairing are outside this application's scope.

Cold boot takes tens of seconds on a Mac. Menu input can also take several seconds while the controller and display MCU execute through a completed firmware frame.

## Connect an MCP client

1. Launch the simulator and wait for the stock LCD.
2. Select **Copy MCP config** in the Automation panel. Add the copied `mcpServers.uvpro` entry to your MCP client's JSON configuration and reload it. The simulator uses `127.0.0.1:8770` when available and picks a free local port if it is taken. Copy the configuration again if the port changes after a restart.
3. Call `radio_status`, then `read_radio_display` to see the firmware frame. Use `press_radio_button` with `button: "ok"` and the current `screenId` as `expected_screen`. If a command is pending, call `radio_command_result` with its command ID.

For Codex, register the same command and port shown in the app:

```sh
codex mcp add uvpro -- "/absolute/path/to/simulator/.local/analysis-venv/bin/python" \
  "/absolute/path/to/simulator/Scripts/stock_panel_mcp.py" --port 8770
```

| Task | MCP tools |
| --- | --- |
| Read the screen and available inputs | `radio_status`, `read_radio_display` |
| Drive the panel and virtual peripherals | `press_radio_button`, `run_radio_action`, `radio_command_result` |
| Inspect settings and channels | `storage_summary`, `list_ps_records`, `read_ps_record`, `list_channel_banks`, `read_channel_slot` |
| Inspect simulated EEPROM and writes | `read_eeprom`, `storage_activity` |
| Prepare offline storage fixtures | `prepare_vm_ps_fixture`, `prepare_channel_slot_patch` |

**Open storage monitor** opens a local read-only view with storage snapshots, byte ranges, channel banks and activity. The MCP process runs over stdio and connects to the simulator over loopback. Local processes with access to the loopback endpoint can operate that session. To start with a fixed port or with the HTTP bridge disabled, launch the executable directly:

```sh
UVPRO_FIELDHT_PORT=8871 "./UV-Pro Offline Simulator.app/Contents/MacOS/uvpro-workbench"
UVPRO_FIELDHT_PORT= "./UV-Pro Offline Simulator.app/Contents/MacOS/uvpro-workbench"
```

## Build and test

```sh
bash Scripts/install-dependencies.sh
bash Scripts/test.sh
```

The test suite checks Swift worker lifecycle and frame decoding, the local HTTP bridge, and real MCP stdio round trips against a test panel. For a stock-firmware smoke test, run setup, open the simulator to the home screen, and run the following with its current port:

```sh
PYTHONPATH=Scripts:Tests/AnalysisToolsTests .local/analysis-venv/bin/python \
  Tests/AnalysisToolsTests/test_mcp_stdio.py --live-port 8770
```

Tag a tested commit with `vMAJOR.MINOR.PATCH` to build and publish a ZIP, matching source, and a SHA-256 checksum through GitHub Actions.

## License

Simulator code is licensed under the [GNU General Public License v3.0 only](LICENSE). Vendor firmware and controller reference material retain their original ownership and terms. BTECH and UV-Pro identify the supported hardware. This is an independent project. See the [BTECH UV-Pro manual](https://baofengtech.com/wp-content/uploads/2024/08/BTECHpackaging_UVPRO_Manual_Rev3.pdf) for physical controls.

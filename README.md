# UV-Pro Offline Simulator

[**Sponsor on GitHub ♥**](https://github.com/sponsors/RCGV1) · [Download for macOS](https://github.com/RCGV1/uv-pro-offline-simulator/releases/latest) · [Linux setup](#linux-browser-setup) · [MCP setup](#connect-an-mcp-client) · [GPL-3.0](LICENSE)

An offline simulator for running stock BTECH UV-Pro v147 firmware on an emulated handset. The display comes from the stock VM and display MCU. Use the enlarged LCD and hardware-inspired keypad, or drive the same session from an MCP client.

![UV-Pro Offline Simulator showing the stock v147 home screen, handset controls and automation sidebar](docs/images/handset-home.png)

<details>
<summary>Firmware menu frame returned by MCP</summary>

![Stock v147 menu as returned by the MCP display tool](docs/images/firmware-menu.png)

</details>

## macOS quick start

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

## Linux browser setup

From a source checkout, install [uv](https://docs.astral.sh/uv/getting-started/installation/),
Bash, curl, and a C compiler with its standard development headers (for example
`build-essential` on Ubuntu). Setup uses uv to manage Python 3.12 and uses
the same hash-pinned v147 and controller reference inputs as the macOS app.

```sh
bash Scripts/setup.sh --download-stock
bash Scripts/run-browser.sh
```

Pass the path to the pinned stock image to `Scripts/setup.sh` if you already have it.
Keep the launcher running and open the URL printed in the terminal. The handset,
read-only storage monitor, and MCP client all share that session over loopback.
Use Ctrl+C to power off the simulated handset. Run the launcher again to cold boot.
Set `UVPRO_FIELDHT_PORT=8871` before launching to use a fixed port.

## Connect an MCP client

1. Launch the simulator and wait for the stock LCD.
2. In the macOS app, select **Copy MCP config** in the Automation panel. In the Linux browser, use the port shown under **Automation** with the Python command below. The simulator uses `127.0.0.1:8770` when available and picks a free local port if it is taken. Update your client configuration if the port changes after a restart.
3. Call `radio_status`, then `read_radio_display` to see the firmware frame. Use `press_radio_button` with `button: "ok"` and the current `screenId` as `expected_screen`. If a command is pending, call `radio_command_result` with its command ID.

For Codex, register the same command and the port shown in the app or browser.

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

**Open storage monitor** opens a local read-only view with storage snapshots, byte ranges, channel banks and activity. The MCP process runs over stdio and connects to the simulator over loopback. Local processes with access to the loopback endpoint can operate that session. On macOS, launch the executable directly to choose a fixed port or disable the HTTP bridge.

```sh
UVPRO_FIELDHT_PORT=8871 "./UV-Pro Offline Simulator.app/Contents/MacOS/uvpro-workbench"
UVPRO_FIELDHT_PORT= "./UV-Pro Offline Simulator.app/Contents/MacOS/uvpro-workbench"
```

## Build and test

```sh
bash Scripts/install-dependencies.sh
bash Scripts/test.sh
```

The test suite checks the local HTTP bridge and real MCP stdio round trips against a test panel. On macOS it also checks Swift worker lifecycle and frame decoding. For a stock-firmware smoke test, run setup, open the simulator to the home screen, and run the following with its current port.

```sh
PYTHONPATH=Scripts:Tests/AnalysisToolsTests .local/analysis-venv/bin/python \
  Tests/AnalysisToolsTests/test_mcp_stdio.py --live-port 8770
```

To launch and check a fresh browser session after setup, run the Linux CI smoke
test locally.

```sh
PYTHONPATH=Scripts:Tests/AnalysisToolsTests .local/analysis-venv/bin/python \
  Tests/AnalysisToolsTests/smoke_stock_browser.py
```

Tag a tested commit with `vMAJOR.MINOR.PATCH` to run the macOS and Ubuntu checks and publish a macOS ZIP, matching source, and a SHA-256 checksum through GitHub Actions. Linux can run from the release's source archive.

For performance comparisons, run the stock boot and physical key benchmark after setup. Timings go to stderr. The JSONL trace contains firmware checkpoints, contact events, instruction counts, and LCD hashes. Compare the traces with `cmp` before comparing speeds.

```sh
PYTHONPATH=Scripts:Tests/AnalysisToolsTests .local/analysis-venv/bin/python \
  Tests/AnalysisToolsTests/benchmark_panel_controls.py > .local/panel-trace.jsonl
```

### Optional Rust XAP engine

The panel defaults to `UVPRO_XAP=auto`. It uses the local Rust library when
available and falls back to Python if the library is missing, older than the
Rust source, or incompatible. For a macOS or Linux build, use a Rust compiler
with edition 2021 support (Rust 1.65 or later). The library uses only the Rust
standard library. Rebuild it after editing `Scripts/xap_core.rs`.

```sh
bash Scripts/build-xap.sh
bash Scripts/test.sh
UVPRO_XAP=rust bash Scripts/run-browser.sh
```

The Rust engine executes batches of instructions from the frozen guest program
and shares word memory and initialization markers with Python. Python supplies
a map of live heap allocations, excludes quarantined blocks and handles assisted
services, device windows and any instruction the Rust engine declines. Both
engines use the same stock firmware and MCU. Set `UVPRO_XAP=python` to force the
reference engine or `UVPRO_XAP=rust` to require a current build. Engine selection
happens before execution and never retries a failed firmware run.

To compare two keypad cycles, use `--verify-stock` to check the running XAP
program and constant data against the pinned VM image, hash the display MCU's
live flash, and compare each returned PNG to the live LCD. The trace includes
UART hashes in both directions, pixel writes, exception and cycle counts, and
the number of assisted service returns. `--vm-state` adds registers, stack,
recent instructions and memory hashes. Add `--controller-state` to include the
native controller's registers, a hash of its recorded instruction addresses,
the display MCU's recent program counters and both processors' RAM hashes.
Wall time and Rust instruction counts go to stderr so they do not affect the
comparison.

```sh
for engine in python rust; do
    UVPRO_XAP="$engine" PYTHONPATH=Scripts:Tests/AnalysisToolsTests \
        .local/analysis-venv/bin/python Tests/AnalysisToolsTests/benchmark_panel_controls.py \
        --vm-state --controller-state --verify-stock > ".local/panel-$engine.jsonl" || exit 1
done
cmp .local/panel-python.jsonl .local/panel-rust.jsonl
```

The native MCU helper batches GPIO writes and sends the panel one byte per
rising write strobe. Reads and pin configuration changes drain pending writes.
Older builds of the helper replay the same writes individually. Run setup
again with your local stock image after updating `Scripts/mcu_quiet_gate.c` to
rebuild the helper.

For a slower reference run, set `UVPRO_MCU_QUIET_GATE=0` on the Python
command to disable native MCU bookkeeping and GPIO batching. The display
MCU still runs in Unicorn. The simulator uses a captured VM entry state,
assisted SDK calls, simulated peripherals and an abstract guest clock.
These checks establish agreement at the sampled points, not hardware timing.

## License

Simulator code is licensed under the [GNU General Public License v3.0 only](LICENSE). Vendor firmware and controller reference material retain their original ownership and terms. BTECH and UV-Pro identify the supported hardware. This is an independent project. See the [BTECH UV-Pro manual](https://baofengtech.com/wp-content/uploads/2024/08/BTECHpackaging_UVPRO_Manual_Rev3.pdf) for physical controls.

import Darwin
import Foundation
import ImageIO
import UniformTypeIdentifiers
import XCTest
@testable import UVProVirtualWorkbench

final class StockPanelTests: XCTestCase {
    func testLineBufferPreservesSplitUTF8AndCoalescedLines() throws {
        var buffer = StockPanelLines()
        let line = Data("{\"type\":\"status\",\"message\":\"Ready: caf\u{00e9}\"}".utf8)
        XCTAssertTrue(try buffer.append(line.dropLast(3)).isEmpty)
        var rest = Data(line.suffix(3))
        rest.append(Data("\r\n{}\npartial".utf8))
        XCTAssertEqual(try buffer.append(rest), [line, Data("{}".utf8)])
        XCTAssertFalse(buffer.isEmpty)
        XCTAssertEqual(try buffer.append(Data("\n".utf8)), [Data("partial".utf8)])
        XCTAssertTrue(buffer.isEmpty)
        XCTAssertThrowsError(try buffer.append(Data(repeating: 65, count: StockPanelLines.maximumLineBytes + 1)))
    }

    func testParserKeepsRealPNGPixelsAndValidatesStateAndKeys() throws {
        let line = try panel(ms: 123, keys: ["menu", "down"])
        guard case .panel(let image, let state) = try StockPanelEvent(line: Data(line.utf8)) else {
            return XCTFail("Expected a panel")
        }
        XCTAssertEqual(image.width, 2)
        XCTAssertEqual(image.height, 3)
        XCTAssertEqual(state.guestMilliseconds, 123)
        XCTAssertEqual(state.keys, ["menu", "down"])
        XCTAssertEqual(state.acceptedFrames, 17)
        XCTAssertEqual(state.parserErrors, 0)
        XCTAssertNil(state.audioProfile)
        XCTAssertNil(state.dspPeerExchanges)
        XCTAssertNil(state.audioDetails)
        for keys in [["menu", "menu"], ["quit"], ["advance"], ["down\nmenu"], ["MENU"]] {
            XCTAssertThrowsError(try StockPanelEvent(line: Data(panel(ms: 0, keys: keys).utf8)))
        }
        XCTAssertThrowsError(try StockPanelEvent(line: Data(panel(ms: -1, keys: []).utf8)))
        XCTAssertThrowsError(try StockPanelEvent(line: Data("{\"type\":\"panel\",\"png\":\"no\"}".utf8)))
        XCTAssertThrowsError(try StockPanelEvent(line: Data("{\"type\":\"other\"}".utf8)))
    }

    func testDiscoveryScreenDistinguishesLiveAndReadOnlyPhases() throws {
        for (phase, message) in [
            ("bluetooth-boundary", "The controller stopped during discovery. The last firmware screen is read-only."),
            ("bluetooth-settings", "Bluetooth Settings is open in the emulator. No physical devices are connected.")
        ] {
            let line = try panel(ms: 0, keys: [], metadata: ["phase": phase])
            guard case .panel(_, let state) = try StockPanelEvent(line: Data(line.utf8)) else {
                return XCTFail("Expected a firmware panel")
            }
            XCTAssertEqual(state.inputStatus, message)
        }
    }

    func testAudioMetadataIsOptionalAndValidatedIndependently() throws {
        func state(_ metadata: [String: Any]) throws -> StockPanelState {
            let line = try panel(ms: 0, keys: [], metadata: metadata)
            guard case .panel(_, let result) = try StockPanelEvent(line: Data(line.utf8)) else {
                throw StockPanelError.protocolError
            }
            return result
        }
        XCTAssertEqual(try state(["audioProfile": "auto-none", "dspPeerExchanges": 0]).audioDetails,
                       "Audio profile: Auto/None  /  DSP peer exchanges: 0")
        XCTAssertEqual(try state(["audioProfile": "stock-priorities"]).audioDetails, "Audio profile: Stock priorities")
        XCTAssertEqual(try state(["dspPeerExchanges": 4]).audioDetails, "DSP peer exchanges: 4")
        XCTAssertEqual(try state(["nativeGuestEntryReplay": true]).audioDetails,
                       "Measured VM entry replay (assisted controller)")
        XCTAssertNil(try state(["audioProfile": NSNull(), "dspPeerExchanges": NSNull()]).audioDetails)
        XCTAssertThrowsError(try state(["audioProfile": "other"]))
        XCTAssertThrowsError(try state(["nativeGuestEntryReplay": "yes"]))
        for count in [-1, "4", 1.5, true] as [Any] {
            XCTAssertThrowsError(try state(["dspPeerExchanges": count]))
        }
    }

    @MainActor
    func testLauncherUsesAbsoluteLocalWorkerAndForwardsAudioProfile() async throws {
        XCTAssertThrowsError(try StockPanelCommand.launcher(environment: ["UVPRO_LAB_ROOT": "relative"]))
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let worker = root.appendingPathComponent("Scripts/stock_panel_worker.py")
        let python = root.appendingPathComponent(".local/analysis-venv/bin/python")
        for file in [worker, python] {
            try FileManager.default.createDirectory(at: file.deletingLastPathComponent(), withIntermediateDirectories: true)
            try Data().write(to: file)
        }
        let ready = try panel(ms: 0, keys: [], metadata: ["audioProfile": "stock-priorities", "dspPeerExchanges": 4])
        try Data("""
            #!/bin/sh
            [ "$UVPRO_PANEL_AUDIO_PROFILE" = stock-priorities ] || exit 10
            [ "$2" = "$UVPRO_LAB_ROOT/Scripts/stock_panel_worker.py" ] || exit 11
            [ "$UVPRO_PANEL_RF_PIO" = 1 ] && [ "$UVPRO_PANEL_NATIVE_ENTRY" = 1 ] &&
                [ "$UVPRO_PANEL_BLE_DRIVER" = 1 ] || exit 12
            printf '%s\n' '\(ready)'
            IFS= read -r key
            [ "$key" = quit ]
            """.utf8).write(to: python)
        try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: python.path)
        let command = try StockPanelCommand.launcher(environment: [
            "UVPRO_LAB_ROOT": root.path, "PYTHONPATH": "ambient/path", "UVPRO_PANEL_AUDIO_PROFILE": "stock-priorities",
            "UVPRO_PANEL_NATIVE_ENTRY": "1"
        ])
        XCTAssertEqual(command.executable.path, python.path)
        XCTAssertEqual(command.directory.path, root.path)
        XCTAssertEqual(command.arguments, ["-u", worker.path])
        XCTAssertEqual(command.environment["PYTHONPATH"], "Scripts:Tests/AnalysisToolsTests")
        XCTAssertEqual(command.environment["UVPRO_LAB_ROOT"], root.path)
        XCTAssertEqual(command.environment["UVPRO_PANEL_AUDIO_PROFILE"], "stock-priorities")
        XCTAssertEqual(command.environment["UVPRO_PANEL_NATIVE_ENTRY"], "1")
        XCTAssertEqual(command.terminationGrace, .seconds(15))
        let defaultCommand = try StockPanelCommand.launcher(environment: [
            "UVPRO_LAB_ROOT": root.path
        ])
        XCTAssertNil(defaultCommand.environment["UVPRO_PANEL_AUDIO_PROFILE"])
        XCTAssertEqual(defaultCommand.terminationGrace, .seconds(1))
        let finderCommand = try StockPanelCommand.launcher(environment: [:], bundledRoot: root.path,
                                                           workingDirectory: "/")
        XCTAssertEqual(finderCommand.executable, defaultCommand.executable)
        let swiftRunCommand = try StockPanelCommand.launcher(environment: [:], bundledRoot: nil,
                                                             workingDirectory: root.path)
        XCTAssertEqual(swiftRunCommand.directory, finderCommand.directory)
        XCTAssertThrowsError(try StockPanelCommand.launcher(environment: ["UVPRO_LAB_ROOT": "relative"],
                                                            bundledRoot: root.path))
        XCTAssertEqual(shell("", audioProfile: .autoNone).terminationGrace, .seconds(1))

        let model = StockPanelModel()
        defer { model.stop() }
        model.start(command: command)
        try await until { model.panelState != nil || model.error != nil }
        XCTAssertNil(model.error)
        XCTAssertEqual(model.panelState?.audioProfile, .stockPriorities)
        XCTAssertEqual(model.panelState?.dspPeerExchanges, 4)
        model.stop()
        try await until { !model.running }
    }

    func testMCPConfigurationUsesTheWorkerRootAndPort() throws {
        let root = URL(fileURLWithPath: "/tmp/Radio Simulator")
        let python = root.appendingPathComponent(".local/analysis-venv/bin/python")
        let command = StockPanelCommand(executable: python, arguments: [], directory: root,
                                        environment: ["UVPRO_FIELDHT_PORT": "8871"])
        let bytes = try XCTUnwrap(command.mcpConfiguration).data(using: .utf8)!
        struct Config: Decodable {
            struct Server: Decodable { let command: String; let args: [String] }
            let mcpServers: [String: Server]
        }
        let server = try XCTUnwrap(JSONDecoder().decode(Config.self, from: bytes).mcpServers["uvpro"])
        XCTAssertEqual(server.command, python.path)
        XCTAssertEqual(server.args, [root.appendingPathComponent("Scripts/stock_panel_mcp.py").path, "--port", "8871"])
        XCTAssertNil(StockPanelCommand(executable: python, arguments: [], directory: root,
                                       environment: ["UVPRO_FIELDHT_PORT": ""]).mcpConfiguration)
    }

    @MainActor
    func testLocalPipesDriveAdvertisedKeysRejectionAndCleanQuit() async throws {
        let first = try panel(ms: 1, keys: ["menu", "down"])
        let second = try panel(ms: 2, keys: ["down"])
        let split = first.index(first.startIndex, offsetBy: first.count / 2)
        let marker = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: marker) }
        let model = StockPanelModel()
        defer { model.stop() }
        model.start(command: shell("""
            printf '%s\n' '{"type":"status","message":"Loading"}'
            printf '%s' '\(first[..<split])'
            sleep 0.06
            printf '%s\n' '\(first[split...])'
            IFS= read -r key
            [ "$key" = menu ] || exit 10
            printf '%s\n' '{"type":"rejected","message":"Menu rejected"}'
            IFS= read -r key
            [ "$key" = down ] || exit 11
            printf '%s\n' '\(second)'
            IFS= read -r key
            printf '%s' "$key" > "$1"
            [ "$key" = quit ]
            """, extra: [marker.path]))
        try await until { model.panelState?.guestMilliseconds == 1 || model.error != nil }
        XCTAssertNil(model.error)
        XCTAssertEqual(model.activity, "Paused for input")
        model.press("up")
        XCTAssertNil(model.awaitingKey)
        model.press("menu")
        XCTAssertEqual(model.awaitingKey, "menu")
        model.press("down")
        XCTAssertEqual(model.awaitingKey, "menu")
        try await until { model.status == "Menu rejected" || model.error != nil }
        XCTAssertNil(model.error)
        XCTAssertEqual(model.panelState?.guestMilliseconds, 1)
        XCTAssertTrue(model.acceptsKeys)
        model.press("down")
        try await until { model.panelState?.guestMilliseconds == 2 || model.error != nil }
        XCTAssertNil(model.error)
        XCTAssertEqual(model.panelState?.keys, ["down"])
        var closed = 0
        model.stop { closed += 1 }
        model.stop { closed += 1 }
        try await until { closed == 2 }
        XCTAssertFalse(model.running)
        XCTAssertNil(model.error)
        XCTAssertEqual(try String(contentsOf: marker, encoding: .utf8), "quit")
    }

    @MainActor
    func testGattInspectionWaitsForTheFirmwareWorker() async throws {
        let initial = try panel(ms: 1, keys: ["menu"], metadata: ["canInspectGatt": true])
        let inspected = try panel(ms: 1, keys: ["menu"], metadata: [
            "canInspectGatt": false,
            "firmwareGatt": ["localDatabaseBearer": true, "services": [
                ["uuid": "00001100-d102-11e1-9b23-00025b00a5a5", "startHandle": 15,
                 "endHandle": 22, "characteristics": []]
            ]]
        ])
        let model = StockPanelModel()
        defer { model.stop() }
        model.start(command: shell("""
            printf '%s\\n' '\(initial)'
            read -r cmd && [ "$cmd" = inspect-gatt ] || exit 12
            printf '%s\\n' '\(inspected)'
            read -r cmd && [ "$cmd" = quit ]
            """))
        try await until { model.canInspectGatt || model.error != nil }
        XCTAssertNil(model.error)
        model.inspectFirmwareGatt()
        XCTAssertEqual(model.awaitingKey, "inspect-gatt")
        XCTAssertFalse(model.canInspectGatt)
        try await until { model.panelState?.firmwareGatt != nil || model.error != nil }
        XCTAssertNil(model.error)
        XCTAssertEqual(model.panelState?.firmwareGatt?.services.count, 1)
        XCTAssertEqual(model.panelState?.firmwareGatt?.services.first?.startHandle, 15)
        XCTAssertTrue(model.panelState?.firmwareGatt?.localDatabaseBearer == true)
        XCTAssertNil(model.awaitingKey)
        XCTAssertFalse(model.canInspectGatt)
        model.stop()
        try await until { !model.running }
    }

    @MainActor
    func testVirtualPeerButtonWaitsForTheOfflineWorker() async throws {
        let initial = try panel(ms: 1, keys: ["menu"], metadata: ["canConnectVirtualPeer": true])
        let linked = try panel(ms: 2, keys: ["menu"], metadata: [
            "canConnectVirtualPeer": false, "virtualLEPeerConnected": true
        ])
        let model = StockPanelModel()
        defer { model.stop() }
        model.start(command: shell("""
            printf '%s\n' '\(initial)'
            read -r cmd && [ "$cmd" = connect-peer ] || exit 12
            printf '%s\n' '\(linked)'
            read -r cmd && [ "$cmd" = quit ]
            """))
        try await until { model.canConnectVirtualPeer || model.error != nil }
        XCTAssertNil(model.error)
        model.connectVirtualPeer()
        XCTAssertEqual(model.awaitingKey, "connect-peer")
        XCTAssertFalse(model.canConnectVirtualPeer)
        try await until { model.panelState?.virtualLEPeerConnected == true || model.error != nil }
        XCTAssertNil(model.error)
        XCTAssertNil(model.awaitingKey)
        XCTAssertFalse(model.canConnectVirtualPeer)
        model.stop()
        try await until { !model.running }
    }

    @MainActor
    func testClockRunsOneStepAtATimeAndRevalidatesAQueuedKey() async throws {
        for keepKey in [true, false] {
            let model = StockPanelModel()
            defer { model.stop() }
            let first = try panel(ms: 1, keys: ["back"], metadata: ["canAdvanceClock": true])
            let next = try panel(ms: 2, keys: ["back"], metadata: ["canAdvanceClock": true])
            let last = try panel(ms: 3, keys: keepKey ? ["back"] : [], metadata: ["canAdvanceClock": true])
            let final = try panel(ms: 4, keys: ["menu"], metadata: ["canAdvanceClock": true])
            model.start(command: shell("""
                printf '%s\n' '\(first)'
                read -r cmd && [ "$cmd" = advance ] || exit 8
                printf '%s\n' '\(next)'
                read -r cmd && [ "$cmd" = advance ] || exit 9
                sleep 0.2
                printf '%s\n' '\(last)'
                \(keepKey ? "read -r cmd && [ \"$cmd\" = back ] || exit 10" : ":")
                \(keepKey ? "printf '%s\\n' '\(final)'" : ":")
                read -r cmd && [ "$cmd" = quit ]
                """))
            try await until { model.canToggleClock }
            model.toggleClock()
            try await until { model.panelState?.guestMilliseconds == 2 }
            model.press("back")
            XCTAssertFalse(model.clockRunning)
            XCTAssertFalse(model.acceptsKeys)
            model.press("back")
            try await until { model.panelState?.guestMilliseconds == (keepKey ? 4 : 3) }
            XCTAssertFalse(model.clockInFlight)
            if !keepKey { XCTAssertTrue(model.status.contains("screen changed")) }
            model.stop()
            try await until { !model.running }
            XCTAssertNil(model.error)
        }
    }

    @MainActor
    func testTerminalMessageSurvivesFastExitAndRetry() async throws {
        let model = StockPanelModel()
        defer { model.stop() }
        model.start(command: shell("""
            printf '%s\n' '{"type":"error","message":"Worker rejected its inputs"}'
            exit 42
            """))
        try await until { !model.running }
        XCTAssertEqual(model.error, "Worker rejected its inputs")
        XCTAssertFalse(model.acceptsKeys)
        model.start(command: shell("printf '%s' '{broken'"))
        try await until { !model.running }
        XCTAssertEqual(model.error, StockPanelError.protocolError.localizedDescription)
    }

    @MainActor
    func testCloseEscalatesForAWorkerThatIgnoresQuitAndTerminate() async throws {
        let model = StockPanelModel()
        defer { model.stop() }
        model.start(command: shell("""
            trap '' TERM
            printf '{"type":"status","message":"%s"}\n' "$$"
            while :; do :; done
            """))
        try await until { Int32(model.status) != nil || model.error != nil }
        let pid = try XCTUnwrap(Int32(model.status))
        XCTAssertEqual(kill(pid, 0), 0)
        var closed = false
        model.stop { closed = true }
        try await until { closed }
        XCTAssertEqual(kill(pid, 0), -1)
        XCTAssertEqual(errno, ESRCH)
        XCTAssertFalse(model.running)
    }

    @MainActor
    func testStockVoiceCloseWaitsForSlowSIGTERMUnwind() async throws {
        let marker = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: marker) }
        let model = StockPanelModel()
        defer { model.stop() }
        model.start(command: shell("""
            trap 'sleep 2; printf "%s" unwound > "$1"; exit 0' TERM
            printf '%s\n' '{"type":"status","message":"Ready"}'
            while :; do :; done
            """, extra: [marker.path], audioProfile: .stockPriorities))
        try await until { model.status == "Ready" || model.error != nil }
        XCTAssertNil(model.error)
        var closed = false
        model.stop { closed = true }
        try await until { closed }
        XCTAssertEqual(try String(contentsOf: marker, encoding: .utf8), "unwound")
        XCTAssertFalse(model.running)
        XCTAssertNil(model.error)
    }

    @MainActor
    func testLiveSharedUARTGattAndMenuRoundTrip() async throws {
        var environment = ProcessInfo.processInfo.environment
        guard environment["UVPRO_LIVE_GATT_TEST"] == "1" else {
            throw XCTSkip("Requires the pinned firmware and controller corpus")
        }
        environment["UVPRO_LAB_ROOT"] = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent().path
        environment["UVPRO_PANEL_AUDIO_PROFILE"] = "auto-none"
        environment["UVPRO_PANEL_NATIVE_UART"] = "1"
        let model = StockPanelModel()
        defer { model.stop() }
        model.start(command: try .launcher(environment: environment))
        try await until(timeout: .seconds(600)) { model.canInspectGatt || model.error != nil }
        XCTAssertNil(model.error)
        let homePixels = try XCTUnwrap(model.image?.dataProvider?.data) as Data
        XCTAssertTrue(model.panelState?.nativeUART?.sharedGuestController == true)
        model.inspectFirmwareGatt()
        try await until(timeout: .seconds(240)) { model.panelState?.firmwareGatt != nil || model.error != nil }
        XCTAssertNil(model.error)
        XCTAssertEqual(model.panelState?.firmwareGatt?.services.count, 4)
        XCTAssertTrue(model.panelState?.firmwareGatt?.localDatabaseBearer == true)
        model.press("menu")
        try await until(timeout: .seconds(180)) { model.panelState?.phase == "menu" || model.error != nil }
        XCTAssertNil(model.error)
        model.press("back")
        try await until(timeout: .seconds(180)) { model.panelState?.phase == "home" || model.error != nil }
        XCTAssertNil(model.error)
        XCTAssertEqual(model.panelState?.parserErrors, 0)
        XCTAssertEqual(try XCTUnwrap(model.image?.dataProvider?.data) as Data, homePixels)
        model.stop()
        try await until(timeout: .seconds(25)) { !model.running }
        XCTAssertNil(model.error)
    }

    @MainActor
    func testLiveClockMenuAndBackFromStockColdReset() async throws {
        var environment = ProcessInfo.processInfo.environment
        guard environment["UVPRO_LIVE_PANEL_TEST"] == "1" else {
            throw XCTSkip("Requires the pinned firmware, controller corpus and offline Docker peer")
        }
        environment["UVPRO_LAB_ROOT"] = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent().path
        environment["UVPRO_PANEL_AUDIO_PROFILE"] = "stock-priorities"
        let model = StockPanelModel()
        defer { model.stop() }
        model.start(command: try .launcher(environment: environment))
        try await until(timeout: .seconds(600)) { model.canToggleClock || model.error != nil }
        XCTAssertNil(model.error)
        let home = try XCTUnwrap(model.panelState)
        let homePixels = try XCTUnwrap(model.image?.dataProvider?.data) as Data
        XCTAssertEqual(home.phase, "home")
        XCTAssertEqual(home.dspPeerExchanges, 4)
        model.toggleClock()
        try await until(timeout: .seconds(90)) {
            (model.panelState?.guestMilliseconds ?? 0) >= home.guestMilliseconds + 100 || model.error != nil
        }
        XCTAssertNil(model.error)
        model.toggleClock()
        try await until(timeout: .seconds(90)) { !model.clockInFlight || model.error != nil }
        XCTAssertNil(model.error)
        XCTAssertEqual(model.activity, "Paused for input")
        model.press("menu")
        try await until(timeout: .seconds(180)) { model.panelState?.phase == "menu" || model.error != nil }
        XCTAssertNil(model.error)
        XCTAssertTrue(model.panelState?.keys.contains("back") == true)
        model.press("back")
        try await until(timeout: .seconds(180)) { model.panelState?.phase == "home" || model.error != nil }
        XCTAssertNil(model.error)
        let final = try XCTUnwrap(model.panelState)
        XCTAssertEqual(final.parserErrors, 0)
        XCTAssertEqual(final.dspPeerExchanges, 4)
        XCTAssertGreaterThan(final.acceptedFrames, home.acceptedFrames)
        XCTAssertEqual(try XCTUnwrap(model.image?.dataProvider?.data) as Data, homePixels)
        model.stop()
        try await until(timeout: .seconds(25)) { !model.running }
    }

    @MainActor
    private func until(timeout: Duration = .seconds(6), _ condition: () -> Bool) async throws {
        let clock = ContinuousClock()
        let deadline = clock.now + timeout
        while !condition() {
            guard clock.now < deadline else { throw StockPanelError.pipe("wait for test completion on") }
            try await Task.sleep(for: .milliseconds(10))
        }
    }

    private func shell(_ script: String, extra: [String] = [],
                       audioProfile: StockPanelState.AudioProfile? = nil) -> StockPanelCommand {
        var environment = ProcessInfo.processInfo.environment
        environment["UVPRO_PANEL_AUDIO_PROFILE"] = audioProfile?.rawValue
        return StockPanelCommand(executable: URL(fileURLWithPath: "/bin/sh"),
                          arguments: ["-c", script, "stock-panel-test"] + extra,
                          directory: FileManager.default.temporaryDirectory,
                          environment: environment)
    }

    private func panel(ms: Int, keys: [String], metadata: [String: Any] = [:]) throws -> String {
        let context = try XCTUnwrap(CGContext(data: nil, width: 2, height: 3, bitsPerComponent: 8,
            bytesPerRow: 8, space: CGColorSpaceCreateDeviceRGB(), bitmapInfo: CGImageAlphaInfo.noneSkipLast.rawValue))
        context.setFillColor(red: 0.25, green: 0.5, blue: 0.75, alpha: 1)
        context.fill(CGRect(x: 0, y: 0, width: 2, height: 3))
        let png = NSMutableData()
        let destination = try XCTUnwrap(CGImageDestinationCreateWithData(png, UTType.png.identifier as CFString, 1, nil))
        CGImageDestinationAddImage(destination, try XCTUnwrap(context.makeImage()), nil)
        XCTAssertTrue(CGImageDestinationFinalize(destination))
        let state: [String: Any] = [
            "phase": "idle", "guestMilliseconds": ms, "keys": keys, "acceptedFrames": 17, "parserErrors": 0
        ]
        let line = try JSONSerialization.data(withJSONObject: [
            "type": "panel", "png": (png as Data).base64EncodedString(),
            "state": state.merging(metadata) { _, new in new }
        ], options: [.sortedKeys])
        return String(decoding: line, as: UTF8.self)
    }
}

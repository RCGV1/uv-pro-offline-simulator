import AppKit
import Observation
import SwiftUI

@Observable @MainActor
final class StockPanelModel {
    private(set) var image: CGImage?
    private(set) var panelState: StockPanelState?
    private(set) var status = "Starting the local worker..."
    private(set) var error: String?
    private(set) var awaitingKey: String?
    private(set) var clockRunning = false
    private(set) var clockInFlight = false
    private var queuedKey: String?
    private(set) var running = false
    private(set) var stopping = false
    private(set) var mcpConfiguration: String?
    private(set) var bridgeURL: URL?
    @ObservationIgnored private var worker: StockPanelWorker?
    @ObservationIgnored private var activeCommand: StockPanelCommand?
    @ObservationIgnored private var stopCallbacks: [() -> Void] = []

    var acceptsKeys: Bool { running && !stopping && error == nil && awaitingKey == nil && queuedKey == nil }
    var acceptsKeyPress: Bool { running && !stopping && error == nil && queuedKey == nil }
    var canToggleClock: Bool { acceptsKeys && panelState?.canAdvanceClock == true }
    var canConnectVirtualPeer: Bool {
        acceptsKeys && !clockInFlight && panelState?.canConnectVirtualPeer == true
    }
    var canInspectGatt: Bool {
        acceptsKeys && !clockInFlight && panelState?.canInspectGatt == true
    }

    var activity: String {
        if error != nil { return "Stopped" }
        if stopping { return "Stopping" }
        if !running { return "Offline" }
        if clockRunning { return "Clock running" }
        if clockInFlight { return "Finishing clock step" }
        if awaitingKey != nil { return "Input in flight" }
        if panelState?.keys.isEmpty == false || panelState?.rawKeys?.isEmpty == false { return "Paused for input" }
        return image == nil ? "Starting" : "Running"
    }

    func start() {
        guard worker == nil else { return }
        do {
            try start(command: .launcher(environment: ProcessInfo.processInfo.environment))
        } catch {
            self.error = error.localizedDescription
        }
    }

    func start(command: StockPanelCommand) {
        guard worker == nil else { return }
        activeCommand = command
        mcpConfiguration = nil
        bridgeURL = nil
        status = "Starting the local worker..."
        error = nil
        image = nil
        panelState = nil
        awaitingKey = nil
        do {
            worker = try StockPanelWorker(command: command, onEvent: { [weak self] in self?.receive($0) },
                                          onExit: { [weak self] in self?.ended($0) })
            running = true
        } catch {
            self.error = error.localizedDescription
        }
    }

    func press(_ key: String) {
        guard acceptsKeyPress, panelState?.permits(key) == true, let worker else { return }
        clockRunning = false
        if clockInFlight || awaitingKey != nil {
            queuedKey = key
            status = "Queued \(StockPanelKey(key).title) for the next screen."
            return
        }
        switch worker.send(key) {
        case .sent:
            awaitingKey = key
            status = "Sent \(StockPanelKey(key).title). Waiting for the next panel."
        case .busy:
            status = "The local input pipe is busy. Try again."
        case .closed:
            error = "The stock panel worker is no longer accepting input."
            stop()
        }
    }

    func toggleClock() {
        guard canToggleClock else { return }
        clockRunning.toggle()
        if clockRunning { requestClockStep() }
    }

    func connectVirtualPeer() {
        guard canConnectVirtualPeer, let worker else { return }
        clockRunning = false
        switch worker.connectVirtualPeer() {
        case .sent:
            awaitingKey = "connect-peer"
            status = "Connecting a synthetic LE peer in the offline controller..."
        case .busy:
            status = "The local input pipe is busy. Try again."
        case .closed:
            error = "The stock panel worker is no longer accepting input."
            stop()
        }
    }

    func inspectFirmwareGatt() {
        guard canInspectGatt, let worker else { return }
        clockRunning = false
        switch worker.inspectFirmwareGatt() {
        case .sent:
            awaitingKey = "inspect-gatt"
            status = "Executing firmware ATT discovery and reads on the local bearer..."
        case .busy:
            status = "The local input pipe is busy. Try again."
        case .closed:
            error = "The stock panel worker is no longer accepting input."
            stop()
        }
    }

    func toggleRFCarrier(peer: Bool) {
        guard acceptsKeys, !clockInFlight, let rf = panelState?.virtualRF, let worker else { return }
        clockRunning = false
        let stop = (peer ? rf.peer : rf.handset) == .tx
        let key = (peer ? "rf-peer-" : "rf-ptt-") + (stop ? "off" : "on")
        switch worker.send(key) {
        case .sent:
            awaitingKey = key
            status = stop ? "Releasing the virtual carrier." : "Starting the virtual carrier."
        case .busy:
            status = "The local input pipe is busy. Try again."
        case .closed:
            error = "The stock panel worker is no longer accepting input."
            self.stop()
        }
    }

    private func requestClockStep() {
        guard clockRunning, !clockInFlight, canToggleClock, let worker else { return }
        switch worker.advanceClock() {
        case .sent:
            clockInFlight = true
            status = "Executing firmware timers and display traffic without a keypress."
        case .busy:
            clockRunning = false
            status = "The local input pipe is busy. Resume the clock to retry."
        case .closed:
            clockRunning = false
            error = "The stock panel worker is no longer accepting clock steps."
            stop()
        }
    }

    func stop(completion: (() -> Void)? = nil) {
        guard let worker else { completion?(); return }
        if let completion { stopCallbacks.append(completion) }
        stopping = true
        clockRunning = false
        queuedKey = nil
        worker.stop()
    }

    private func receive(_ event: StockPanelEvent) {
        switch event {
        case .bridge(let port):
            mcpConfiguration = activeCommand?.mcpConfiguration(port: port)
            bridgeURL = URL(string: "http://127.0.0.1:\(port)/storage")
        case .status(let message):
            status = message
        case .panel(let frame, let state):
            image = frame
            panelState = state
            awaitingKey = nil
            clockInFlight = false
            status = state.inputStatus
            if state.canAdvanceClock != true { clockRunning = false }
            if let key = queuedKey {
                queuedKey = nil
                if state.permits(key) { press(key) }
                else { status = "The screen changed before that key could be pressed." }
            } else {
                requestClockStep()
            }
        case .rejected(let message):
            awaitingKey = nil
            clockRunning = false
            clockInFlight = false
            queuedKey = nil
            status = message
        case .error(let message):
            awaitingKey = nil
            error = message
            stopping = true
        }
    }

    private func ended(_ message: String?) {
        if stopping && error == nil && message == nil {
            image = nil
            panelState = nil
            status = "The simulated handset is off."
        }
        worker = nil
        clockRunning = false
        clockInFlight = false
        queuedKey = nil
        running = false
        stopping = false
        awaitingKey = nil
        if error == nil { error = message }
        let completions = stopCallbacks
        stopCallbacks.removeAll()
        completions.forEach { $0() }
    }
}

extension StockPanelState {
    var inputStatus: String {
        if displayCatchingUp == true {
            return "The display MCU is drawing. Showing the last completed firmware frame."
        }
        return switch phase {
        case "bluetooth-boundary": "The controller stopped during discovery. The last firmware screen is read-only."
        case "bluetooth-settings": "Bluetooth Settings is open in the emulator. No physical devices are connected."
        default: keys.isEmpty ? phase : "The worker is waiting for an available key."
        }
    }

    var audioDetails: String? {
        var details: [String] = []
        switch audioProfile {
        case .autoNone: details.append("Audio profile: Auto/None")
        case .stockPriorities: details.append("Audio profile: Stock priorities")
        case nil: break
        }
        if let dspPeerExchanges { details.append("DSP peer exchanges: \(dspPeerExchanges)") }
        if nativeGuestEntryReplay == true { details.append("Measured VM entry replay (assisted controller)") }
        if nativeUART?.sharedGuestController == true { details.append("Shared controller UART") }
        return details.isEmpty ? nil : details.joined(separator: "  /  ")
    }
}

private struct StockPanelKey {
    let name: String
    init(_ name: String) { self.name = name.hasPrefix("raw-") ? String(name.dropFirst(4)) : name }

    var title: String {
        name.replacingOccurrences(of: "_", with: " ")
            .replacingOccurrences(of: "-", with: " ").capitalized
    }

    var shortcut: KeyboardShortcut? {
        switch name {
        case "menu": KeyboardShortcut("m", modifiers: [])
        case "back", "return": KeyboardShortcut(.escape, modifiers: [])
        case "select": KeyboardShortcut(.return, modifiers: [])
        case "next": KeyboardShortcut(.rightArrow, modifiers: [])
        case "previous": KeyboardShortcut(.leftArrow, modifiers: [])
        case "down": KeyboardShortcut(.downArrow, modifiers: [])
        case "up": KeyboardShortcut(.upArrow, modifiers: [])
        case "left": KeyboardShortcut(.leftArrow, modifiers: [])
        case "right": KeyboardShortcut(.rightArrow, modifiers: [])
        default: nil
        }
    }

    var hint: String? {
        switch name {
        case "menu": "M"
        case "back", "return": "Esc"
        case "select": "Return key"
        case "next": "Right arrow"
        case "previous": "Left arrow"
        case "down": "Down arrow"
        case "up": "Up arrow"
        case "left": "Left arrow"
        case "right": "Right arrow"
        default: nil
        }
    }
}

struct StockPanelWindow: View {
    let appDelegate: WorkbenchAppDelegate
    @State private var model = StockPanelModel()
    @State private var copiedConfiguration = false

    var body: some View {
        VStack(alignment: .leading, spacing: 17) {
            header
            HStack(alignment: .top, spacing: 20) {
                handset
                    .frame(minWidth: 475, maxWidth: .infinity, maxHeight: .infinity)
                ScrollView {
                    VStack(alignment: .leading, spacing: 14) {
                        inspectorCard("Session", icon: "waveform.path") { status }
                        inspectorCard("Automation", icon: "point.3.connected.trianglepath.dotted") { automation }
                        inspectorCard("Virtual peripherals", icon: "antenna.radiowaves.left.and.right") { controls }
                    }
                    .padding(.trailing, 3)
                }
                .frame(width: 308)
            }
        }
        .padding(.horizontal, 22)
        .padding(.vertical, 16)
        .frame(minWidth: 850, minHeight: 695)
        .background(Color(nsColor: .windowBackgroundColor))
        .onAppear {
            appDelegate.stockPanel = model
            if !model.running && model.error == nil { model.start() }
            NSApp.setActivationPolicy(.regular)
            NSApp.activate(ignoringOtherApps: true)
        }
        .onDisappear { model.stop() }
    }

    private var header: some View {
        HStack(alignment: .top, spacing: 16) {
            VStack(alignment: .leading, spacing: 5) {
                Text("UV-Pro Offline Simulator").font(.system(size: 27, weight: .semibold))
                    .accessibilityAddTraits(.isHeader)
                Text("Stock v147  ·  Virtual handset").font(.callout).foregroundStyle(.secondary)
            }
            Spacer()
            Text(model.activity)
                .font(.caption.weight(.semibold))
                .padding(.horizontal, 11).padding(.vertical, 6)
                .background(.secondary.opacity(0.14), in: Capsule())
                .accessibilityIdentifier("stock-panel-activity")
        }
    }

    private var panel: some View {
        GeometryReader { geometry in
            ZStack {
                RoundedRectangle(cornerRadius: 12).fill(Color.black.opacity(0.68))
                if let image = model.image {
                    let width = CGFloat(image.width), height = CGFloat(image.height)
                    let scale = max(0, min((geometry.size.width - 16) / width, (geometry.size.height - 16) / height))
                    Image(image, scale: 1, label: Text("Stock display, \(image.width) by \(image.height) pixels"))
                        .interpolation(.none)
                        .resizable()
                        .frame(width: width * scale, height: height * scale)
                        .accessibilityIdentifier("stock-panel-pixels")
                } else {
                    VStack(spacing: 10) {
                        if model.running && model.error == nil { ProgressView().controlSize(.small) }
                        Text(model.running ? "Waiting for firmware display" : "Display off")
                            .foregroundStyle(.white.opacity(0.7))
                    }
                }
            }
        }
        .overlay(RoundedRectangle(cornerRadius: 12).strokeBorder(.white.opacity(0.17)))
    }

    private var handset: some View {
        HStack(alignment: .top, spacing: 8) {
            VStack(alignment: .trailing, spacing: 3) {
                hardwareKey("PTT", commands: ["raw-ptt"], height: 55)
                    .padding(.bottom, 5)
                hardwareKey("P1", commands: ["raw-p1"], height: 28)
                hardwareKey("P2", commands: ["raw-p2"], height: 28)
            }
            .padding(.top, 114)
            VStack(spacing: 12) {
                HStack {
                    Circle().fill(rfIndicatorColor).frame(width: 9, height: 9)
                        .accessibilityHidden(true)
                    Text("UV-PRO").font(.caption.monospaced().weight(.semibold)).tracking(2)
                    Spacer()
                    Button {
                        if model.running { model.stop() } else { model.start() }
                    } label: {
                        ZStack(alignment: .top) {
                            Circle().fill(.white.opacity(0.10))
                            Circle().strokeBorder(.white.opacity(0.23))
                            Capsule().fill(.orange).frame(width: 4, height: 12)
                                .rotationEffect(.degrees(model.running ? 37 : -37), anchor: .bottom)
                                .offset(x: model.running ? 6 : -6, y: 4)
                            Image(systemName: "power").font(.system(size: 13, weight: .semibold))
                                .frame(maxHeight: .infinity)
                        }
                        .frame(width: 36, height: 36)
                    }
                    .buttonStyle(.plain)
                    .accessibilityLabel(model.running ? "Power off" : "Power on")
                    .disabled(model.stopping)
                    .help("Turns the simulated handset on or off. Volume is not modeled.")
                    .accessibilityIdentifier("stock-panel-power")
                }
                panel.frame(minHeight: 258, maxHeight: .infinity)
                HStack(alignment: .center, spacing: 8) {
                    hardwareKey("OK", commands: ["raw-menu", "select", "menu"], name: "Menu / OK",
                                width: 65, height: 64)
                    VStack(spacing: 0) {
                        hardwareKey("⌃", commands: ["raw-up", "up"], name: "Up", height: 21, rocker: true)
                        HStack(spacing: 40) {
                            hardwareKey("‹", commands: ["raw-left", "previous", "left"], name: "Left",
                                        width: 37, height: 22, rocker: true)
                            hardwareKey("›", commands: ["raw-right", "next", "right"], name: "Right",
                                        width: 37, height: 22, rocker: true)
                        }
                        hardwareKey("⌄", commands: ["raw-down", "down"], name: "Down", height: 21, rocker: true)
                    }
                    .background(keyColor([]), in: RoundedRectangle(cornerRadius: 12))
                    .overlay(RoundedRectangle(cornerRadius: 12).strokeBorder(.white.opacity(0.19)).allowsHitTesting(false))
                    hardwareKey("↶", commands: ["raw-back", "back", "return"], name: "Return", width: 65, height: 64)
                }
                Grid(horizontalSpacing: 8, verticalSpacing: 5) {
                    ForEach([["1", "2", "3", "*"], ["4", "5", "6", "0"], ["7", "8", "9", "#"]],
                            id: \.self) { row in
                        GridRow {
                            ForEach(row, id: \.self) { digit in
                                let key = digit == "*" ? "star" : digit == "#" ? "hash" : "digit" + digit
                                hardwareKey(digit, commands: ["raw-" + key], name: digit, width: 62,
                                            height: 29, legend: keypadLegend[digit])
                            }
                        }
                    }
                }
            }
            .padding(15)
            .foregroundStyle(.white)
            .background(LinearGradient(colors: [
                Color(red: 0.16, green: 0.18, blue: 0.205),
                Color(red: 0.09, green: 0.105, blue: 0.128)
            ], startPoint: .topLeading, endPoint: .bottomTrailing), in: RoundedRectangle(cornerRadius: 24))
            .overlay(RoundedRectangle(cornerRadius: 24).strokeBorder(.white.opacity(0.16)))
        }
        .frame(maxHeight: .infinity)
        .accessibilityIdentifier("stock-panel-handset")
    }

    private var rfIndicatorColor: Color {
        switch model.panelState?.virtualRF?.handset {
        case .rx: .green
        case .tx: .red
        default: .secondary.opacity(0.65)
        }
    }

    private let keypadLegend = ["2": "ABC", "3": "DEF", "4": "GHI", "5": "JKL", "6": "MNO",
                                "7": "PQRS", "8": "TUV", "9": "WXYZ", "0": "+"]

    private func hardwareKey(_ title: String, commands: [String], name: String? = nil, width: CGFloat = 48,
                             height: CGFloat = 27, rocker: Bool = false, legend: String? = nil) -> some View {
        let command = commands.first { model.panelState?.permits($0) == true }
        let key = command.map(StockPanelKey.init)
        return Button {
            if let command { model.press(command) }
        } label: {
            HStack(alignment: .firstTextBaseline, spacing: 4) {
                Text(title).font(.system(size: rocker ? 17 : 14, weight: .semibold, design: .monospaced))
                if let legend { Text(legend).font(.system(size: 8, weight: .medium, design: .monospaced)) }
            }
                .foregroundStyle(.white.opacity(command == nil ? 0.54 : 0.98))
                .frame(width: width, height: height)
                .background(rocker ? Color.clear : keyColor(commands), in: RoundedRectangle(cornerRadius: 7))
                .overlay(RoundedRectangle(cornerRadius: 7).strokeBorder(
                    rocker ? Color.clear : commands.contains("raw-ptt") ? .orange : .white.opacity(0.19)
                ).allowsHitTesting(false))
                .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .keyboardShortcut(key?.shortcut)
        .disabled(command == nil || !model.acceptsKeyPress)
        .help(commands == ["raw-p1"] || commands == ["raw-p2"] ? "A firmware input mapping is not available yet." :
                command == nil ? "This input is unavailable in the current firmware state." : (name ?? title))
        .accessibilityLabel(name ?? title)
        .accessibilityIdentifier("stock-panel-key-\(command ?? commands[0])")
    }

    private func keyColor(_ commands: [String]) -> Color {
        if commands.contains("raw-menu") { return Color(red: 0.15, green: 0.39, blue: 0.31) }
        if commands.contains("raw-back") { return Color(red: 0.54, green: 0.23, blue: 0.24) }
        return Color(red: 0.23, green: 0.26, blue: 0.31)
    }

    private func inspectorCard<Content: View>(_ title: String, icon: String,
                                               @ViewBuilder content: () -> Content) -> some View {
        VStack(alignment: .leading, spacing: 11) {
            Label(title, systemImage: icon).font(.headline).accessibilityAddTraits(.isHeader)
            content()
        }
        .padding(13)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(.quaternary.opacity(0.28), in: RoundedRectangle(cornerRadius: 13))
        .overlay(RoundedRectangle(cornerRadius: 13).strokeBorder(.secondary.opacity(0.19)))
    }

    private var automation: some View {
        VStack(alignment: .leading, spacing: 9) {
            Text("Read the LCD, send controls, and inspect simulated channels and storage with MCP.")
                .font(.callout).foregroundStyle(.secondary)
            if let url = model.bridgeURL, let config = model.mcpConfiguration {
                Text("\(url.host() ?? "127.0.0.1"):\(String(url.port ?? 8770))")
                    .font(.caption.monospaced()).textSelection(.enabled)
                Button(copiedConfiguration ? "Copied MCP config" : "Copy MCP config",
                       systemImage: "doc.on.doc") {
                    let pasteboard = NSPasteboard.general
                    pasteboard.clearContents()
                    copiedConfiguration = pasteboard.setString(config, forType: .string)
                }
                .buttonStyle(.borderedProminent)
                .accessibilityIdentifier("stock-panel-copy-mcp")
                Link("Open storage monitor", destination: url)
                    .disabled(model.image == nil || !model.running)
            }
        }
    }

    private var controls: some View {
        VStack(alignment: .leading, spacing: 8) {
            VStack(alignment: .leading, spacing: 8) {
                if model.panelState?.canInspectGatt == true {
                    Button("Inspect GATT", systemImage: "list.bullet.rectangle") {
                        model.inspectFirmwareGatt()
                    }
                    .disabled(!model.canInspectGatt)
                    .help("Run the original ATT client and server against the firmware database inside this session.")
                    .accessibilityIdentifier("stock-panel-inspect-gatt")
                }
                if model.panelState?.canConnectVirtualPeer == true {
                    Button("Connect virtual peer", systemImage: "antenna.radiowaves.left.and.right") {
                        model.connectVirtualPeer()
                    }
                    .disabled(!model.canConnectVirtualPeer)
                    .help("Feed one synthetic LE connection into the offline controller. No Mac Bluetooth or radio is used.")
                    .accessibilityIdentifier("stock-panel-connect-peer")
                }
                if model.panelState?.canAdvanceClock == true {
                    Button(model.clockRunning ? "Pause clock" : "Run clock",
                           systemImage: model.clockRunning ? "pause.fill" : "play.fill") { model.toggleClock() }
                        .disabled(!model.canToggleClock)
                        .help("Run the simulated radio between inputs. A keypress pauses the clock.")
                        .accessibilityIdentifier("stock-panel-clock")
                }
            }
            if let rf = model.panelState?.virtualRF, let channel = rf.channelHz {
                VStack(alignment: .leading, spacing: 7) {
                    Text("Virtual RF \(rf.handset.rawValue.uppercased()) · \(Double(channel) / 1_000_000, specifier: "%.5f") MHz")
                        .font(.caption.monospaced())
                        .accessibilityIdentifier("stock-panel-virtual-rf-state")
                    HStack {
                        Button(rf.handset == .tx ? "Stop TX" : "Virtual PTT") {
                            model.toggleRFCarrier(peer: false)
                        }
                        Button(rf.peer == .tx ? "Stop test carrier" : "Send test carrier") {
                            model.toggleRFCarrier(peer: true)
                        }
                        .help("Key the offline test peer on the virtual channel.")
                        .accessibilityIdentifier("stock-panel-test-carrier")
                    }
                    .disabled(!model.acceptsKeys || model.clockInFlight)
                }
            }
        }
    }

    private var status: some View {
        VStack(alignment: .leading, spacing: 7) {
            HStack(alignment: .top) {
                Text(model.error ?? model.status)
                    .font(.callout)
                    .textSelection(.enabled)
                    .accessibilityIdentifier("stock-panel-status")
                Spacer()
                if model.error != nil && !model.running {
                    Button("Retry") { model.start() }.buttonStyle(.borderedProminent)
                }
            }
            if let state = model.panelState {
                Text("\(state.phase)  /  \(state.guestMilliseconds) scheduler ms  /  \(state.acceptedFrames) frames  /  \(state.parserErrors) parser errors")
                    .font(.system(.caption, design: .monospaced))
                    .foregroundStyle(.secondary)
                if let sample = state.lastFirmwareClockMilliseconds {
                    Text("Last firmware clock read: \(sample) ms")
                        .font(.system(.caption, design: .monospaced))
                        .foregroundStyle(.secondary)
                }
                if state.virtualLEPeerConnected == true {
                    Text("Synthetic LE peer connected inside the offline emulator.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .accessibilityIdentifier("stock-panel-virtual-peer-status")
                }
                if let gatt = state.firmwareGatt {
                    DisclosureGroup("Firmware GATT (\(gatt.services.count) services)") {
                        ScrollView {
                            VStack(alignment: .leading, spacing: 8) {
                                ForEach(gatt.services, id: \.startHandle) { service in
                                    VStack(alignment: .leading, spacing: 3) {
                                        Text(service.uuid).textSelection(.enabled)
                                        Text("Handles \(service.startHandle)–\(service.endHandle)")
                                            .foregroundStyle(.secondary)
                                        ForEach(service.characteristics, id: \.declarationHandle) { characteristic in
                                            Text("\(characteristic.valueHandle) · \(characteristic.uuid)")
                                                .textSelection(.enabled)
                                        }
                                    }
                                }
                            }
                            .font(.system(.caption, design: .monospaced))
                            .frame(maxWidth: .infinity, alignment: .leading)
                        }
                        .frame(height: 130)
                        Text("Local ATT discovery and declaration reads")
                            .font(.caption).foregroundStyle(.secondary)
                    }
                    .accessibilityIdentifier("stock-panel-firmware-gatt")
                }
            }
            if let details = model.panelState?.audioDetails {
                Text(details)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .accessibilityIdentifier("stock-panel-audio-details")
            }
            Text("Audio output is not emulated.")
                .font(.caption)
                .foregroundStyle(.secondary)
                .accessibilityIdentifier("stock-panel-audio-note")
            if model.error != nil && model.image != nil {
                Text("Showing the last frame received.").font(.caption).foregroundStyle(.secondary)
            }
        }
    }
}

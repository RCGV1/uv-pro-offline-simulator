import Foundation
import ImageIO
import UniformTypeIdentifiers

struct StockPanelState: Decodable, Equatable {
    enum AudioProfile: String, Decodable {
        case autoNone = "auto-none"
        case stockPriorities = "stock-priorities"
    }

    let phase: String
    let guestMilliseconds: Int
    let keys: [String]
    let rawKeys: [String]?
    let acceptedFrames: Int
    let parserErrors: Int
    let audioProfile: AudioProfile?
    let nativeGuestEntryReplay: Bool?
    let dspPeerExchanges: Int?
    let canAdvanceClock: Bool?
    let canConnectVirtualPeer: Bool?
    let canInspectGatt: Bool?
    let firmwareGatt: FirmwareGattReport?
    let nativeUART: NativeUARTState?
    let virtualLEPeerConnected: Bool?
    let displayCatchingUp: Bool?
    let lastFirmwareClockMilliseconds: UInt32?
    let virtualRF: VirtualRFState?

    func permits(_ command: String) -> Bool {
        if command.hasPrefix("raw-") { return rawKeys?.contains(String(command.dropFirst(4))) == true }
        return keys.contains(command)
    }

    var isValid: Bool {
        !phase.isEmpty && guestMilliseconds >= 0 && acceptedFrames >= 0 && parserErrors >= 0
            && (dspPeerExchanges ?? 0) >= 0
            && keys.count <= 32 && Set(keys).count == keys.count && keys.allSatisfy(Self.isKey)
            && (rawKeys.map { $0.count <= 32 && Set($0).count == $0.count && $0.allSatisfy(Self.isKey) } ?? true)
    }

    static func isKey(_ key: String) -> Bool {
        let bytes = key.utf8
        guard let first = bytes.first, (97...122).contains(first), bytes.count <= 32,
              key != "quit", key != "advance" else {
            return false
        }
        return bytes.allSatisfy { (97...122).contains($0) || (48...57).contains($0) || $0 == 45 || $0 == 95 }
    }
}

struct VirtualRFState: Decodable, Equatable {
    enum Mode: String, Decodable {
        case idle, rx, tx
    }

    let handset: Mode
    let peer: Mode
    let channelHz: Int?
    let peerChannelHz: Int?
}

struct FirmwareGattReport: Decodable, Equatable {
    let localDatabaseBearer: Bool
    let services: [FirmwareGattService]
}

struct FirmwareGattService: Decodable, Equatable {
    let uuid: String
    let startHandle: Int
    let endHandle: Int
    let characteristics: [FirmwareGattCharacteristic]
}

struct FirmwareGattCharacteristic: Decodable, Equatable {
    let uuid: String
    let declarationHandle: Int
    let valueHandle: Int
    let properties: Int
}

struct NativeUARTState: Decodable, Equatable {
    let sharedGuestController: Bool
    let transfers: Int
    let transmittedBytes: Int
    let receivedBytes: Int
}

enum StockPanelEvent {
    case status(String)
    case panel(CGImage, StockPanelState)
    case error(String)
    case rejected(String)
    case bridge(Int)

    private struct Wire: Decodable {
        let type: String
        let message: String?
        let png: String?
        let state: StockPanelState?
        let port: Int?
    }

    init(line: Data) throws {
        let wire = try JSONDecoder().decode(Wire.self, from: line)
        switch wire.type {
        case "bridge":
            guard let port = wire.port, (1024...65535).contains(port) else {
                throw StockPanelError.protocolError
            }
            self = .bridge(port)
        case "status", "error", "rejected":
            guard let message = wire.message, !message.isEmpty, message.utf8.count <= 4096 else {
                throw StockPanelError.protocolError
            }
            switch wire.type {
            case "status": self = .status(message)
            case "error": self = .error(message)
            default: self = .rejected(message)
            }
        case "panel":
            guard let state = wire.state, state.isValid, let encoded = wire.png,
                  let data = Data(base64Encoded: encoded),
                  let source = CGImageSourceCreateWithData(data as CFData, nil),
                  CGImageSourceGetType(source) as String? == UTType.png.identifier,
                  CGImageSourceGetCount(source) == 1,
                  let properties = CGImageSourceCopyPropertiesAtIndex(source, 0, nil) as? [CFString: Any],
                  let width = properties[kCGImagePropertyPixelWidth] as? Int, (1...2048).contains(width),
                  let height = properties[kCGImagePropertyPixelHeight] as? Int, (1...2048).contains(height),
                  let image = CGImageSourceCreateImageAtIndex(source, 0, nil),
                  CGImageSourceGetStatusAtIndex(source, 0) == .statusComplete else {
                throw StockPanelError.protocolError
            }
            self = .panel(image, state)
        default:
            throw StockPanelError.protocolError
        }
    }
}

struct StockPanelLines {
    static let maximumLineBytes = 2 * 1024 * 1024
    private var partial = Data()
    var isEmpty: Bool { partial.isEmpty }

    mutating func append(_ bytes: Data) throws -> [Data] {
        var lines: [Data] = []
        var start = bytes.startIndex
        while let end = bytes[start...].firstIndex(of: 10) {
            try buffer(bytes[start..<end])
            if partial.last == 13 { partial.removeLast() }
            lines.append(partial)
            partial = Data()
            start = bytes.index(after: end)
        }
        try buffer(bytes[start...])
        return lines
    }

    private mutating func buffer(_ bytes: Data) throws {
        guard bytes.count <= Self.maximumLineBytes - partial.count else {
            throw StockPanelError.protocolError
        }
        partial.append(bytes)
    }
}

enum StockPanelError: LocalizedError {
    case missingRoot, missingWorker, protocolError, pipe(String)

    var errorDescription: String? {
        switch self {
        case .missingRoot: "Keep the app beside Scripts or set UVPRO_LAB_ROOT to an absolute path."
        case .missingWorker: "Simulator setup is incomplete. Run Scripts/setup.sh with a stock v147 image, then retry."
        case .protocolError: "The stock panel worker sent an invalid or incomplete message."
        case .pipe(let action): "Could not \(action) the stock panel worker pipe."
        }
    }
}

struct StockPanelCommand {
    let executable: URL
    let arguments: [String]
    let directory: URL
    let environment: [String: String]

    var terminationGrace: Duration {
        // Allow the stock voice worker's Kalsim peer up to 13 seconds to close.
        environment["UVPRO_PANEL_AUDIO_PROFILE"] == StockPanelState.AudioProfile.stockPriorities.rawValue
            ? .seconds(15) : .seconds(1)
    }

    static func launcher(environment: [String: String],
                         bundledRoot: String? = Bundle.main.bundleURL.pathExtension == "app"
                             ? Bundle.main.bundleURL.deletingLastPathComponent().path : nil,
                         workingDirectory: String = FileManager.default.currentDirectoryPath) throws -> Self {
        let path = environment["UVPRO_LAB_ROOT"] ?? bundledRoot ?? workingDirectory
        guard path.hasPrefix("/") else {
            throw StockPanelError.missingRoot
        }
        let root = URL(fileURLWithPath: path, isDirectory: true).standardizedFileURL
        let worker = root.appendingPathComponent("Scripts/stock_panel_worker.py")
        let python = root.appendingPathComponent(".local/analysis-venv/bin/python")
        guard FileManager.default.isReadableFile(atPath: worker.path),
              FileManager.default.isExecutableFile(atPath: python.path) else {
            throw StockPanelError.missingWorker
        }
        // Preserve launcher settings such as UVPRO_PANEL_AUDIO_PROFILE for the worker.
        var child = environment
        child["UVPRO_LAB_ROOT"] = root.path
        child["PYTHONPATH"] = "Scripts:Tests/AnalysisToolsTests"
        child["UVPRO_FIELDHT_PORT"] = bridgePort(environment)
        for setting in ["UVPRO_PANEL_NATIVE_ENTRY", "UVPRO_PANEL_BLE_DRIVER", "UVPRO_PANEL_RF_PIO"] {
            if child[setting] == nil { child[setting] = "1" }
        }
        return Self(executable: python, arguments: ["-u", worker.path], directory: root, environment: child)
    }

    static func bridgePort(_ environment: [String: String]) -> String {
        environment["UVPRO_FIELDHT_PORT"] ?? "auto"
    }

    var mcpConfiguration: String? {
        guard let port = environment["UVPRO_FIELDHT_PORT"], let number = Int(port),
              (1024...65535).contains(number) else { return nil }
        return mcpConfiguration(port: number)
    }

    func mcpConfiguration(port: Int) -> String? {
        let server = directory.appendingPathComponent("Scripts/stock_panel_mcp.py").path
        let config: [String: Any] = ["mcpServers": ["uvpro": ["command": executable.path,
                                                             "args": [server, "--port", String(port)]]]]
        guard let data = try? JSONSerialization.data(withJSONObject: config,
                                    options: [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]) else { return nil }
        return String(decoding: data, as: UTF8.self)
    }
}

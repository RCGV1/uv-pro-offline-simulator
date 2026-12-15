import CryptoKit
import Foundation
import UVProRecoveredCore

public enum ScatterError: LocalizedError, Equatable {
    case invalidOutputSize
    case decode(Int32)
    case unsupportedImage

    public var errorDescription: String? {
        switch self {
        case .invalidOutputSize: "Invalid scatter output size."
        case .decode(let status): "Scatter initialization failed with bounded decoder status \(status)."
        case .unsupportedImage: "Only the verified normalized v147 MCU image is supported."
        }
    }
}

public struct ScatterDecoded {
    public let data: Data
    public let sourceBytesConsumed: Int

    public static func decode(_ source: Data, outputBytes: Int) throws -> Self {
        guard outputBytes > 0, outputBytes <= 1_048_576 else { throw ScatterError.invalidOutputSize }
        var destination = Data(repeating: 0, count: outputBytes)
        var consumed = 0
        let status = source.withUnsafeBytes { input in
            destination.withUnsafeMutableBytes { output in
                uvp_scatter_decode(input.bindMemory(to: UInt8.self).baseAddress, source.count,
                                   output.bindMemory(to: UInt8.self).baseAddress, outputBytes, &consumed)
            }
        }
        guard status == 0 else { throw ScatterError.decode(status) }
        return Self(data: destination, sourceBytesConsumed: consumed)
    }
}

public struct V147RAMInitialization {
    public static let imageSHA256 = "088004bfd0494d405354ed8a4ce31ed6349f52d48dd71906a0e7b40d55cbba00"
    public static let ramAddress: UInt32 = 0x20000000
    public let initializedData: Data
    public let initialRAM: Data
    public let compressedBytesConsumed: Int

    public init(normalizedMCU: Data) throws {
        let hash = SHA256.hash(data: normalizedMCU).map { String(format: "%02x", $0) }.joined()
        guard hash == Self.imageSHA256 else { throw ScatterError.unsupportedImage }
        let image = Array(normalizedMCU)
        let table = 0x0801E7D8 - Int(MCUApplication.loadAddress)
        let source = Int(try FirmwareContainer.uint32LE(in: image, at: table)) - Int(MCUApplication.loadAddress)
        let destination = try FirmwareContainer.uint32LE(in: image, at: table + 4)
        let count = Int(try FirmwareContainer.uint32LE(in: image, at: table + 8))
        let handler = try FirmwareContainer.uint32LE(in: image, at: table + 12)
        let zeroStart = try FirmwareContainer.uint32LE(in: image, at: table + 20)
        let zeroCount = Int(try FirmwareContainer.uint32LE(in: image, at: table + 24))
        guard destination == Self.ramAddress, handler == 0x08003A92,
              count == 0x11E4, zeroStart == Self.ramAddress + UInt32(count), zeroCount == 0x3DAC,
              source >= 0, source < image.count else { throw ScatterError.unsupportedImage }
        let decoded = try ScatterDecoded.decode(Data(image[source...]), outputBytes: count)
        initializedData = decoded.data
        initialRAM = decoded.data + Data(repeating: 0, count: zeroCount)
        compressedBytesConsumed = decoded.sourceBytesConsumed
    }
}

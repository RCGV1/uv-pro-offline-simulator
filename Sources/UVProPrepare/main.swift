import CryptoKit
import Darwin
import Foundation
import UVProFirmwareKit

func run() throws {
    let args = CommandLine.arguments
    guard args.count == 3 else {
        throw CocoaError(.fileReadUnknown, userInfo: [NSLocalizedDescriptionKey:
            "Usage: uvpro-prepare stock-v147.bin new-output-directory"])
    }
    let input = URL(fileURLWithPath: args[1])
    let bytes = try Data(contentsOf: input)
    let hash = SHA256.hash(data: bytes).map { String(format: "%02x", $0) }.joined()
    guard hash == "7fa32533d2c974a8c5d57371a25aac4a9c204c5060359b76950f2bd1e602c97c" else {
        throw CocoaError(.fileReadCorruptFile, userInfo: [NSLocalizedDescriptionKey:
            "This simulator requires the pinned UV-Pro stock v147 image. SHA-256: \(hash)"])
    }
    let container = try FirmwareContainer(data: Array(bytes))
    let fs = try container.filesystem()
    let files = try fs.filesByPath()
    guard let vm = fs.firstFile(named: "vm.app"), let mcu = fs.firstFile(named: "dis_firmware.bin") else {
        throw CocoaError(.fileReadCorruptFile)
    }
    let program = try VMApplication(wordSwappedData: vm.payload(in: container.data, fileMagicOffset: fs.fileMagicOffset))
    let arm = try MCUApplication(wordSwappedData: mcu.payload(in: container.data, fileMagicOffset: fs.fileMagicOffset))
    let ram = try V147RAMInitialization(normalizedMCU: Data(arm.normalizedData))
    let output = URL(fileURLWithPath: args[2], isDirectory: true)
    let fm = FileManager.default
    try fm.createDirectory(at: output, withIntermediateDirectories: false)
    try bytes.write(to: output.appendingPathComponent("stock-v147.bin"), options: .withoutOverwriting)
    try Data(program.normalizedData).write(to: output.appendingPathComponent("vm.normalized.bin"))
    try Data(arm.normalizedData).write(to: output.appendingPathComponent("dis_firmware.arm.bin"))
    try ram.initialRAM.write(to: output.appendingPathComponent("initial-ram.bin"))
    for (name, entry) in files {
        let parent = output.appendingPathComponent("extracted", isDirectory: true)
        let file = parent.appendingPathComponent(name).standardizedFileURL
        guard file.path.hasPrefix(parent.path + "/") else { throw CocoaError(.fileWriteInvalidFileName) }
        try fm.createDirectory(at: file.deletingLastPathComponent(), withIntermediateDirectories: true)
        try Data(entry.payload(in: container.data, fileMagicOffset: fs.fileMagicOffset))
            .write(to: file, options: .withoutOverwriting)
    }
}

do {
    try run()
} catch {
    FileHandle.standardError.write(Data("uvpro-prepare: \(error.localizedDescription)\n".utf8))
    exit(1)
}

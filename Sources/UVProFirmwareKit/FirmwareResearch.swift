import Foundation

public enum FirmwareResearchError: Error, Equatable {
    case invalidMagic(expected: String, offset: Int)
    case truncated(offset: Int, length: Int)
    case invalidFilesystemEntry(index: Int)
    case oddLengthForWordNormalization
    case invalidUTF16Name(index: Int)
    case invalidVMSections
    case invalidContainerLength
    case invalidMCULayout
}

public struct FirmwareContainer: Equatable {
    public static let outerMagic = Array("APPUHDR2".utf8)
    public static let csrMagic = Array("CSR-dfu".utf8)

    public let data: [UInt8]
    public let csrOffset: Int
    public let csrVersion: UInt16
    public let csrDeclaredLength: UInt32
    public let csrHeaderLength: UInt16
    public let csrDescription: String

    public init(data: [UInt8]) throws {
        try Self.require(FirmwareContainer.outerMagic, in: data, at: 0)
        guard let csrOffset = Self.find(FirmwareContainer.csrMagic, in: data, from: 0) else {
            throw FirmwareResearchError.invalidMagic(expected: "CSR-dfu", offset: 0)
        }
        try Self.require(FirmwareContainer.csrMagic, in: data, at: csrOffset)

        self.data = data
        self.csrOffset = csrOffset
        self.csrVersion = try Self.uint16LE(in: data, at: csrOffset + 8)
        self.csrDeclaredLength = try Self.uint32LE(in: data, at: csrOffset + 10)
        self.csrHeaderLength = try Self.uint16LE(in: data, at: csrOffset + 14)
        guard csrHeaderLength >= 80, Int(csrHeaderLength) <= data.count - csrOffset,
              Int(csrDeclaredLength) <= data.count - csrOffset else {
            throw FirmwareResearchError.invalidContainerLength
        }
        let descriptionBytes = try Self.bytes(in: data, range: (csrOffset + 16)..<(csrOffset + 80))
        self.csrDescription = String(decoding: descriptionBytes, as: UTF8.self)
            .trimmingCharacters(in: .controlCharacters.union(.whitespaces))
    }

    public func filesystem() throws -> FirmwareFilesystem {
        try FirmwareFilesystem(container: self)
    }

    static func find(_ needle: [UInt8], in haystack: [UInt8], from start: Int) -> Int? {
        guard needle.count <= haystack.count, start >= 0, start <= haystack.count - needle.count else {
            return nil
        }
        return (start...(haystack.count - needle.count)).first { offset in
            Array(haystack[offset..<(offset + needle.count)]) == needle
        }
    }

    static func require(_ expected: [UInt8], in data: [UInt8], at offset: Int) throws {
        let actual = try bytes(in: data, range: offset..<(offset + expected.count))
        guard actual == expected else {
            throw FirmwareResearchError.invalidMagic(
                expected: String(decoding: expected, as: UTF8.self),
                offset: offset
            )
        }
    }

    static func bytes(in data: [UInt8], range: Range<Int>) throws -> [UInt8] {
        guard range.lowerBound >= 0, range.upperBound <= data.count else {
            throw FirmwareResearchError.truncated(offset: range.lowerBound, length: range.count)
        }
        return Array(data[range])
    }

    static func uint16LE(in data: [UInt8], at offset: Int) throws -> UInt16 {
        let bytes = try self.bytes(in: data, range: offset..<(offset + 2))
        return UInt16(bytes[0]) | UInt16(bytes[1]) << 8
    }

    static func uint16BE(in data: [UInt8], at offset: Int) throws -> UInt16 {
        let bytes = try self.bytes(in: data, range: offset..<(offset + 2))
        return UInt16(bytes[0]) << 8 | UInt16(bytes[1])
    }

    static func uint32LE(in data: [UInt8], at offset: Int) throws -> UInt32 {
        let bytes = try self.bytes(in: data, range: offset..<(offset + 4))
        return UInt32(bytes[0])
            | UInt32(bytes[1]) << 8
            | UInt32(bytes[2]) << 16
            | UInt32(bytes[3]) << 24
    }

    static func uint32BE(in data: [UInt8], at offset: Int) throws -> UInt32 {
        let bytes = try self.bytes(in: data, range: offset..<(offset + 4))
        return UInt32(bytes[0]) << 24
            | UInt32(bytes[1]) << 16
            | UInt32(bytes[2]) << 8
            | UInt32(bytes[3])
    }

    static func pdp32(_ value: UInt32) -> UInt32 {
        ((value >> 16) & 0xFFFF) | ((value & 0xFFFF) << 16)
    }
}

public struct FirmwareFilesystem: Equatable {
    public static let magic = Array("fsr_dfu1".utf8)
    public static let fileMagic = Array("iFel".utf8)

    public struct Entry: Equatable {
        public let index: Int
        public let name: String
        public let isDirectory: Bool
        public let dataOffsetWords: Int
        public let size: Int

        public func payload(in image: [UInt8], fileMagicOffset: Int) throws -> [UInt8] {
            guard !isDirectory else { return [] }
            return try FirmwareContainer.bytes(in: image, range: payloadRange(imageCount: image.count, fileMagicOffset: fileMagicOffset))
        }

        public func payloadRange(imageCount: Int, fileMagicOffset: Int) throws -> Range<Int> {
            guard !isDirectory, dataOffsetWords >= 0, fileMagicOffset >= 0, size >= 0,
                  fileMagicOffset <= imageCount,
                  dataOffsetWords <= (imageCount - fileMagicOffset) / 2 else {
                throw FirmwareResearchError.invalidFilesystemEntry(index: index)
            }
            let start = fileMagicOffset + dataOffsetWords * 2
            guard size <= imageCount - start else {
                throw FirmwareResearchError.invalidFilesystemEntry(index: index)
            }
            return start..<(start + size)
        }
    }

    public let offset: Int
    public let fileMagicOffset: Int
    public let entries: [Entry]

    init(container: FirmwareContainer) throws {
        guard let offset = FirmwareContainer.find(Self.magic, in: container.data, from: container.csrOffset + Int(container.csrHeaderLength)) else {
            throw FirmwareResearchError.invalidMagic(expected: "fsr_dfu1", offset: container.csrOffset + Int(container.csrHeaderLength))
        }
        let fileMagicOffset = offset + 8 + 128 + 4
        try FirmwareContainer.require(Self.fileMagic, in: container.data, at: fileMagicOffset)
        let fileCount = try FirmwareContainer.uint16LE(in: container.data, at: fileMagicOffset + 8)
        let tableOffset = fileMagicOffset + 10
        guard Int(fileCount) <= (container.data.count - tableOffset) / 12 else {
            throw FirmwareResearchError.invalidFilesystemEntry(index: 0)
        }

        self.offset = offset
        self.fileMagicOffset = fileMagicOffset
        self.entries = try (0..<Int(fileCount)).map { index in
            let entryOffset = tableOffset + index * 12
            let flagsAndName = FirmwareContainer.pdp32(try FirmwareContainer.uint32LE(in: container.data, at: entryOffset))
            let dataOffset = FirmwareContainer.pdp32(try FirmwareContainer.uint32LE(in: container.data, at: entryOffset + 4))
            let size = FirmwareContainer.pdp32(try FirmwareContainer.uint32LE(in: container.data, at: entryOffset + 8))
            let nameOffset = Int(flagsAndName & 0x00FF_FFFF)
            let name = try Self.decodeName(
                in: container.data,
                at: fileMagicOffset + nameOffset * 2,
                entryIndex: index,
                isRoot: nameOffset == 0
            )
            let entry = Entry(
                index: index,
                name: name,
                isDirectory: flagsAndName & 0x8000_0000 != 0,
                dataOffsetWords: Int(dataOffset),
                size: Int(size)
            )
            if !entry.isDirectory {
                let range = try entry.payloadRange(imageCount: container.data.count, fileMagicOffset: fileMagicOffset)
                guard range.lowerBound >= tableOffset + Int(fileCount) * 12 else {
                    throw FirmwareResearchError.invalidFilesystemEntry(index: index)
                }
            }
            return entry
        }
    }

    public func firstFile(named name: String) -> Entry? {
        entries.first { !$0.isDirectory && $0.name == name }
    }

    /// Directory child indexes are one-based; leaf names are not full paths.
    public func filesByPath() throws -> [String: Entry] {
        guard !entries.isEmpty, entries[0].isDirectory, entries[0].name.isEmpty else {
            throw FirmwareResearchError.invalidFilesystemEntry(index: 0)
        }
        var visited = Set<Int>()
        var result: [String: Entry] = [:]
        func visit(_ index: Int, parent: String, depth: Int) throws {
            guard entries.indices.contains(index), depth <= 64, visited.insert(index).inserted else {
                throw FirmwareResearchError.invalidFilesystemEntry(index: index)
            }
            let entry = entries[index]
            if index != 0 {
                guard !entry.name.isEmpty, entry.name != ".", entry.name != "..",
                      !entry.name.contains("/"), !entry.name.contains("\\"), !entry.name.contains("\0") else {
                    throw FirmwareResearchError.invalidFilesystemEntry(index: index)
                }
            }
            let path = parent.isEmpty ? entry.name : parent + "/" + entry.name
            if entry.isDirectory {
                let first = entry.dataOffsetWords - 1
                guard first >= 0, first <= entries.count, entry.size <= entries.count - first else {
                    throw FirmwareResearchError.invalidFilesystemEntry(index: index)
                }
                for child in first..<(first + entry.size) { try visit(child, parent: path, depth: depth + 1) }
            } else {
                guard result[path] == nil else { throw FirmwareResearchError.invalidFilesystemEntry(index: index) }
                result[path] = entry
            }
        }
        try visit(0, parent: "", depth: 0)
        guard visited.count == entries.count else { throw FirmwareResearchError.invalidFilesystemEntry(index: 0) }
        return result
    }

    private static func decodeName(in data: [UInt8], at offset: Int, entryIndex: Int, isRoot: Bool) throws -> String {
        if isRoot { return "" }
        let length = Int(try FirmwareContainer.uint16LE(in: data, at: offset))
        let bytes = try FirmwareContainer.bytes(in: data, range: (offset + 2)..<(offset + 2 + length * 2))
        guard let name = String(bytes: bytes, encoding: .utf16LittleEndian) else {
            throw FirmwareResearchError.invalidUTF16Name(index: entryIndex)
        }
        return name
    }
}

public struct MCUApplication {
    public let normalizedData: [UInt8]
    public let initialStackPointer: UInt32
    public let resetVector: UInt32
    /// Verified v147 application mapping, not the beginning of physical MCU flash.
    public static let loadAddress: UInt32 = 0x0800_2800

    public var resetFileOffset: Int { Int((resetVector & ~1) - Self.loadAddress) }

    public init(wordSwappedData: [UInt8]) throws {
        guard wordSwappedData.count.isMultiple(of: 2) else { throw FirmwareResearchError.oddLengthForWordNormalization }
        var normalized = wordSwappedData
        for index in stride(from: 0, to: normalized.count, by: 2) { normalized.swapAt(index, index + 1) }
        let stack = try FirmwareContainer.uint32LE(in: normalized, at: 0)
        let reset = try FirmwareContainer.uint32LE(in: normalized, at: 4)
        guard (0x2000_0000..<0x2004_0000).contains(stack), stack.isMultiple(of: 4), reset & 1 == 1,
              reset & ~1 >= Self.loadAddress, UInt64(reset & ~1) - UInt64(Self.loadAddress) < UInt64(normalized.count) else {
            throw FirmwareResearchError.invalidMCULayout
        }
        let resetOffset = Int((reset & ~1) - Self.loadAddress)
        let resetStub: [UInt8] = [6, 0x48, 0x80, 0x47, 6, 0x48, 0, 0x47]
        guard try FirmwareContainer.bytes(in: normalized, range: resetOffset..<(resetOffset + 8)) == resetStub else {
            throw FirmwareResearchError.invalidMCULayout
        }
        // Both PC-relative literals in the Keil startup stub must point into this mapping.
        for literalOffset in [((resetOffset + 4) & ~3) + 24, ((resetOffset + 8) & ~3) + 24] {
            let target = try FirmwareContainer.uint32LE(in: normalized, at: literalOffset)
            guard target & 1 == 1, target & ~1 >= Self.loadAddress,
                  UInt64(target & ~1) - UInt64(Self.loadAddress) < UInt64(normalized.count) else {
                throw FirmwareResearchError.invalidMCULayout
            }
        }
        for offset in stride(from: 4, to: 64, by: 4) {
            let target = try FirmwareContainer.uint32LE(in: normalized, at: offset)
            if target == 0 { continue }
            guard target & 1 == 1, target & ~1 >= Self.loadAddress,
                  UInt64(target & ~1) - UInt64(Self.loadAddress) < UInt64(normalized.count) else {
                throw FirmwareResearchError.invalidMCULayout
            }
        }
        normalizedData = normalized
        initialStackPointer = stack
        resetVector = reset
    }
}

public struct VMApplication: Equatable {
    public static let magic = Array("BIGvmApp".utf8)
    public static let headerLength = 0x30

    public let normalizedData: [UInt8]
    public let codeWordCount: UInt32
    public let constantWordCount: UInt16
    public let mainWordAddress: UInt16
    public let declaredFileWordCount: UInt32

    public init(wordSwappedData: [UInt8]) throws {
        guard wordSwappedData.count.isMultiple(of: 2) else {
            throw FirmwareResearchError.oddLengthForWordNormalization
        }
        var normalized = wordSwappedData
        for index in stride(from: 0, to: normalized.count, by: 2) {
            normalized.swapAt(index, index + 1)
        }
        try FirmwareContainer.require(Self.magic, in: normalized, at: 0)
        self.normalizedData = normalized
        self.codeWordCount = try FirmwareContainer.uint32BE(in: normalized, at: 0x0A)
        self.constantWordCount = try FirmwareContainer.uint16BE(in: normalized, at: 0x0E)
        self.mainWordAddress = try FirmwareContainer.uint16BE(in: normalized, at: 0x14)
        self.declaredFileWordCount = try FirmwareContainer.uint32BE(in: normalized, at: 0x22)
        guard normalized.count >= Self.headerLength,
              Int(declaredFileWordCount) == normalized.count / 2,
              Int(codeWordCount) <= (normalized.count - Self.headerLength) / 2,
              Int(constantWordCount) == (normalized.count - Self.headerLength) / 2 - Int(codeWordCount),
              Int(mainWordAddress) < Int(codeWordCount) else {
            throw FirmwareResearchError.invalidVMSections
        }
    }

    public var codeRange: Range<Int> {
        Self.headerLength..<(Self.headerLength + Int(codeWordCount) * 2)
    }

    public var constantRange: Range<Int> {
        codeRange.upperBound..<normalizedData.count
    }

    public var mainXAPOffset: Int {
        Int(mainWordAddress) * 2
    }

    public var candidateXAPBytes: [UInt8] {
        Array(normalizedData[codeRange])
    }
}

//
//  GRFTable.swift
//  RagnarokGRF
//
//  Created by Leon Li on 2026/12/15.
//

import Foundation

struct GRFTable: Sendable {
    let entries: [GRFEntry]
    let keys: [UInt16 : [UInt8]]

    init(from source: any ByteSource, header: GRFHeader) throws {
        switch header.version {
        case 0x100, 0x101, 0x102, 0x103:
            try self.init(v1From: source, header: header)
        case 0x200, 0x201:
            try self.init(v2From: source, header: header)
        case 0x300:
            try self.init(v3From: source, header: header)
        default:
            throw GRFError.invalidVersion(header.version)
        }
    }

    private init(v1From source: any ByteSource, header: GRFHeader) throws {
        let tableOffset = header.absoluteTableOffset
        guard tableOffset <= source.byteCount else {
            throw GRFError.dataCorrupted(Data())
        }

        let remaining = source.byteCount - tableOffset
        guard remaining <= UInt64(Int.max) else {
            throw GRFError.dataCorrupted(Data())
        }

        let data = try source.read(atOffset: tableOffset, count: Int(remaining))
        var entries: [GRFEntry] = []
        entries.reserveCapacity(Int(header.entryCount))

        var position = 0
        for _ in 0..<header.entryCount {
            guard position + 4 <= data.count else {
                throw GRFError.dataCorrupted(Data(data))
            }

            let fieldLength = Int(data.littleEndianUInt32(atOffset: position))
            position += 4

            guard fieldLength >= 0, position + fieldLength + 17 <= data.count else {
                throw GRFError.dataCorrupted(Data(data))
            }

            let decodedNameBytes: [UInt8]
            if header.version == 0x100 {
                guard let nullIndex = data[position..<(position + fieldLength)].firstIndex(of: 0) else {
                    throw GRFError.dataCorrupted(Data(data))
                }
                decodedNameBytes = data[position..<nullIndex].map { ($0 << 4) | ($0 >> 4) }
            } else {
                guard fieldLength >= 6 else {
                    throw GRFError.dataCorrupted(Data(data))
                }
                let encodedLength = fieldLength - 6
                let encodedSlice = Array(data[(position + 2)..<(position + 2 + encodedLength)])
                let decoded = DES.decodeFileName(encodedSlice)
                decodedNameBytes = Array(decoded.prefix(while: { $0 != 0 }))
            }

            position += fieldLength

            let rawCompressedSize = data.littleEndianUInt32(atOffset: position)
            let rawAlignedSize = data.littleEndianUInt32(atOffset: position + 4)
            let rawOriginalSize = data.littleEndianUInt32(atOffset: position + 8)
            var flags = GRFEntryFlags(rawValue: data[position + 12])
            let rawOffset = data.littleEndianUInt32(atOffset: position + 13)
            position += 17

            let name = String(koreanBytes: decodedNameBytes)
            let path = GRFPath(string: name)

            switch path.extension.lowercased() {
            case "act", "gat", "gnd", "str":
                flags.insert(.encryptHeader)
            default:
                flags.insert(.encryptMixed)
            }

            guard flags.contains(.file) || flags.contains(.encrypted) else {
                continue
            }

            let entry = GRFEntry(
                path: path,
                compressedSize: rawCompressedSize &- rawOriginalSize &- 715,
                alignedSize: rawAlignedSize &- 37579,
                originalSize: rawOriginalSize,
                flags: flags,
                offset: UInt64(rawOffset),
                rawName: flags.contains(.encrypted) ? decodedNameBytes : nil
            )
            entries.append(entry)
        }

        self.entries = entries
        self.keys = [:]
    }

    private init(v2From source: any ByteSource, header: GRFHeader) throws {
        let tableOffset = header.absoluteTableOffset
        let tableHeader = try source.read(atOffset: tableOffset, count: 8)
        let tableSizeCompressed = tableHeader.littleEndianUInt32(atOffset: 0)
        let tableSize = tableHeader.littleEndianUInt32(atOffset: 4)

        let compressedData = try source.read(atOffset: tableOffset + 8, count: Int(tableSizeCompressed))
        if compressedData.first == 0 {
            throw GRFError.unsupportedCompression(0)
        }

        var keys: [UInt16 : [UInt8]] = [:]
        if header.version == 0x201, tableOffset >= GRFHeader.size + 4 {
            if let sizeBytes = try? source.read(atOffset: tableOffset - 4, count: 4) {
                let keyBlockSize = UInt64(sizeBytes.littleEndianUInt32(atOffset: 0))
                if keyBlockSize > 0,
                   keyBlockSize <= UInt64(GRFKeyBlock.maxBlockSize),
                   tableOffset - 4 >= GRFHeader.size + keyBlockSize,
                   let keyBlockBytes = try? source.read(atOffset: tableOffset - 4 - keyBlockSize, count: Int(keyBlockSize)) {
                    keys = (try? GRFKeyBlock.decode(keyBlockBytes)) ?? [:]
                }
            }
        }

        let data = try Zlib.inflate(compressedData, capacity: Int(tableSize)).data
        try self.init(tableData: data, entryCount: header.entryCount, is64BitOffset: false, keys: keys)
    }

    private init(v3From source: any ByteSource, header: GRFHeader) throws {
        let tableOffset = header.absoluteTableOffset
        let tableHeader = try source.read(atOffset: tableOffset, count: 12)
        let keyBlockSize = UInt64(tableHeader.littleEndianUInt32(atOffset: 0))
        let tableSizeCompressed = tableHeader.littleEndianUInt32(atOffset: 4)
        let tableSize = tableHeader.littleEndianUInt32(atOffset: 8)

        let compressedData = try source.read(atOffset: tableOffset + 12, count: Int(tableSizeCompressed))
        if compressedData.first == 0 {
            throw GRFError.unsupportedCompression(0)
        }

        var keys: [UInt16 : [UInt8]] = [:]
        let keyBlockOffset = tableOffset + 12 + UInt64(tableSizeCompressed)
        if keyBlockSize > 0,
           keyBlockSize <= UInt64(GRFKeyBlock.maxBlockSize),
           keyBlockOffset <= source.byteCount,
           keyBlockSize <= source.byteCount - keyBlockOffset,
           let keyBlockBytes = try? source.read(atOffset: keyBlockOffset, count: Int(keyBlockSize)) {
            keys = (try? GRFKeyBlock.decode(keyBlockBytes)) ?? [:]
        }

        let data = try Zlib.inflate(compressedData, capacity: Int(tableSize)).data
        try self.init(tableData: data, entryCount: header.entryCount, is64BitOffset: true, keys: keys)
    }

    private init(tableData data: [UInt8], entryCount: UInt32, is64BitOffset: Bool, keys: [UInt16 : [UInt8]]) throws {
        var entries: [GRFEntry] = []
        entries.reserveCapacity(Int(entryCount))

        let metadataSize = is64BitOffset ? 21 : 17
        var position = 0

        for _ in 0..<entryCount {
            guard position < data.count, let nullIndex = data[position...].firstIndex(of: 0) else {
                throw GRFError.dataCorrupted(Data(data))
            }

            let nameBytes = data[position..<nullIndex]
            position = nullIndex + 1

            guard position + metadataSize <= data.count else {
                throw GRFError.dataCorrupted(Data(data))
            }

            let compressedSize = data.littleEndianUInt32(atOffset: position)
            let alignedSize = data.littleEndianUInt32(atOffset: position + 4)
            let originalSize = data.littleEndianUInt32(atOffset: position + 8)
            let flags = GRFEntryFlags(rawValue: data[position + 12])

            let offset: UInt64
            if is64BitOffset {
                offset = data.littleEndianUInt64(atOffset: position + 13)
            } else {
                offset = UInt64(data.littleEndianUInt32(atOffset: position + 13))
            }
            position += metadataSize

            guard flags.contains(.file) || flags.contains(.encrypted) else {
                continue
            }

            let name = String(koreanBytes: nameBytes)
            let path = GRFPath(string: name)

            let entry = GRFEntry(
                path: path,
                compressedSize: compressedSize,
                alignedSize: alignedSize,
                originalSize: originalSize,
                flags: flags,
                offset: offset,
                rawName: flags.contains(.encrypted) ? Array(nameBytes) : nil
            )
            entries.append(entry)
        }

        self.entries = entries
        self.keys = keys
    }
}

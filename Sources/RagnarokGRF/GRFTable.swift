//
//  GRFTable.swift
//  RagnarokGRF
//
//  Created by Leon Li on 2026/12/15.
//

import Foundation

struct GRFEntryFlags: OptionSet, Sendable {
    static let file          = GRFEntryFlags(rawValue: 0x01)
    static let encryptMixed  = GRFEntryFlags(rawValue: 0x02)
    static let encryptHeader = GRFEntryFlags(rawValue: 0x04)
    static let encrypted     = GRFEntryFlags(rawValue: 0x80)

    let rawValue: UInt8

    init(rawValue: UInt8) {
        self.rawValue = rawValue
    }
}

struct GRFEntry: Sendable {
    let path: GRFPath
    let compressedSize: UInt32
    let alignedSize: UInt32
    let originalSize: UInt32
    let flags: GRFEntryFlags
    let offset: UInt64
    let rawName: [UInt8]?

    func readData(from source: any GRFDataSource, keys: [UInt16 : [UInt8]]) throws -> Data {
        if flags.contains(.encrypted) {
            guard let rawName else {
                throw GRFError.invalidEncryptedEntry("Missing raw filename for encrypted entry: \(path.string)")
            }
            let data = try GRFEntryDecryptor.decrypt(
                entry: self,
                rawName: rawName,
                from: source,
                keys: keys
            )
            return Data(data)
        }

        let absoluteOffset = GRFHeader.size + offset
        var bytes = try source.read(atOffset: absoluteOffset, count: Int(alignedSize))

        if flags.contains(.encryptMixed) {
            DES.decodeMixed(&bytes, compressedSize: Int(compressedSize))
        } else if flags.contains(.encryptHeader) {
            DES.decodeHeader(&bytes)
        }

        if bytes.first == 0 {
            throw GRFError.unsupportedCompression(0)
        }

        let result = try Zlib.inflate(bytes, capacity: Int(originalSize))
        return Data(result.data)
    }
}

struct GRFTable: Sendable {
    let entries: [GRFEntry]
    let keys: [UInt16 : [UInt8]]

    init(from source: any GRFDataSource, header: GRFHeader) throws {
        switch header.version {
        case 0x100, 0x101, 0x102, 0x103:
            self.entries = try source.readV1Table(header: header)
            self.keys = [:]
        case 0x200, 0x201:
            let (entries, keys) = try source.readV2Table(header: header)
            self.entries = entries
            self.keys = keys
        case 0x300:
            let (entries, keys) = try source.readV3Table(header: header)
            self.entries = entries
            self.keys = keys
        default:
            throw GRFError.invalidVersion(header.version)
        }
    }
}

private extension GRFDataSource {
    func readV1Table(header: GRFHeader) throws -> [GRFEntry] {
        let tableOffset = header.absoluteTableOffset
        guard tableOffset <= byteCount else {
            throw GRFError.dataCorrupted(Data())
        }

        let remaining = byteCount - tableOffset
        guard remaining <= UInt64(Int.max) else {
            throw GRFError.dataCorrupted(Data())
        }

        let data = try read(atOffset: tableOffset, count: Int(remaining))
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

        return entries
    }

    func readV2Table(header: GRFHeader) throws -> ([GRFEntry], [UInt16 : [UInt8]]) {
        let tableOffset = header.absoluteTableOffset
        let tableHeader = try read(atOffset: tableOffset, count: 8)
        let tableSizeCompressed = tableHeader.littleEndianUInt32(atOffset: 0)
        let tableSize = tableHeader.littleEndianUInt32(atOffset: 4)

        let compressedData = try read(atOffset: tableOffset + 8, count: Int(tableSizeCompressed))
        if compressedData.first == 0 {
            throw GRFError.unsupportedCompression(0)
        }

        var keys: [UInt16 : [UInt8]] = [:]
        if header.version == 0x201, tableOffset >= GRFHeader.size + 4 {
            if let sizeBytes = try? read(atOffset: tableOffset - 4, count: 4) {
                let keyBlockSize = UInt64(sizeBytes.littleEndianUInt32(atOffset: 0))
                if keyBlockSize > 0,
                   keyBlockSize <= UInt64(GRFKeyBlock.maxBlockSize),
                   tableOffset - 4 >= GRFHeader.size + keyBlockSize,
                   let keyBlockBytes = try? read(atOffset: tableOffset - 4 - keyBlockSize, count: Int(keyBlockSize)) {
                    keys = (try? GRFKeyBlock.decode(keyBlockBytes)) ?? [:]
                }
            }
        }

        let data = try Zlib.inflate(compressedData, capacity: Int(tableSize)).data
        let entries = try data.parseCompressedEntries(entryCount: header.entryCount, is64BitOffset: false)
        return (entries, keys)
    }

    func readV3Table(header: GRFHeader) throws -> ([GRFEntry], [UInt16 : [UInt8]]) {
        let tableOffset = header.absoluteTableOffset
        let tableHeader = try read(atOffset: tableOffset, count: 12)
        let keyBlockSize = UInt64(tableHeader.littleEndianUInt32(atOffset: 0))
        let tableSizeCompressed = tableHeader.littleEndianUInt32(atOffset: 4)
        let tableSize = tableHeader.littleEndianUInt32(atOffset: 8)

        let compressedData = try read(atOffset: tableOffset + 12, count: Int(tableSizeCompressed))
        if compressedData.first == 0 {
            throw GRFError.unsupportedCompression(0)
        }

        var keys: [UInt16 : [UInt8]] = [:]
        let keyBlockOffset = tableOffset + 12 + UInt64(tableSizeCompressed)
        if keyBlockSize > 0,
           keyBlockSize <= UInt64(GRFKeyBlock.maxBlockSize),
           keyBlockOffset <= byteCount,
           keyBlockSize <= byteCount - keyBlockOffset,
           let keyBlockBytes = try? read(atOffset: keyBlockOffset, count: Int(keyBlockSize)) {
            keys = (try? GRFKeyBlock.decode(keyBlockBytes)) ?? [:]
        }

        let data = try Zlib.inflate(compressedData, capacity: Int(tableSize)).data
        let entries = try data.parseCompressedEntries(entryCount: header.entryCount, is64BitOffset: true)
        return (entries, keys)
    }
}

private extension [UInt8] {
    func parseCompressedEntries(entryCount: UInt32, is64BitOffset: Bool) throws -> [GRFEntry] {
        var entries: [GRFEntry] = []
        entries.reserveCapacity(Int(entryCount))

        let metadataSize = is64BitOffset ? 21 : 17
        var position = 0

        for _ in 0..<entryCount {
            guard position < count, let nullIndex = self[position...].firstIndex(of: 0) else {
                throw GRFError.dataCorrupted(Data(self))
            }

            let nameBytes = self[position..<nullIndex]
            position = nullIndex + 1

            guard position + metadataSize <= count else {
                throw GRFError.dataCorrupted(Data(self))
            }

            let compressedSize = littleEndianUInt32(atOffset: position)
            let alignedSize = littleEndianUInt32(atOffset: position + 4)
            let originalSize = littleEndianUInt32(atOffset: position + 8)
            let flags = GRFEntryFlags(rawValue: self[position + 12])

            let offset: UInt64
            if is64BitOffset {
                offset = littleEndianUInt64(atOffset: position + 13)
            } else {
                offset = UInt64(littleEndianUInt32(atOffset: position + 13))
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

        return entries
    }
}

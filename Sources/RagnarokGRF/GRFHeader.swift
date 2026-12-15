//
//  GRFHeader.swift
//  RagnarokGRF
//
//  Created by Leon Li on 2026/12/15.
//

import Foundation

struct GRFHeader: Sendable {
    static let size: UInt64 = 0x2E

    private static let eventHorizonSignature: [UInt8] = Array("Event Horizon\0".utf8)
    private static let masterOfMagicSignature: [UInt8] = Array("Master of Magic\0".utf8)

    let tableOffset: UInt64
    let entryCount: UInt32
    let version: UInt32

    var absoluteTableOffset: UInt64 {
        Self.size + tableOffset
    }

    init(from source: any GRFDataSource) throws {
        guard source.byteCount >= Self.size else {
            let prefix = try source.read(atOffset: 0, count: Int(min(source.byteCount, 16)))
            throw GRFError.invalidHeader(prefix)
        }

        let bytes = try source.read(atOffset: 0, count: Int(Self.size))

        if bytes.prefix(14).elementsEqual(Self.eventHorizonSignature) {
            let tableOffset = bytes.littleEndianUInt64(atOffset: 0x1E)
            let entryCount = bytes.littleEndianUInt32(atOffset: 0x26)
            let version = bytes.littleEndianUInt32(atOffset: 0x2A)

            guard version & 0xFF00 == 0x300 else {
                throw GRFError.invalidVersion(version)
            }

            self.tableOffset = tableOffset
            self.entryCount = entryCount
            self.version = version
        } else if bytes.prefix(16).elementsEqual(Self.masterOfMagicSignature) {
            let tableOffset = UInt64(bytes.littleEndianUInt32(atOffset: 0x1E))
            let seed = bytes.littleEndianUInt32(atOffset: 0x22)
            let rawEntryCount = bytes.littleEndianUInt32(atOffset: 0x26)
            let version = bytes.littleEndianUInt32(atOffset: 0x2A)

            let majorVersion = version & 0xFF00
            guard majorVersion == 0x100 || majorVersion == 0x200 else {
                throw GRFError.invalidVersion(version)
            }

            self.tableOffset = tableOffset
            self.entryCount = rawEntryCount &- seed &- 7
            self.version = version
        } else {
            throw GRFError.invalidHeader(Array(bytes[0..<16]))
        }
    }
}

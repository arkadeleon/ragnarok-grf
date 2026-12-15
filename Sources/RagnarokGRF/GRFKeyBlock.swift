//
//  GRFKeyBlock.swift
//  RagnarokGRF
//
//  Created by Leon Li on 2026/12/15.
//

import CRagnarokGRF

enum GRFKeyBlock {
    static let headerSize = 20
    static let recordSize = 64
    static let maxRecordCount = 65535
    static let maxBlockSize = headerSize + maxRecordCount * recordSize

    // SHA-256 of "uf8E8qAwHthrLxiS"
    private static let keyBlockDigest: [UInt8] = [
        0x52, 0xf0, 0xd2, 0x65, 0x25, 0x54, 0x0c, 0xd5, 0x5e, 0x2d, 0xa1, 0x3e, 0xe5, 0xc0, 0xdd, 0x3c,
        0x54, 0x7e, 0x56, 0xe2, 0x3a, 0x7b, 0x41, 0x7b, 0x2b, 0x02, 0x83, 0xc1, 0x7b, 0xea, 0x33, 0x94,
    ]

    /// Built-in default kRO keys used when the key block is unencrypted (`encrypted == 0`).
    static let defaultKeys: [UInt16 : [UInt8]] = [
        1: [
            0x2c, 0x94, 0x21, 0x96, 0x40, 0x67, 0x35, 0xfe, 0xd0, 0xc6, 0xfc, 0x9e,
            0x15, 0xb9, 0x48, 0x06, 0x17, 0x19, 0x6b, 0x53, 0x4e, 0xaf, 0x25, 0xac,
            0x03, 0x50, 0x81, 0xf2, 0xb6, 0xd4, 0xa3, 0x71, 0x51, 0xcd, 0xaf, 0x68,
            0x47, 0x78, 0x6d, 0xd3, 0xe4, 0x04, 0x03, 0x2f, 0x86, 0x03, 0x38, 0x3e,
            0xc7, 0x49, 0x20, 0x03, 0x8a, 0x9e, 0x63, 0x04, 0x07, 0x57, 0x7e, 0x0b,
        ],
        2: [
            0x2a, 0x08, 0xda, 0x55, 0x41, 0x0a, 0x5d, 0xd3, 0x4a, 0xb5, 0xc1, 0xa4,
            0x04, 0xb1, 0x67, 0xd9, 0xcd, 0x6b, 0x60, 0xe3, 0x49, 0xfa, 0x8a, 0x60,
            0x25, 0xbd, 0x0d, 0x28, 0x2c, 0x05, 0x50, 0xbd, 0x4c, 0x60, 0x67, 0x59,
            0xc3, 0xdc, 0x9e, 0xb2, 0x56, 0xb1, 0x45, 0x5b, 0x74, 0x3e, 0x81, 0xf9,
            0xbc, 0x8a, 0x06, 0x6e, 0x76, 0xb6, 0x05, 0x4f, 0x11, 0xc1, 0xa3, 0x01,
        ],
        3: [
            0x1e, 0x5a, 0xb5, 0x22, 0xd9, 0x73, 0x34, 0xc9, 0x9b, 0xe5, 0x41, 0x33,
            0x36, 0x17, 0x7a, 0xbe, 0x59, 0xe6, 0x77, 0x8c, 0xe6, 0xd5, 0x4a, 0xa3,
            0xdf, 0x2b, 0x26, 0x56, 0xb1, 0x80, 0xde, 0xfa, 0xe6, 0x7c, 0x0a, 0x11,
            0xf5, 0x54, 0xce, 0x76, 0x15, 0xbf, 0xe6, 0xc4, 0x13, 0x02, 0xfe, 0x05,
            0x9c, 0xe0, 0xec, 0x6f, 0x59, 0xec, 0x7e, 0xd3, 0x49, 0x3b, 0x3d, 0x93,
        ],
        4: [
            0x58, 0x15, 0x32, 0x06, 0x74, 0x9f, 0x6d, 0x2a, 0x33, 0xa2, 0x0d, 0x4e,
            0x51, 0xc7, 0xf5, 0x65, 0xb3, 0xc8, 0x04, 0xc8, 0xd7, 0x61, 0x71, 0x76,
            0x64, 0xdb, 0x6b, 0x81, 0xdd, 0xbf, 0x54, 0xe1, 0x4b, 0x07, 0x7c, 0x72,
            0x8b, 0xad, 0x59, 0x0a, 0x69, 0xe7, 0x6e, 0xa0, 0xd3, 0x80, 0x5c, 0xcb,
            0x17, 0x28, 0x35, 0xd2, 0x1a, 0xa6, 0xec, 0x46, 0xfd, 0x95, 0x29, 0x8c,
        ],
    ]

    static func decode(_ raw: [UInt8]) throws -> [UInt16 : [UInt8]] {
        if raw.isEmpty {
            return [:]
        }

        guard raw.count >= headerSize else {
            throw GRFError.invalidEncryptedEntry("Truncated GRF key block.")
        }

        let version = raw[0]
        let encrypted = raw[1]
        let size = Int(raw.littleEndianUInt32(atOffset: 0x0C))
        let checksum = raw.littleEndianUInt32(atOffset: 0x10)

        guard version <= 1 else {
            throw GRFError.invalidEncryptedEntry("Unsupported GRF key block version \(version).")
        }

        guard size > 0, size % recordSize == 0, size / recordSize <= maxRecordCount, size == raw.count - headerSize else {
            throw GRFError.invalidEncryptedEntry("Invalid GRF key block size.")
        }

        var records = Array(raw[headerSize..<(headerSize + size)])

        if encrypted == 0 {
            let count = min(defaultKeys.count, records.count / recordSize)
            for i in 0..<count {
                let id = UInt16(i + 1)
                records.setLittleEndianUInt32(UInt32(id), atOffset: i * recordSize)
                records.replaceSubrange((i * recordSize + 4)..<(i * recordSize + recordSize), with: defaultKeys[id]!)
            }

            guard grf_xxh32(records, records.count) == checksum else {
                throw GRFError.invalidEncryptedEntry("GRF default key block checksum mismatch.")
            }

            var keys: [UInt16 : [UInt8]] = [:]
            for i in 0..<count {
                let id = UInt16(i + 1)
                keys[id] = defaultKeys[id]
            }
            return keys
        }

        guard version == 1 && encrypted == 1 else {
            throw GRFError.invalidEncryptedEntry("Unsupported GRF key block format (version=\(version), encrypted=\(encrypted)).")
        }

        let cham = CHAM(key: Array(keyBlockDigest[0..<16]))
        try CipherMode.cbcDecrypt(
            &records,
            offset: 0,
            length: records.count,
            cipher: cham,
            iv: Array(keyBlockDigest[16..<32])
        )

        guard grf_xxh32(records, records.count) == checksum else {
            throw GRFError.invalidEncryptedEntry("GRF encrypted key block checksum mismatch.")
        }

        var keys: [UInt16 : [UInt8]] = [:]
        keys.reserveCapacity(records.count / recordSize)

        for offset in stride(from: 0, to: records.count, by: recordSize) {
            let rawID = records.littleEndianUInt32(atOffset: offset)
            guard rawID >= 1 && rawID <= UInt32(UInt16.max) else {
                throw GRFError.invalidEncryptedEntry("Invalid GRF key block record ID \(rawID).")
            }
            let id = UInt16(rawID)
            guard keys[id] == nil else {
                throw GRFError.invalidEncryptedEntry("Duplicate GRF key block record ID \(id).")
            }
            keys[id] = Array(records[(offset + 4)..<(offset + recordSize)])
        }

        return keys
    }
}

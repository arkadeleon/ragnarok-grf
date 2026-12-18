//
//  GRFEntry.swift
//  RagnarokGRF
//
//  Created by Leon Li on 2026/12/15.
//

import Foundation

struct GRFEntryFlags: OptionSet, Hashable, Sendable {
    static let file          = GRFEntryFlags(rawValue: 0x01)
    static let encryptMixed  = GRFEntryFlags(rawValue: 0x02)
    static let encryptHeader = GRFEntryFlags(rawValue: 0x04)
    static let encrypted     = GRFEntryFlags(rawValue: 0x80)

    let rawValue: UInt8

    init(rawValue: UInt8) {
        self.rawValue = rawValue
    }
}

public struct GRFEntry: Hashable, Sendable {
    public let path: GRFPath
    public let compressedSize: UInt32
    public let alignedSize: UInt32
    public let originalSize: UInt32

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

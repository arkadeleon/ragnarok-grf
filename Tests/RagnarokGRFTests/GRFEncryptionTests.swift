//
//  GRFEncryptionTests.swift
//  RagnarokGRFTests
//
//  Created by Leon Li on 2026/10/29.
//

import Foundation
import Testing
@testable import RagnarokGRF

// Test data source: https://github.com/Tokeiburu/GRFEditor/blob/master/Tests/fixtures/protected-grf.bin
@Test(arguments: [
    "raw-name",
    "zlib-rc6-footer",
    "lz4-aes-checksum",
    "threeway-partial",
    "body1-lz4",
    "boundary-1-143",
    "boundary-1-144",
    "boundary-1-1151",
    "boundary-1-1152",
    "boundary-1-1153",
    "boundary-5-129",
    "boundary-5-144",
    "boundary-5-1151",
    "boundary-5-1152",
    "boundary-5-1153",
    "boundary-7-143",
    "boundary-7-1153",
    "boundary-128-128",
    "boundary-128-144",
    "boundary-128-3199",
    "boundary-128-3200",
    "boundary-128-3201",
    "boundary-133-1151",
    "boundary-133-1152",
    "boundary-133-1153",
    "unsupported-body",     // Uses body cipher 0x006 (AES-CFB), which is now supported.
])
func encryptedEntryDecryption(tag: String) throws {
    let vector = try #require(try loadVectors()[tag])

    let keys = try GRFKeyBlock.decode(vector.keys)
    let output = try GRFEntryDecryptor.decryptPayload(
        vector.payload,
        rawName: vector.name,
        expectedSize: vector.size,
        keys: keys
    )
    #expect(output == vector.output)
}

@Test(arguments: [
    "unsupported-compression",
    "missing-key",
    "parameter-flags",
    "oversized-output",
    "padded-outside",
    "compressed-outside",
    "output-hash",
    "zlib-overrun",
    "zlib-truncated",
    "stored-short",
    "pkcs7-invalid",
    "footer-duplicate",
    "footer-zero",
    "footer-id-overflow",
])
func invalidEncryptedEntry(tag: String) throws {
    let vector = try #require(try loadVectors()[tag])

    #expect(throws: GRFError.self) {
        let keys = try GRFKeyBlock.decode(vector.keys)
        _ = try GRFEntryDecryptor.decryptPayload(
            vector.payload,
            rawName: vector.name,
            expectedSize: vector.size,
            keys: keys
        )
    }
}

private struct Vector {
    var name: [UInt8]
    var keys: [UInt8]
    var payload: [UInt8]
    var output: [UInt8]
    var size: Int
}

/// Reads the fixture: a record count, then five length-prefixed byte fields per record
/// (tag, filename, key block, payload, output) followed by the expected output size.
private func loadVectors() throws -> [String : Vector] {
    let resourceURL = Bundle.module.resourceURL!
    let data = try [UInt8](Data(contentsOf: resourceURL.appendingPathComponent("protected-grf.bin")))
    var position = 0

    func readInt32() -> Int {
        defer {
            position += 4
        }
        return Int(Int32(bitPattern: data.littleEndianUInt32(atOffset: position)))
    }

    func readBytes() -> [UInt8] {
        let count = readInt32()
        defer {
            position += count
        }
        return Array(data[position..<(position + count)])
    }

    var vectors: [String : Vector] = [:]
    for _ in 0..<readInt32() {
        let tag = String(decoding: readBytes(), as: UTF8.self)
        vectors[tag] = Vector(name: readBytes(), keys: readBytes(), payload: readBytes(), output: readBytes(), size: readInt32())
    }
    return vectors
}

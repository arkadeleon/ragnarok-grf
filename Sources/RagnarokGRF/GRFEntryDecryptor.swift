//
//  GRFEntryDecryptor.swift
//  RagnarokGRF
//
//  Created by Leon Li on 2026/12/15.
//

import CRagnarokGRF
import Foundation

enum GRFEntryDecryptor {
    static let headerSize = 104
    static let maxOutputSize = 256 * 1024 * 1024
    static let maxPackedSize = 258 * 1024 * 1024

    static let headerKey: [UInt8] = [
        0x56, 0xfd, 0x7e, 0x71, 0x2f, 0x6d, 0x36, 0xf5, 0x5c, 0xa5, 0x99, 0xe6, 0x7b, 0x18, 0x10, 0x7a,
    ]

    static let headerIV: [UInt8] = [
        0x4c, 0xe8, 0xa1, 0xae, 0x45, 0xb3, 0x21, 0x60, 0x7e, 0x4f, 0x26, 0xa4, 0xbb, 0x14, 0x0c, 0x96,
    ]

    static let threeWayHeaderKey: [UInt8] = [
        0xad, 0x61, 0xae, 0xda, 0xbf, 0x20, 0x3e, 0x1d, 0xfe, 0x1d, 0xb7, 0x2b,
    ]

    static let threeWayHeaderIV: [UInt8] = [
        0xa0, 0x95, 0xdf, 0xcf, 0xd0, 0x4b, 0x74, 0xdb, 0x02, 0x7e, 0xde, 0x09,
    ]

    private enum SubXorAlgorithm {
        case aesCBC
        case aesCFB
        case teaCFB
        case rc5OFB

        var blockSize: Int {
            switch self {
            case .aesCBC, .aesCFB: 16
            case .teaCFB, .rc5OFB: 8
            }
        }
    }

    private enum MaskSource {
        case byName
        case byHash
    }

    private struct SubXorSpec {
        let algorithm: SubXorAlgorithm
        let keyOffset: Int
        let ivOffset: Int
        let maskSource: MaskSource
        let maskIVOffset: Int
        let plainSize: Int
        let blockSize: Int
    }

    private enum BodySpec {
        case cham
        case segmentedAES(keyOffset: Int, ivOffset: Int, maskSource: MaskSource, maskIVOffset: Int)
        case segmentedRC6(keyOffset: Int, ivOffset: Int, maskSource: MaskSource, maskIVOffset: Int)
        case subXor(SubXorSpec)
    }

    private static let bodySpecs: [UInt16 : BodySpec] = [
        0x001: .cham,
        0x005: .subXor(SubXorSpec(algorithm: .aesCBC, keyOffset: 0, ivOffset: 16, maskSource: .byName, maskIVOffset: 0x30, plainSize: 0, blockSize: 1024)),
        0x006: .subXor(SubXorSpec(algorithm: .aesCFB, keyOffset: 16, ivOffset: 32, maskSource: .byName, maskIVOffset: 0x31, plainSize: 0, blockSize: 1024)),
        0x007: .subXor(SubXorSpec(algorithm: .aesCBC, keyOffset: 28, ivOffset: 44, maskSource: .byHash, maskIVOffset: 0x34, plainSize: 0, blockSize: 1024)),
        0x008: .subXor(SubXorSpec(algorithm: .aesCBC, keyOffset: 0, ivOffset: 16, maskSource: .byName, maskIVOffset: 0x32, plainSize: 1024, blockSize: 1024)),
        0x080: .segmentedAES(keyOffset: 44, ivOffset: 28, maskSource: .byHash, maskIVOffset: 0x31),
        0x085: .segmentedRC6(keyOffset: 24, ivOffset: 40, maskSource: .byName, maskIVOffset: 0x31),
        0x100: .subXor(SubXorSpec(algorithm: .teaCFB, keyOffset: 28, ivOffset: 44, maskSource: .byName, maskIVOffset: 0x31, plainSize: 1024, blockSize: 1024)),
        0x101: .subXor(SubXorSpec(algorithm: .rc5OFB, keyOffset: 16, ivOffset: 32, maskSource: .byName, maskIVOffset: 0x31, plainSize: 0, blockSize: 1024)),
        0x106: .subXor(SubXorSpec(algorithm: .teaCFB, keyOffset: 0, ivOffset: 32, maskSource: .byHash, maskIVOffset: 0x32, plainSize: 0, blockSize: 1024)),
        0x10D: .subXor(SubXorSpec(algorithm: .rc5OFB, keyOffset: 16, ivOffset: 0, maskSource: .byName, maskIVOffset: 0x32, plainSize: 2048, blockSize: 1024)),
    ]

    static func decrypt(
        entry: GRFEntry,
        rawName: [UInt8],
        from source: any GRFDataSource,
        keys: [UInt16 : [UInt8]]
    ) throws -> [UInt8] {
        guard entry.compressedSize >= UInt32(headerSize),
              entry.alignedSize >= entry.compressedSize,
              entry.alignedSize <= UInt32(maxPackedSize),
              entry.originalSize <= UInt32(maxOutputSize) else {
            throw GRFError.invalidEncryptedEntry("Invalid encrypted GRF entry metadata: \(entry.path.string)")
        }

        let absoluteOffset = GRFHeader.size + entry.offset
        guard absoluteOffset <= source.byteCount,
              UInt64(entry.alignedSize) <= source.byteCount - absoluteOffset else {
            throw GRFError.invalidEncryptedEntry("Encrypted GRF entry lies outside archive bounds: \(entry.path.string)")
        }

        let payload = try source.read(atOffset: absoluteOffset, count: Int(entry.compressedSize))
        return try decryptPayload(payload, rawName: rawName, expectedSize: Int(entry.originalSize), keys: keys)
    }

    static func decryptPayload(
        _ payload: [UInt8],
        rawName: [UInt8],
        expectedSize: Int,
        keys: [UInt16 : [UInt8]]
    ) throws -> [UInt8] {
        guard expectedSize >= 0 && expectedSize <= maxOutputSize else {
            throw GRFError.invalidEncryptedEntry("Encrypted GRF output size exceeds limit.")
        }

        let nameHash = xxh3_128(rawName)
        let header = try decodeHeader(payload, nameHash: nameHash)

        let cipher = header.littleEndianUInt16(atOffset: 8)
        let compression = header[10]
        let flags = header[11]
        let paddedSize = Int(header.littleEndianUInt32(atOffset: 12))
        let compressedSize = Int(header.littleEndianUInt32(atOffset: 16))
        let outputSize = Int(header.littleEndianUInt32(atOffset: 20))
        let outputHash = Array(header[24..<40])
        let keyID = header.littleEndianUInt32(atOffset: 40)

        guard outputSize == expectedSize && outputSize <= maxOutputSize else {
            throw GRFError.invalidEncryptedEntry("Encrypted GRF output size mismatch.")
        }

        guard paddedSize <= maxPackedSize && paddedSize <= payload.count - headerSize && compressedSize <= paddedSize else {
            throw GRFError.invalidEncryptedEntry("Encrypted GRF body size lies outside payload or exceeds limit.")
        }

        guard let spec = bodySpecs[cipher] else {
            throw GRFError.unsupportedCipher(cipher)
        }

        guard compression <= 2 else {
            throw GRFError.unsupportedCompression(compression)
        }

        guard flags & ~1 == 0 else {
            throw GRFError.invalidEncryptedEntry("Unsupported encrypted GRF parameter flags \(flags).")
        }

        let material: [UInt8]
        if keyID == 0 {
            material = Array(header[44..<104])
        } else if keyID <= UInt32(UInt16.max) {
            let keyIndex = UInt16(keyID)
            guard let key = keys[keyIndex], key.count == 60 else {
                throw GRFError.missingEncryptionKey(keyIndex)
            }
            material = key
        } else {
            throw GRFError.invalidEncryptedEntry("Invalid encrypted GRF key ID \(keyID).")
        }

        var parameters = material
        if flags & 1 != 0 {
            for i in 0..<60 {
                parameters[i] ^= outputHash[i % 16]
            }
        }

        let body: [UInt8]
        if compressedSize <= 128 {
            body = Array(payload[headerSize..<(headerSize + compressedSize)])
        } else {
            let prefix = Array(payload[headerSize..<(headerSize + 128)])
            let tailInput = Array(payload[(headerSize + 128)..<(headerSize + paddedSize)])
            let tailExpectedCount = compressedSize - 128

            let decryptedTail = try decryptBodyTail(
                spec: spec,
                tailInput: tailInput,
                expectedCount: tailExpectedCount,
                parameters: parameters,
                rawName: rawName,
                nameHash: nameHash,
                outputHash: outputHash,
                expectedOutputSize: expectedSize
            )
            body = prefix + decryptedTail
        }

        let output: [UInt8]
        switch compression {
        case 0:
            guard compressedSize == expectedSize else {
                throw GRFError.invalidEncryptedEntry("Encrypted GRF stored output size mismatch.")
            }
            output = Array(body.prefix(expectedSize))
        case 1:
            guard let result = try? Zlib.inflate(body, capacity: expectedSize),
                  result.consumed == compressedSize && result.data.count == expectedSize else {
                throw GRFError.invalidEncryptedEntry("Invalid encrypted GRF zlib stream.")
            }
            output = result.data
        case 2:
            output = try decodeLZ4(body, compressedSize: compressedSize, expectedSize: expectedSize)
        default:
            throw GRFError.unsupportedCompression(compression)
        }

        guard xxh3_128(output) == outputHash else {
            throw GRFError.invalidEncryptedEntry("Encrypted GRF output hash mismatch.")
        }

        return output
    }

    private static func decodeHeader(_ payload: [UInt8], nameHash: [UInt8]) throws -> [UInt8] {
        guard payload.count >= headerSize && payload[0] == 1 else {
            throw GRFError.invalidEncryptedEntry("Unsupported or truncated encrypted GRF header.")
        }

        var header = Array(payload[0..<headerSize])
        switch header[1] {
        case 0:
            break
        case 1:
            let aes = AES(key: headerKey)
            try CipherMode.cbcDecrypt(&header, offset: 8, length: 96, cipher: aes, iv: headerIV)
        case 2:
            let aes = AES(key: headerKey)
            try CipherMode.cbcDecrypt(&header, offset: 8, length: 96, cipher: aes, iv: nameHash)
        case 15:
            let aes = AES(key: headerKey)
            let checksumIV = xxh3_128(Array(header[4..<8]))
            try CipherMode.cbcDecrypt(&header, offset: 8, length: 96, cipher: aes, iv: checksumIV)
        case 113:
            let threeWay = ThreeWay(key: threeWayHeaderKey)
            try CipherMode.cfbDecrypt(&header, offset: 8, length: 96, cipher: threeWay, iv: threeWayHeaderIV)
        default:
            throw GRFError.invalidEncryptedEntry("Unsupported encrypted GRF header cipher \(header[1]).")
        }

        let checksum = header.littleEndianUInt32(atOffset: 4)
        let computed = header.withUnsafeBufferPointer { buffer in
            grf_xxh32(buffer.baseAddress! + 8, 96)
        }
        guard computed == checksum else {
            throw GRFError.invalidEncryptedEntry("Encrypted GRF header checksum mismatch.")
        }

        return header
    }

    private static func decryptBodyTail(
        spec: BodySpec,
        tailInput: [UInt8],
        expectedCount: Int,
        parameters: [UInt8],
        rawName: [UInt8],
        nameHash: [UInt8],
        outputHash: [UInt8],
        expectedOutputSize: Int
    ) throws -> [UInt8] {
        switch spec {
        case .cham:
            var data = tailInput
            let seededNameHash = xxh3_128(rawName, seed: UInt64(expectedOutputSize))
            let seed = UInt64(seededNameHash.littleEndianUInt32(atOffset: 8))
                | (UInt64(seededNameHash.littleEndianUInt32(atOffset: 12)) << 32)
            let key = xxh3_128(parameters, seed: seed)
            let length = data.count
            let fullLength = (length / 16) * 16

            let cham = CHAM(key: key)
            try CipherMode.cbcDecrypt(&data, offset: 0, length: min(fullLength, 1024), cipher: cham, iv: outputHash)

            var previous = outputHash
            var original = [UInt8](repeating: 0, count: 16)
            for position in stride(from: 0, to: fullLength, by: 16) {
                for i in 0..<16 {
                    original[i] = data[position + i]
                }
                for i in 0..<16 {
                    let rotated = (i + 12) % 16
                    data[position + i] = original[rotated] ^ seededNameHash[rotated] ^ previous[i]
                }
                for i in 0..<16 {
                    previous[i] = original[i]
                }
            }
            for i in 0..<(length - fullLength) {
                data[fullLength + i] ^= seededNameHash[i] ^ previous[i]
            }
            return Array(data.prefix(expectedCount))

        case .segmentedAES(let keyOffset, let ivOffset, let maskSource, let maskIVOffset):
            var data = tailInput
            let mask = computeMask(
                source: maskSource,
                nameHash: nameHash,
                outputHash: outputHash,
                iv: Array(parameters[maskIVOffset..<(maskIVOffset + 8)])
            )
            let length = data.count
            let start = length < 0xC00 ? 0 : 0x800
            let size = length < 0xC00 ? (length / 16) * 16 : 0x400

            let aes = AES(key: Array(parameters[keyOffset..<(keyOffset + 16)]))
            try CipherMode.cbcDecrypt(
                &data,
                offset: start,
                length: size,
                cipher: aes,
                iv: Array(parameters[ivOffset..<(ivOffset + 16)])
            )
            xorWithMask(&data, mask: mask)
            return Array(data.prefix(expectedCount))

        case .segmentedRC6(let keyOffset, let ivOffset, let maskSource, let maskIVOffset):
            var data = tailInput
            let mask = computeMask(
                source: maskSource,
                nameHash: nameHash,
                outputHash: outputHash,
                iv: Array(parameters[maskIVOffset..<(maskIVOffset + 8)])
            )
            let length = data.count
            let size = min((length / 16) * 16, 1024)

            let rc6 = RC6(key: Array(parameters[keyOffset..<(keyOffset + 16)]))
            try CipherMode.cfbDecrypt(
                &data,
                offset: 0,
                length: size,
                cipher: rc6,
                iv: Array(parameters[ivOffset..<(ivOffset + 16)])
            )
            xorWithMask(&data, mask: mask)
            return Array(data.prefix(expectedCount))

        case .subXor(let sub):
            return try decryptSubXorTail(
                spec: sub,
                tailInput: tailInput,
                expectedCount: expectedCount,
                parameters: parameters,
                nameHash: nameHash,
                outputHash: outputHash
            )
        }
    }

    private static func decryptSubXorTail(
        spec: SubXorSpec,
        tailInput: [UInt8],
        expectedCount: Int,
        parameters: [UInt8],
        nameHash: [UInt8],
        outputHash: [UInt8]
    ) throws -> [UInt8] {
        let mask = computeMask(
            source: spec.maskSource,
            nameHash: nameHash,
            outputHash: outputHash,
            iv: Array(parameters[spec.maskIVOffset..<(spec.maskIVOffset + 8)])
        )

        let cipherBlockSize = spec.algorithm.blockSize
        let encryptedSize = ((spec.blockSize / cipherBlockSize) + 1) * cipherBlockSize

        if tailInput.count <= spec.plainSize {
            guard tailInput.count == expectedCount else {
                throw GRFError.invalidEncryptedEntry("Encrypted GRF sub-XOR size mismatch.")
            }
            var output = tailInput
            xorWithMask(&output, mask: mask)
            return output
        }

        if tailInput.count <= spec.plainSize + encryptedSize {
            guard expectedCount >= spec.plainSize else {
                throw GRFError.invalidEncryptedEntry("Encrypted GRF sub-XOR expected size too small.")
            }

            var output = [UInt8]()
            output.reserveCapacity(expectedCount)

            if spec.plainSize > 0 {
                var plain = Array(tailInput[0..<spec.plainSize])
                xorWithMask(&plain, mask: mask)
                output.append(contentsOf: plain)
            }

            let encrypted = Array(tailInput[spec.plainSize...])
            let decrypted = try decryptSubXorBlock(encrypted, spec: spec, parameters: parameters)
            guard decrypted.count == expectedCount - spec.plainSize else {
                throw GRFError.invalidEncryptedEntry("Encrypted GRF sub-XOR unpadded block size mismatch.")
            }
            output.append(contentsOf: decrypted)
            return output
        }

        let restCount = tailInput.count - spec.plainSize - encryptedSize
        guard expectedCount == spec.plainSize + spec.blockSize + restCount else {
            throw GRFError.invalidEncryptedEntry("Encrypted GRF sub-XOR tail size mismatch.")
        }

        var output = [UInt8]()
        output.reserveCapacity(expectedCount)

        if spec.plainSize > 0 {
            var plain = Array(tailInput[0..<spec.plainSize])
            xorWithMask(&plain, mask: mask)
            output.append(contentsOf: plain)
        }

        let encrypted = Array(tailInput[spec.plainSize..<(spec.plainSize + encryptedSize)])
        let decrypted = try decryptSubXorBlock(encrypted, spec: spec, parameters: parameters)
        guard decrypted.count == spec.blockSize else {
            throw GRFError.invalidEncryptedEntry("Encrypted GRF sub-XOR middle block size mismatch.")
        }
        output.append(contentsOf: decrypted)

        var rest = Array(tailInput[(spec.plainSize + encryptedSize)...])
        xorWithMask(&rest, mask: mask)
        output.append(contentsOf: rest)
        return output
    }

    private static func decryptSubXorBlock(
        _ input: [UInt8],
        spec: SubXorSpec,
        parameters: [UInt8]
    ) throws -> [UInt8] {
        let key = Array(parameters[spec.keyOffset..<(spec.keyOffset + 16)])
        let ivLength = spec.algorithm.blockSize
        let iv = Array(parameters[spec.ivOffset..<(spec.ivOffset + ivLength)])

        switch spec.algorithm {
        case .aesCBC:
            return try CipherMode.cbcDecryptUnpadded(input, cipher: AES(key: key), iv: iv)
        case .aesCFB:
            return try CipherMode.cfbDecryptUnpadded(input, cipher: AES(key: key), iv: iv)
        case .teaCFB:
            return try CipherMode.cfbDecryptUnpadded(input, cipher: TEA(key: key), iv: iv)
        case .rc5OFB:
            return try CipherMode.ofbDecryptUnpadded(input, cipher: RC5(key: key), iv: iv)
        }
    }

    private static func computeMask(
        source: MaskSource,
        nameHash: [UInt8],
        outputHash: [UInt8],
        iv: [UInt8]
    ) -> [UInt8] {
        switch source {
        case .byName:
            IDEA(key: nameHash).mask(outputHash, iv: iv)
        case .byHash:
            IDEA(key: outputHash).mask(nameHash, iv: iv)
        }
    }

    private static func xorWithMask(_ data: inout [UInt8], mask: [UInt8]) {
        for i in 0..<data.count {
            data[i] ^= mask[i & 15]
        }
    }

    private static func decodeLZ4(_ body: [UInt8], compressedSize: Int, expectedSize: Int) throws -> [UInt8] {
        if expectedSize == 0 {
            guard compressedSize == 1 && body.first == 0 else {
                throw GRFError.invalidEncryptedEntry("Invalid encrypted GRF empty LZ4 block.")
            }
            return []
        }

        var output = [UInt8](repeating: 0, count: expectedSize)
        let written = body.withUnsafeBufferPointer { source in
            output.withUnsafeMutableBufferPointer { destination in
                grf_lz4_decompress(
                    source.baseAddress,
                    Int32(compressedSize),
                    destination.baseAddress,
                    Int32(expectedSize)
                )
            }
        }
        guard written == expectedSize else {
            throw GRFError.invalidEncryptedEntry("Invalid encrypted GRF LZ4 stream or output size mismatch.")
        }
        return output
    }

    /// XXH3-128 with low64 then high64, both little-endian.
    static func xxh3_128(_ data: [UInt8], seed: UInt64 = 0) -> [UInt8] {
        var hash = [UInt8](repeating: 0, count: 16)
        data.withUnsafeBytes { buffer in
            grf_xxh3_128(buffer.baseAddress, buffer.count, seed, &hash)
        }
        return hash
    }
}

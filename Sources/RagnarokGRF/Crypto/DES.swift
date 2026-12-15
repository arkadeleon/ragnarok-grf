//
//  DES.swift
//  RagnarokGRF
//
//  Created by Leon Li on 2020/5/5.
//

// Zero-allocation 1-round DES (compatible with official PakCipher).
// Reference: https://github.com/vthibault/roBrowser/blob/master/src/Loaders/GameFileDecrypt.js
enum DES {
    private static let initialPermutationTable: [UInt8] = [
        58, 50, 42, 34, 26, 18, 10,  2,
        60, 52, 44, 36, 28, 20, 12,  4,
        62, 54, 46, 38, 30, 22, 14,  6,
        64, 56, 48, 40, 32, 24, 16,  8,
        57, 49, 41, 33, 25, 17,  9,  1,
        59, 51, 43, 35, 27, 19, 11,  3,
        61, 53, 45, 37, 29, 21, 13,  5,
        63, 55, 47, 39, 31, 23, 15,  7,
    ]

    private static let finalPermutationTable: [UInt8] = [
        40,  8, 48, 16, 56, 24, 64, 32,
        39,  7, 47, 15, 55, 23, 63, 31,
        38,  6, 46, 14, 54, 22, 62, 30,
        37,  5, 45, 13, 53, 21, 61, 29,
        36,  4, 44, 12, 52, 20, 60, 28,
        35,  3, 43, 11, 51, 19, 59, 27,
        34,  2, 42, 10, 50, 18, 58, 26,
        33,  1, 41,  9, 49, 17, 57, 25,
    ]

    private static let transpositionTable: [UInt8] = [
        16,  7, 20, 21,
        29, 12, 28, 17,
         1, 15, 23, 26,
         5, 18, 31, 10,
         2,  8, 24, 14,
        32, 27,  3,  9,
        19, 13, 30,  6,
        22, 11,  4, 25,
    ]

    private static let substitutionBoxTable: [[UInt8]] = [
        [
            0xef, 0x03, 0x41, 0xfd, 0xd8, 0x74, 0x1e, 0x47,  0x26, 0xef, 0xfb, 0x22, 0xb3, 0xd8, 0x84, 0x1e,
            0x39, 0xac, 0xa7, 0x60, 0x62, 0xc1, 0xcd, 0xba,  0x5c, 0x96, 0x90, 0x59, 0x05, 0x3b, 0x7a, 0x85,
            0x40, 0xfd, 0x1e, 0xc8, 0xe7, 0x8a, 0x8b, 0x21,  0xda, 0x43, 0x64, 0x9f, 0x2d, 0x14, 0xb1, 0x72,
            0xf5, 0x5b, 0xc8, 0xb6, 0x9c, 0x37, 0x76, 0xec,  0x39, 0xa0, 0xa3, 0x05, 0x52, 0x6e, 0x0f, 0xd9,
        ],
        [
            0xa7, 0xdd, 0x0d, 0x78, 0x9e, 0x0b, 0xe3, 0x95,  0x60, 0x36, 0x36, 0x4f, 0xf9, 0x60, 0x5a, 0xa3,
            0x11, 0x24, 0xd2, 0x87, 0xc8, 0x52, 0x75, 0xec,  0xbb, 0xc1, 0x4c, 0xba, 0x24, 0xfe, 0x8f, 0x19,
            0xda, 0x13, 0x66, 0xaf, 0x49, 0xd0, 0x90, 0x06,  0x8c, 0x6a, 0xfb, 0x91, 0x37, 0x8d, 0x0d, 0x78,
            0xbf, 0x49, 0x11, 0xf4, 0x23, 0xe5, 0xce, 0x3b,  0x55, 0xbc, 0xa2, 0x57, 0xe8, 0x22, 0x74, 0xce,
        ],
        [
            0x2c, 0xea, 0xc1, 0xbf, 0x4a, 0x24, 0x1f, 0xc2,  0x79, 0x47, 0xa2, 0x7c, 0xb6, 0xd9, 0x68, 0x15,
            0x80, 0x56, 0x5d, 0x01, 0x33, 0xfd, 0xf4, 0xae,  0xde, 0x30, 0x07, 0x9b, 0xe5, 0x83, 0x9b, 0x68,
            0x49, 0xb4, 0x2e, 0x83, 0x1f, 0xc2, 0xb5, 0x7c,  0xa2, 0x19, 0xd8, 0xe5, 0x7c, 0x2f, 0x83, 0xda,
            0xf7, 0x6b, 0x90, 0xfe, 0xc4, 0x01, 0x5a, 0x97,  0x61, 0xa6, 0x3d, 0x40, 0x0b, 0x58, 0xe6, 0x3d,
        ],
        [
            0x4d, 0xd1, 0xb2, 0x0f, 0x28, 0xbd, 0xe4, 0x78,  0xf6, 0x4a, 0x0f, 0x93, 0x8b, 0x17, 0xd1, 0xa4,
            0x3a, 0xec, 0xc9, 0x35, 0x93, 0x56, 0x7e, 0xcb,  0x55, 0x20, 0xa0, 0xfe, 0x6c, 0x89, 0x17, 0x62,
            0x17, 0x62, 0x4b, 0xb1, 0xb4, 0xde, 0xd1, 0x87,  0xc9, 0x14, 0x3c, 0x4a, 0x7e, 0xa8, 0xe2, 0x7d,
            0xa0, 0x9f, 0xf6, 0x5c, 0x6a, 0x09, 0x8d, 0xf0,  0x0f, 0xe3, 0x53, 0x25, 0x95, 0x36, 0x28, 0xcb,
        ],
    ]

    private static let shuffleDecTable: [UInt8] = {
        var out = [UInt8](repeating: 0, count: 256)
        let pairs: [UInt8] = [0x00, 0x2b, 0x6c, 0x80, 0x01, 0x68, 0x48, 0x77, 0x60, 0xff, 0xb9, 0xc0, 0xfe, 0xeb]
        for i in 0..<256 {
            out[i] = UInt8(i)
        }
        for i in stride(from: 0, to: pairs.count, by: 2) {
            out[Int(pairs[i])] = pairs[i + 1]
            out[Int(pairs[i + 1])] = pairs[i]
        }
        return out
    }()

    static func decodeFileName(_ bytes: [UInt8]) -> [UInt8] {
        var result = bytes
        let blockCount = result.count >> 3
        for i in 0..<blockCount {
            let offset = i * 8
            nibbleSwap(&result, at: offset)
            decryptBlock(&result, at: offset)
        }
        return result
    }

    static func decodeHeader(_ data: inout [UInt8]) {
        let blockCount = min(20, data.count >> 3)
        for i in 0..<blockCount {
            decryptBlock(&data, at: i * 8)
        }
    }

    static func decodeMixed(_ data: inout [UInt8], compressedSize: Int) {
        let blockCount = data.count >> 3
        let digits = decimalDigits(of: compressedSize)

        let cycle = (digits < 3) ? 1
            : (digits < 5) ? digits + 1
            : (digits < 7) ? digits + 9
            :                digits + 15

        let headerBlocks = min(20, blockCount)
        for i in 0..<headerBlocks {
            decryptBlock(&data, at: i * 8)
        }

        var i = 20
        var j = 0
        while i < blockCount {
            if i % cycle == 0 {
                decryptBlock(&data, at: i * 8)
                i += 1
                continue
            }

            if j == 7 {
                shuffleDec(&data, at: i * 8)
                j = 0
            }

            i += 1
            j += 1
        }
    }

    private static func decimalDigits(of value: Int) -> Int {
        var n = value < 0 ? -value : value
        var count = 1
        while n >= 10 {
            n /= 10
            count += 1
        }
        return count
    }

    private static func decryptBlock(_ data: inout [UInt8], at index: Int) {
        var block: UInt64 = 0
        for i in 0..<8 {
            block = (block << 8) | UInt64(data[index + i])
        }

        block = permute64(block, table: initialPermutationTable)
        block = roundFunction(block)
        block = permute64(block, table: finalPermutationTable)

        for i in 0..<8 {
            data[index + i] = UInt8(truncatingIfNeeded: block >> (56 - i * 8))
        }
    }

    private static func permute64(_ input: UInt64, table: [UInt8]) -> UInt64 {
        var output: UInt64 = 0
        for i in 0..<64 {
            let srcBit = Int(table[i]) - 1
            let bit = (input >> (63 - srcBit)) & 1
            output |= bit << (63 - i)
        }
        return output
    }

    private static func roundFunction(_ block: UInt64) -> UInt64 {
        let left = UInt32(truncatingIfNeeded: block >> 32)
        let right = UInt32(truncatingIfNeeded: block)

        let r0 = UInt8(truncatingIfNeeded: right >> 24)
        let r1 = UInt8(truncatingIfNeeded: right >> 16)
        let r2 = UInt8(truncatingIfNeeded: right >> 8)
        let r3 = UInt8(truncatingIfNeeded: right)

        let e0 = Int(((r3 << 5) | (r0 >> 3)) & 0x3f)
        let e1 = Int(((r0 << 1) | (r1 >> 7)) & 0x3f)
        let e2 = Int(((r0 << 5) | (r1 >> 3)) & 0x3f)
        let e3 = Int(((r1 << 1) | (r2 >> 7)) & 0x3f)
        let e4 = Int(((r1 << 5) | (r2 >> 3)) & 0x3f)
        let e5 = Int(((r2 << 1) | (r3 >> 7)) & 0x3f)
        let e6 = Int(((r2 << 5) | (r3 >> 3)) & 0x3f)
        let e7 = Int(((r3 << 1) | (r0 >> 7)) & 0x3f)

        let s0 = (substitutionBoxTable[0][e0] & 0xf0) | (substitutionBoxTable[0][e1] & 0x0f)
        let s1 = (substitutionBoxTable[1][e2] & 0xf0) | (substitutionBoxTable[1][e3] & 0x0f)
        let s2 = (substitutionBoxTable[2][e4] & 0xf0) | (substitutionBoxTable[2][e5] & 0x0f)
        let s3 = (substitutionBoxTable[3][e6] & 0xf0) | (substitutionBoxTable[3][e7] & 0x0f)

        let sWord = (UInt32(s0) << 24) | (UInt32(s1) << 16) | (UInt32(s2) << 8) | UInt32(s3)

        var pWord: UInt32 = 0
        for i in 0..<32 {
            let srcBit = Int(transpositionTable[i]) - 1
            let bit = (sWord >> (31 - srcBit)) & 1
            pWord |= bit << (31 - i)
        }

        return (UInt64(left ^ pWord) << 32) | UInt64(right)
    }

    private static func shuffleDec(_ data: inout [UInt8], at index: Int) {
        let b0 = data[index + 0]
        let b1 = data[index + 1]
        let b2 = data[index + 2]
        let b3 = data[index + 3]
        let b4 = data[index + 4]
        let b5 = data[index + 5]
        let b6 = data[index + 6]
        let b7 = data[index + 7]

        data[index + 0] = b3
        data[index + 1] = b4
        data[index + 2] = b6
        data[index + 3] = b0
        data[index + 4] = b1
        data[index + 5] = b2
        data[index + 6] = b5
        data[index + 7] = shuffleDecTable[Int(b7)]
    }

    private static func nibbleSwap(_ data: inout [UInt8], at index: Int) {
        for i in 0..<8 {
            let byte = data[index + i]
            data[index + i] = (byte << 4) | (byte >> 4)
        }
    }
}

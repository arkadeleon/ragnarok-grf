//
//  DES.swift
//  RagnarokGRF
//
//  Created by Leon Li on 2020/5/5.
//

// 1-round zero-key DES used by legacy GRF entry decryption.
enum DES {
    private static let initialPermutation: [UInt8] = [
        58, 50, 42, 34, 26, 18, 10,  2,
        60, 52, 44, 36, 28, 20, 12,  4,
        62, 54, 46, 38, 30, 22, 14,  6,
        64, 56, 48, 40, 32, 24, 16,  8,
        57, 49, 41, 33, 25, 17,  9,  1,
        59, 51, 43, 35, 27, 19, 11,  3,
        61, 53, 45, 37, 29, 21, 13,  5,
        63, 55, 47, 39, 31, 23, 15,  7,
    ]

    private static let finalPermutation: [UInt8] = [
        40,  8, 48, 16, 56, 24, 64, 32,
        39,  7, 47, 15, 55, 23, 63, 31,
        38,  6, 46, 14, 54, 22, 62, 30,
        37,  5, 45, 13, 53, 21, 61, 29,
        36,  4, 44, 12, 52, 20, 60, 28,
        35,  3, 43, 11, 51, 19, 59, 27,
        34,  2, 42, 10, 50, 18, 58, 26,
        33,  1, 41,  9, 49, 17, 57, 25,
    ]

    private static let expansion: [UInt8] = [
        32,  1,  2,  3,  4,  5,
         4,  5,  6,  7,  8,  9,
         8,  9, 10, 11, 12, 13,
        12, 13, 14, 15, 16, 17,
        16, 17, 18, 19, 20, 21,
        20, 21, 22, 23, 24, 25,
        24, 25, 26, 27, 28, 29,
        28, 29, 30, 31, 32,  1,
    ]

    private static let roundPermutation: [UInt8] = [
        16,  7, 20, 21,
        29, 12, 28, 17,
         1, 15, 23, 26,
         5, 18, 31, 10,
         2,  8, 24, 14,
        32, 27,  3,  9,
        19, 13, 30,  6,
        22, 11,  4, 25,
    ]

    // Standard DES S-boxes (S1..S8) pre-indexed by direct 6-bit value (0..63).
    private static let substitution: [UInt8] = [
        // S1
        14,  0,  4, 15, 13,  7,  1,  4,  2, 14, 15,  2, 11, 13,  8,  1,
         3, 10, 10,  6,  6, 12, 12, 11,  5,  9,  9,  5,  0,  3,  7,  8,
         4, 15,  1, 12, 14,  8,  8,  2, 13,  4,  6,  9,  2,  1, 11,  7,
        15,  5, 12, 11,  9,  3,  7, 14,  3, 10, 10,  0,  5,  6,  0, 13,
        // S2
        15,  3,  1, 13,  8,  4, 14,  7,  6, 15, 11,  2,  3,  8,  4, 14,
         9, 12,  7,  0,  2,  1, 13, 10, 12,  6,  0,  9,  5, 11, 10,  5,
         0, 13, 14,  8,  7, 10, 11,  1, 10,  3,  4, 15, 13,  4,  1,  2,
         5, 11,  8,  6, 12,  7,  6, 12,  9,  0,  3,  5,  2, 14, 15,  9,
        // S3
        10, 13,  0,  7,  9,  0, 14,  9,  6,  3,  3,  4, 15,  6,  5, 10,
         1,  2, 13,  8, 12,  5,  7, 14, 11, 12,  4, 11,  2, 15,  8,  1,
        13,  1,  6, 10,  4, 13,  9,  0,  8,  6, 15,  9,  3,  8,  0,  7,
        11,  4,  1, 15,  2, 14, 12,  3,  5, 11, 10,  5, 14,  2,  7, 12,
        // S4
         7, 13, 13,  8, 14, 11,  3,  5,  0,  6,  6, 15,  9,  0, 10,  3,
         1,  4,  2,  7,  8,  2,  5, 12, 11,  1, 12, 10,  4, 14, 15,  9,
        10,  3,  6, 15,  9,  0,  0,  6, 12, 10, 11,  1,  7, 13, 13,  8,
        15,  9,  1,  4,  3,  5, 14, 11,  5, 12,  2,  7,  8,  2,  4, 14,
        // S5
         2, 14, 12, 11,  4,  2,  1, 12,  7,  4, 10,  7, 11, 13,  6,  1,
         8,  5,  5,  0,  3, 15, 15, 10, 13,  3,  0,  9, 14,  8,  9,  6,
         4, 11,  2,  8,  1, 12, 11,  7, 10,  1, 13, 14,  7,  2,  8, 13,
        15,  6,  9, 15, 12,  0,  5,  9,  6, 10,  3,  4,  0,  5, 14,  3,
        // S6
        12, 10,  1, 15, 10,  4, 15,  2,  9,  7,  2, 12,  6,  9,  8,  5,
         0,  6, 13,  1,  3, 13,  4, 14, 14,  0,  7, 11,  5,  3, 11,  8,
         9,  4, 14,  3, 15,  2,  5, 12,  2,  9,  8,  5, 12, 15,  3, 10,
         7, 11,  0, 14,  4,  1, 10,  7,  1,  6, 13,  0, 11,  8,  6, 13,
        // S7
         4, 13, 11,  0,  2, 11, 14,  7, 15,  4,  0,  9,  8,  1, 13, 10,
         3, 14, 12,  3,  9,  5,  7, 12,  5,  2, 10, 15,  6,  8,  1,  6,
         1,  6,  4, 11, 11, 13, 13,  8, 12,  1,  3,  4,  7, 10, 14,  7,
        10,  9, 15,  5,  6,  0,  8, 15,  0, 14,  5,  2,  9,  3,  2, 12,
        // S8
        13,  1,  2, 15,  8, 13,  4,  8,  6, 10, 15,  3, 11,  7,  1,  4,
        10, 12,  9,  5,  3,  6, 14, 11,  5,  0,  0, 14, 12,  9,  7,  2,
         7,  2, 11,  1,  4, 14,  1,  7,  9,  4, 12, 10, 14,  8,  2, 13,
         0, 15,  6, 12, 10,  9, 13,  0, 15,  3,  3,  5,  5,  6,  8, 11,
    ]

    static func decodeFileName(_ bytes: [UInt8]) -> [UInt8] {
        var result = bytes
        let blockCount = result.count >> 3
        for block in 0..<blockCount {
            let offset = block * 8
            swapNibbles(&result, atOffset: offset)
            decodeBlock(&result, atOffset: offset)
        }
        return result
    }

    static func decodeHeader(_ data: inout [UInt8]) {
        let blockCount = min(20, data.count >> 3)
        for block in 0..<blockCount {
            decodeBlock(&data, atOffset: block * 8)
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
        for block in 0..<headerBlocks {
            decodeBlock(&data, atOffset: block * 8)
        }

        var block = 20
        var shuffled = 0
        while block < blockCount {
            if block % cycle == 0 {
                decodeBlock(&data, atOffset: block * 8)
                block += 1
                continue
            }

            if shuffled == 7 {
                unshuffleBlock(&data, atOffset: block * 8)
                shuffled = 0
            }

            block += 1
            shuffled += 1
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

    private static func decodeBlock(_ data: inout [UInt8], atOffset offset: Int) {
        var block: UInt64 = 0
        for i in 0..<8 {
            block = (block << 8) | UInt64(data[offset + i])
        }

        block = permute64(block, table: initialPermutation)
        block = roundFunction(block)
        block = permute64(block, table: finalPermutation)

        for i in 0..<8 {
            data[offset + i] = UInt8(truncatingIfNeeded: block >> (56 - i * 8))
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

        var sWord: UInt32 = 0
        for box in 0..<8 {
            var index = 0
            for bitOffset in 0..<6 {
                let srcBit = Int(expansion[box * 6 + bitOffset])
                let bit = Int((right >> (32 - srcBit)) & 1)
                index = (index << 1) | bit
            }
            sWord = (sWord << 4) | UInt32(substitution[box * 64 + index])
        }

        var pWord: UInt32 = 0
        for i in 0..<32 {
            let srcBit = Int(roundPermutation[i]) - 1
            let bit = (sWord >> (31 - srcBit)) & 1
            pWord |= bit << (31 - i)
        }

        return (UInt64(left ^ pWord) << 32) | UInt64(right)
    }

    private static func unshuffleBlock(_ data: inout [UInt8], atOffset offset: Int) {
        let b0 = data[offset + 0]
        let b1 = data[offset + 1]
        let b2 = data[offset + 2]
        let b3 = data[offset + 3]
        let b4 = data[offset + 4]
        let b5 = data[offset + 5]
        let b6 = data[offset + 6]
        let b7 = data[offset + 7]

        data[offset + 0] = b3
        data[offset + 1] = b4
        data[offset + 2] = b6
        data[offset + 3] = b0
        data[offset + 4] = b1
        data[offset + 5] = b2
        data[offset + 6] = b5
        data[offset + 7] = substituteTailByte(b7)
    }

    private static func substituteTailByte(_ byte: UInt8) -> UInt8 {
        switch byte {
        case 0x00: 0x2b
        case 0x2b: 0x00
        case 0x01: 0x68
        case 0x68: 0x01
        case 0x48: 0x77
        case 0x77: 0x48
        case 0x60: 0xff
        case 0xff: 0x60
        case 0x6c: 0x80
        case 0x80: 0x6c
        case 0xb9: 0xc0
        case 0xc0: 0xb9
        case 0xeb: 0xfe
        case 0xfe: 0xeb
        default:   byte
        }
    }

    private static func swapNibbles(_ data: inout [UInt8], atOffset offset: Int) {
        for i in 0..<8 {
            let byte = data[offset + i]
            data[offset + i] = (byte << 4) | (byte >> 4)
        }
    }
}

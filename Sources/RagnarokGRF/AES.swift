//
//  AES.swift
//  RagnarokGRF
//
//  Created by Leon Li on 2026/10/29.
//

/// AES-128 decryption, only used on short blocks of protected GRF entries.
enum AES {
    private static let tables: (sbox: [UInt8], inverseSbox: [UInt8]) = {
        var sbox = [UInt8](repeating: 0, count: 256)
        var inverseSbox = [UInt8](repeating: 0, count: 256)

        // Walks the multiplicative group with generator 3 to compute GF(2^8) inverses.
        var p: UInt8 = 1
        var q: UInt8 = 1
        repeat {
            p = p ^ (p << 1) ^ (p & 0x80 != 0 ? 0x1b : 0)

            q ^= q << 1
            q ^= q << 2
            q ^= q << 4
            if q & 0x80 != 0 {
                q ^= 0x09
            }

            let x = q ^ rotateLeft(q, 1) ^ rotateLeft(q, 2) ^ rotateLeft(q, 3) ^ rotateLeft(q, 4)
            sbox[Int(p)] = x ^ 0x63
        } while p != 1
        sbox[0] = 0x63

        for i in 0..<256 {
            inverseSbox[Int(sbox[i])] = UInt8(i)
        }

        return (sbox, inverseSbox)
    }()

    static func decryptCBC(_ data: inout [UInt8], offset: Int, length: Int, key: [UInt8], iv: [UInt8]) {
        precondition(length % 16 == 0 && key.count == 16 && iv.count == 16)

        let roundKeys = expandKey(key)
        var previous = iv

        for position in stride(from: offset, to: offset + length, by: 16) {
            let encrypted = Array(data[position..<(position + 16)])
            let decrypted = decryptBlock(encrypted, roundKeys: roundKeys)
            for i in 0..<16 {
                data[position + i] = decrypted[i] ^ previous[i]
            }
            previous = encrypted
        }
    }

    private static func expandKey(_ key: [UInt8]) -> [UInt8] {
        let sbox = tables.sbox
        var roundKeys = key
        roundKeys.reserveCapacity(176)

        var rcon: UInt8 = 1
        while roundKeys.count < 176 {
            var word = Array(roundKeys[(roundKeys.count - 4)...])
            if roundKeys.count % 16 == 0 {
                word = [sbox[Int(word[1])] ^ rcon, sbox[Int(word[2])], sbox[Int(word[3])], sbox[Int(word[0])]]
                rcon = multiply(rcon, 2)
            }
            for i in 0..<4 {
                roundKeys.append(roundKeys[roundKeys.count - 16] ^ word[i])
            }
        }

        return roundKeys
    }

    private static func decryptBlock(_ block: [UInt8], roundKeys: [UInt8]) -> [UInt8] {
        let inverseSbox = tables.inverseSbox
        var state = block

        addRoundKey(&state, roundKeys, round: 10)
        for round in stride(from: 9, through: 0, by: -1) {
            // Inverse ShiftRows: row r rotates right by r. State is column-major.
            let shifted = state
            for column in 0..<4 {
                for row in 0..<4 {
                    state[row + 4 * ((column + row) % 4)] = inverseSbox[Int(shifted[row + 4 * column])]
                }
            }

            addRoundKey(&state, roundKeys, round: round)

            if round > 0 {
                for column in 0..<4 {
                    let a0 = state[4 * column]
                    let a1 = state[4 * column + 1]
                    let a2 = state[4 * column + 2]
                    let a3 = state[4 * column + 3]
                    state[4 * column]     = multiply(a0, 14) ^ multiply(a1, 11) ^ multiply(a2, 13) ^ multiply(a3, 9)
                    state[4 * column + 1] = multiply(a0, 9) ^ multiply(a1, 14) ^ multiply(a2, 11) ^ multiply(a3, 13)
                    state[4 * column + 2] = multiply(a0, 13) ^ multiply(a1, 9) ^ multiply(a2, 14) ^ multiply(a3, 11)
                    state[4 * column + 3] = multiply(a0, 11) ^ multiply(a1, 13) ^ multiply(a2, 9) ^ multiply(a3, 14)
                }
            }
        }

        return state
    }

    private static func addRoundKey(_ state: inout [UInt8], _ roundKeys: [UInt8], round: Int) {
        for i in 0..<16 {
            state[i] ^= roundKeys[round * 16 + i]
        }
    }

    private static func multiply(_ a: UInt8, _ b: UInt8) -> UInt8 {
        var a = a
        var b = b
        var result: UInt8 = 0
        while b != 0 {
            if b & 1 != 0 {
                result ^= a
            }
            a = (a << 1) ^ (a & 0x80 != 0 ? 0x1b : 0)
            b >>= 1
        }
        return result
    }

    private static func rotateLeft(_ value: UInt8, _ count: UInt8) -> UInt8 {
        (value << count) | (value >> (8 - count))
    }
}

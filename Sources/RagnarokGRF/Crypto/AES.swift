//
//  AES.swift
//  RagnarokGRF
//
//  Created by Leon Li on 2026/10/29.
//

/// AES-128 block cipher supporting both forward encryption and inverse decryption.
struct AES: BlockCipher {
    let blockSize = 16

    private let roundKeys: [UInt8]

    private static let tables: (sbox: [UInt8], inverseSbox: [UInt8]) = {
        var sbox = [UInt8](repeating: 0, count: 256)
        var inverseSbox = [UInt8](repeating: 0, count: 256)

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

            let x = q ^ q.rotatedLeft(by: 1) ^ q.rotatedLeft(by: 2) ^ q.rotatedLeft(by: 3) ^ q.rotatedLeft(by: 4)
            sbox[Int(p)] = x ^ 0x63
        } while p != 1
        sbox[0] = 0x63

        for i in 0..<256 {
            inverseSbox[Int(sbox[i])] = UInt8(i)
        }

        return (sbox, inverseSbox)
    }()

    init(key: [UInt8]) {
        precondition(key.count == 16)

        let sbox = Self.tables.sbox
        var roundKeys = key
        roundKeys.reserveCapacity(176)

        var rcon: UInt8 = 1
        while roundKeys.count < 176 {
            var w0 = roundKeys[roundKeys.count - 4]
            var w1 = roundKeys[roundKeys.count - 3]
            var w2 = roundKeys[roundKeys.count - 2]
            var w3 = roundKeys[roundKeys.count - 1]

            if roundKeys.count % 16 == 0 {
                let t0 = sbox[Int(w1)] ^ rcon
                let t1 = sbox[Int(w2)]
                let t2 = sbox[Int(w3)]
                let t3 = sbox[Int(w0)]
                w0 = t0; w1 = t1; w2 = t2; w3 = t3
                rcon = rcon.gfMultiplied(by: 2)
            }

            let base = roundKeys.count - 16
            roundKeys.append(roundKeys[base] ^ w0)
            roundKeys.append(roundKeys[base + 1] ^ w1)
            roundKeys.append(roundKeys[base + 2] ^ w2)
            roundKeys.append(roundKeys[base + 3] ^ w3)
        }

        self.roundKeys = roundKeys
    }

    func encryptBlock(_ input: UnsafePointer<UInt8>, into output: UnsafeMutablePointer<UInt8>) {
        let sbox = Self.tables.sbox
        var state = [UInt8](repeating: 0, count: 16)
        var shifted = [UInt8](repeating: 0, count: 16)

        for i in 0..<16 {
            state[i] = input[i] ^ roundKeys[i]
        }

        for round in 1...10 {
            // SubBytes + ShiftRows (column-major: row r shifts left by r).
            for column in 0..<4 {
                for row in 0..<4 {
                    shifted[row + 4 * column] = sbox[Int(state[row + 4 * ((column + row) % 4)])]
                }
            }

            if round < 10 {
                for column in 0..<4 {
                    let a0 = shifted[4 * column]
                    let a1 = shifted[4 * column + 1]
                    let a2 = shifted[4 * column + 2]
                    let a3 = shifted[4 * column + 3]
                    state[4 * column]     = a0.gfMultiplied(by: 2) ^ a1.gfMultiplied(by: 3) ^ a2 ^ a3
                    state[4 * column + 1] = a0 ^ a1.gfMultiplied(by: 2) ^ a2.gfMultiplied(by: 3) ^ a3
                    state[4 * column + 2] = a0 ^ a1 ^ a2.gfMultiplied(by: 2) ^ a3.gfMultiplied(by: 3)
                    state[4 * column + 3] = a0.gfMultiplied(by: 3) ^ a1 ^ a2 ^ a3.gfMultiplied(by: 2)
                }
            } else {
                state = shifted
            }

            let keyOffset = round * 16
            for i in 0..<16 {
                state[i] ^= roundKeys[keyOffset + i]
            }
        }

        for i in 0..<16 {
            output[i] = state[i]
        }
    }

    func decryptBlock(_ input: UnsafePointer<UInt8>, into output: UnsafeMutablePointer<UInt8>) {
        let inverseSbox = Self.tables.inverseSbox
        var state = [UInt8](repeating: 0, count: 16)
        var shifted = [UInt8](repeating: 0, count: 16)

        for i in 0..<16 {
            state[i] = input[i] ^ roundKeys[160 + i]
        }

        for round in stride(from: 9, through: 0, by: -1) {
            // Inverse ShiftRows + Inverse SubBytes (row r rotates right by r).
            for column in 0..<4 {
                for row in 0..<4 {
                    shifted[row + 4 * ((column + row) % 4)] = inverseSbox[Int(state[row + 4 * column])]
                }
            }

            let keyOffset = round * 16
            for i in 0..<16 {
                shifted[i] ^= roundKeys[keyOffset + i]
            }

            if round > 0 {
                for column in 0..<4 {
                    let a0 = shifted[4 * column]
                    let a1 = shifted[4 * column + 1]
                    let a2 = shifted[4 * column + 2]
                    let a3 = shifted[4 * column + 3]
                    state[4 * column]     = a0.gfMultiplied(by: 14) ^ a1.gfMultiplied(by: 11) ^ a2.gfMultiplied(by: 13) ^ a3.gfMultiplied(by: 9)
                    state[4 * column + 1] = a0.gfMultiplied(by: 9)  ^ a1.gfMultiplied(by: 14) ^ a2.gfMultiplied(by: 11) ^ a3.gfMultiplied(by: 13)
                    state[4 * column + 2] = a0.gfMultiplied(by: 13) ^ a1.gfMultiplied(by: 9)  ^ a2.gfMultiplied(by: 14) ^ a3.gfMultiplied(by: 11)
                    state[4 * column + 3] = a0.gfMultiplied(by: 11) ^ a1.gfMultiplied(by: 13) ^ a2.gfMultiplied(by: 9)  ^ a3.gfMultiplied(by: 14)
                }
            } else {
                state = shifted
            }
        }

        for i in 0..<16 {
            output[i] = state[i]
        }
    }
}

private extension UInt8 {
    func gfMultiplied(by other: UInt8) -> UInt8 {
        var a = self
        var b = other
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
}

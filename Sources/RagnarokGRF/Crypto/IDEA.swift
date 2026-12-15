//
//  IDEA.swift
//  RagnarokGRF
//
//  Created by Leon Li on 2026/12/15.
//

/// IDEA 64-bit block encryptor used to derive 16-byte XOR masks via CBC encryption.
struct IDEA: BlockEncryptor {
    let blockSize = 8

    private let keys: [UInt16]

    init(key: [UInt8]) {
        precondition(key.count == 16)
        var value = key
        var expanded = [UInt16](repeating: 0, count: 52)

        for i in 0..<52 {
            if i > 0 && i % 8 == 0 {
                // Rotate the 128-bit big-endian key left by 25 bits.
                var rotated = [UInt8](repeating: 0, count: 16)
                for j in 0..<16 {
                    rotated[j] = (value[(j + 3) % 16] << 1) | (value[(j + 4) % 16] >> 7)
                }
                value = rotated
            }
            let offset = (i % 8) * 2
            expanded[i] = (UInt16(value[offset]) << 8) | UInt16(value[offset + 1])
        }

        self.keys = expanded
    }

    func encryptBlock(_ input: UnsafePointer<UInt8>, into output: UnsafeMutablePointer<UInt8>) {
        var a = (UInt16(input[0]) << 8) | UInt16(input[1])
        var b = (UInt16(input[2]) << 8) | UInt16(input[3])
        var c = (UInt16(input[4]) << 8) | UInt16(input[5])
        var d = (UInt16(input[6]) << 8) | UInt16(input[7])

        for i in stride(from: 0, to: 48, by: 6) {
            a = multiply(a, keys[i])
            b &+= keys[i + 1]
            c &+= keys[i + 2]
            d = multiply(d, keys[i + 3])
            let e = multiply(a ^ c, keys[i + 4])
            let f = multiply((b ^ d) &+ e, keys[i + 5])
            let g = e &+ f
            let oldB = b
            a ^= f
            b = c ^ f
            c = oldB ^ g
            d ^= g
        }

        let w0 = multiply(a, keys[48])
        let w1 = c &+ keys[49]
        let w2 = b &+ keys[50]
        let w3 = multiply(d, keys[51])

        output[0] = UInt8(w0 >> 8)
        output[1] = UInt8(truncatingIfNeeded: w0)
        output[2] = UInt8(w1 >> 8)
        output[3] = UInt8(truncatingIfNeeded: w1)
        output[4] = UInt8(w2 >> 8)
        output[5] = UInt8(truncatingIfNeeded: w2)
        output[6] = UInt8(w3 >> 8)
        output[7] = UInt8(truncatingIfNeeded: w3)
    }

    func mask(_ input: [UInt8], iv: [UInt8]) -> [UInt8] {
        CipherMode.cbcEncrypt(input, cipher: self, iv: iv)
    }

    private func multiply(_ a: UInt16, _ b: UInt16) -> UInt16 {
        let left: UInt64 = a == 0 ? 65536 : UInt64(a)
        let right: UInt64 = b == 0 ? 65536 : UInt64(b)
        return UInt16(truncatingIfNeeded: (left * right) % 65537)
    }
}

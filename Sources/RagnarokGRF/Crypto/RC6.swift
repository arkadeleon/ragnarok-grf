//
//  RC6.swift
//  RagnarokGRF
//
//  Created by Leon Li on 2026/12/15.
//

/// RC6-32/20 128-bit block encryptor.
struct RC6: BlockEncryptor {
    let blockSize = 16

    private let sTable: [UInt32]

    init(key: [UInt8]) {
        precondition(key.count == 16)

        var words = [
            key.littleEndianUInt32(atOffset: 0),
            key.littleEndianUInt32(atOffset: 4),
            key.littleEndianUInt32(atOffset: 8),
            key.littleEndianUInt32(atOffset: 12),
        ]

        var table = [UInt32](repeating: 0, count: 44)
        table[0] = 0xB7E15163
        for i in 1..<44 {
            table[i] = table[i - 1] &+ 0x9E3779B9
        }

        var a: UInt32 = 0
        var b: UInt32 = 0
        for h in 0..<132 {
            let i = h % 44
            let j = h % 4
            a = (table[i] &+ a &+ b).rotatedLeft(by: 3)
            table[i] = a
            b = (words[j] &+ a &+ b).rotatedLeft(by: Int((a &+ b) & 31))
            words[j] = b
        }

        self.sTable = table
    }

    func encryptBlock(_ input: UnsafePointer<UInt8>, into output: UnsafeMutablePointer<UInt8>) {
        var a = input.littleEndianUInt32(atOffset: 0)
        var b = input.littleEndianUInt32(atOffset: 4) &+ sTable[0]
        var c = input.littleEndianUInt32(atOffset: 8)
        var d = input.littleEndianUInt32(atOffset: 12) &+ sTable[1]

        for i in 1...20 {
            let t = (b &* (b &* 2 &+ 1)).rotatedLeft(by: 5)
            let u = (d &* (d &* 2 &+ 1)).rotatedLeft(by: 5)
            a = (a ^ t).rotatedLeft(by: Int(u & 31)) &+ sTable[2 * i]
            c = (c ^ u).rotatedLeft(by: Int(t & 31)) &+ sTable[2 * i + 1]
            (a, b, c, d) = (b, c, d, a)
        }

        output.setLittleEndianUInt32(a &+ sTable[42], atOffset: 0)
        output.setLittleEndianUInt32(b, atOffset: 4)
        output.setLittleEndianUInt32(c &+ sTable[43], atOffset: 8)
        output.setLittleEndianUInt32(d, atOffset: 12)
    }
}

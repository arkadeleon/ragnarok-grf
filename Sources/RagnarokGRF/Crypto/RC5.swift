//
//  RC5.swift
//  RagnarokGRF
//
//  Created by Leon Li on 2026/12/15.
//

/// RC5-32/20 64-bit block encryptor (matching official kRO GPakEx::RC5).
struct RC5: BlockEncryptor {
    static let defaultRounds = 20

    let blockSize = 8

    private let rounds: Int
    private let sTable: [UInt32]

    init(key: [UInt8], rounds: Int = defaultRounds) {
        precondition(key.count == 16)
        self.rounds = rounds

        let tableCount = 2 * (rounds + 1)
        var words = [
            key.littleEndianUInt32(atOffset: 0),
            key.littleEndianUInt32(atOffset: 4),
            key.littleEndianUInt32(atOffset: 8),
            key.littleEndianUInt32(atOffset: 12),
        ]

        var table = [UInt32](repeating: 0, count: tableCount)
        table[0] = 0xB7E15163
        for i in 1..<tableCount {
            table[i] = table[i - 1] &+ 0x9E3779B9
        }

        var a: UInt32 = 0
        var b: UInt32 = 0
        let iterations = 3 * max(tableCount, 4)
        for h in 0..<iterations {
            let i = h % tableCount
            let j = h % 4
            a = (table[i] &+ a &+ b).rotatedLeft(by: 3)
            table[i] = a
            b = (words[j] &+ a &+ b).rotatedLeft(by: Int((a &+ b) & 31))
            words[j] = b
        }

        self.sTable = table
    }

    func encryptBlock(_ input: UnsafePointer<UInt8>, into output: UnsafeMutablePointer<UInt8>) {
        var a = input.littleEndianUInt32(atOffset: 0) &+ sTable[0]
        var b = input.littleEndianUInt32(atOffset: 4) &+ sTable[1]

        for i in 1...rounds {
            a = (a ^ b).rotatedLeft(by: Int(b & 31)) &+ sTable[2 * i]
            b = (b ^ a).rotatedLeft(by: Int(a & 31)) &+ sTable[2 * i + 1]
        }

        output.setLittleEndianUInt32(a, atOffset: 0)
        output.setLittleEndianUInt32(b, atOffset: 4)
    }
}

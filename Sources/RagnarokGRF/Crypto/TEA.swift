//
//  TEA.swift
//  RagnarokGRF
//
//  Created by Leon Li on 2026/12/15.
//

/// TEA 32-round (16-cycle) 64-bit block encryptor (matching official kRO GPakEx::TEA).
struct TEA: BlockEncryptor {
    let blockSize = 8

    private let k0: UInt32
    private let k1: UInt32
    private let k2: UInt32
    private let k3: UInt32

    init(key: [UInt8]) {
        precondition(key.count == 16)

        self.k0 = key.bigEndianUInt32(atOffset: 0)
        self.k1 = key.bigEndianUInt32(atOffset: 4)
        self.k2 = key.bigEndianUInt32(atOffset: 8)
        self.k3 = key.bigEndianUInt32(atOffset: 12)
    }

    func encryptBlock(_ input: UnsafePointer<UInt8>, into output: UnsafeMutablePointer<UInt8>) {
        var y = input.bigEndianUInt32(atOffset: 0)
        var z = input.bigEndianUInt32(atOffset: 4)
        var sum: UInt32 = 0
        let delta: UInt32 = 0x9E3779B9

        for _ in 0..<16 {
            sum &+= delta
            y &+= ((z << 4) &+ k0) ^ (z &+ sum) ^ ((z >> 5) &+ k1)
            z &+= ((y << 4) &+ k2) ^ (y &+ sum) ^ ((y >> 5) &+ k3)
        }

        output.setBigEndianUInt32(y, atOffset: 0)
        output.setBigEndianUInt32(z, atOffset: 4)
    }
}

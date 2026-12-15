//
//  ThreeWay.swift
//  RagnarokGRF
//
//  Created by Leon Li on 2026/12/15.
//

/// ThreeWay 11-round 96-bit block encryptor.
struct ThreeWay: BlockEncryptor {
    let blockSize = 12

    private let k0: UInt32
    private let k1: UInt32
    private let k2: UInt32

    init(key: [UInt8]) {
        precondition(key.count == 12)
        self.k0 = key.bigEndianUInt32(atOffset: 0)
        self.k1 = key.bigEndianUInt32(atOffset: 4)
        self.k2 = key.bigEndianUInt32(atOffset: 8)
    }

    func encryptBlock(_ input: UnsafePointer<UInt8>, into output: UnsafeMutablePointer<UInt8>) {
        var a = input.bigEndianUInt32(atOffset: 0)
        var b = input.bigEndianUInt32(atOffset: 4)
        var c = input.bigEndianUInt32(atOffset: 8)
        var rc: UInt32 = 0x0B0B

        for _ in 0..<11 {
            a ^= k0 ^ (rc << 16)
            b ^= k1
            c ^= k2 ^ rc
            theta(&a, &b, &c)
            let u = a.rotatedLeft(by: 22)
            let v = c.rotatedLeft(by: 1)
            a = (u ^ (b | ~v)).rotatedLeft(by: 1)
            c = (v ^ (u | ~b)).rotatedLeft(by: 22)
            b ^= v | ~u
            rc <<= 1
            if rc & 0x10000 != 0 {
                rc ^= 0x11011
            }
        }

        a ^= k0 ^ (rc << 16)
        b ^= k1
        c ^= k2 ^ rc
        theta(&a, &b, &c)

        output.setBigEndianUInt32(a, atOffset: 0)
        output.setBigEndianUInt32(b, atOffset: 4)
        output.setBigEndianUInt32(c, atOffset: 8)
    }

    private func theta(_ a: inout UInt32, _ b: inout UInt32, _ c: inout UInt32) {
        let mix = (a ^ b ^ c).rotatedLeft(by: 16) ^ (a ^ b ^ c).rotatedLeft(by: 8)
        let u = (a << 24) ^ (c >> 8) ^ (b << 8) ^ (a >> 24)
        let v = (b << 24) ^ (a >> 8) ^ (c << 8) ^ (b >> 24)
        a ^= mix ^ u
        b ^= mix ^ v
        c ^= mix ^ (u >> 16) ^ (v << 16)
    }
}

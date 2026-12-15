//
//  CHAM.swift
//  RagnarokGRF
//
//  Created by Leon Li on 2026/12/15.
//

/// CHAM-128/128 80-round block decryptor (big-endian words).
struct CHAM: BlockDecryptor {
    let blockSize = 16

    private let roundKeys: [UInt32]

    init(key: [UInt8]) {
        precondition(key.count == 16)

        var keys = [UInt32](repeating: 0, count: 8)
        for i in 0..<4 {
            let value = key.bigEndianUInt32(atOffset: i * 4)
            keys[i] = value ^ value.rotatedLeft(by: 1) ^ value.rotatedLeft(by: 8)
            keys[(i + 4) ^ 1] = value ^ value.rotatedLeft(by: 1) ^ value.rotatedLeft(by: 11)
        }
        self.roundKeys = keys
    }

    func decryptBlock(_ input: UnsafePointer<UInt8>, into output: UnsafeMutablePointer<UInt8>) {
        var w0 = input.bigEndianUInt32(atOffset: 0)
        var w1 = input.bigEndianUInt32(atOffset: 4)
        var w2 = input.bigEndianUInt32(atOffset: 8)
        var w3 = input.bigEndianUInt32(atOffset: 12)

        for round in stride(from: 79, through: 0, by: -1) {
            let odd = (round & 1) != 0
            let key = roundKeys[round & 7]
            let r = UInt32(round)

            switch round & 3 {
            case 0:
                w0 = (w0.rotatedRight(by: odd ? 1 : 8) &- (w1.rotatedLeft(by: odd ? 8 : 1) ^ key)) ^ r
            case 1:
                w1 = (w1.rotatedRight(by: odd ? 1 : 8) &- (w2.rotatedLeft(by: odd ? 8 : 1) ^ key)) ^ r
            case 2:
                w2 = (w2.rotatedRight(by: odd ? 1 : 8) &- (w3.rotatedLeft(by: odd ? 8 : 1) ^ key)) ^ r
            default:
                w3 = (w3.rotatedRight(by: odd ? 1 : 8) &- (w0.rotatedLeft(by: odd ? 8 : 1) ^ key)) ^ r
            }
        }

        output.setBigEndianUInt32(w0, atOffset: 0)
        output.setBigEndianUInt32(w1, atOffset: 4)
        output.setBigEndianUInt32(w2, atOffset: 8)
        output.setBigEndianUInt32(w3, atOffset: 12)
    }
}

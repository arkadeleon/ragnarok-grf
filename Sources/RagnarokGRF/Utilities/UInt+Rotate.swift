//
//  UInt+Rotate.swift
//  RagnarokGRF
//
//  Created by Leon Li on 2026/12/15.
//

extension UInt8 {
    func rotatedLeft(by count: UInt8) -> UInt8 {
        (self << count) | (self >> (8 - count))
    }
}

extension UInt32 {
    func rotatedLeft(by count: Int) -> UInt32 {
        let shift = count & 31
        return shift == 0 ? self : (self << shift) | (self >> (32 - shift))
    }

    func rotatedRight(by count: Int) -> UInt32 {
        let shift = count & 31
        return shift == 0 ? self : (self >> shift) | (self << (32 - shift))
    }
}

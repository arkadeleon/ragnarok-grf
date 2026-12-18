//
//  String+GRFKey.swift
//  RagnarokGRF
//
//  Created by Leon Li on 2026/12/18.
//

extension String {
    var uppercaseGRFKey: String {
        var copy = self
        return copy.withUTF8 { buffer in
            guard let src = buffer.baseAddress else {
                return self
            }
            let count = buffer.count
            var hasLowercaseASCII = false
            var i = 0
            while i < count {
                let b = src[i]
                if b >= 0xC0 && b < 0xE0 {
                    return self.uppercased()
                }
                if b >= 0x61 && b <= 0x7A {
                    hasLowercaseASCII = true
                }
                i &+= 1
            }
            guard hasLowercaseASCII else {
                return self
            }
            return String(unsafeUninitializedCapacity: count) { dst in
                let out = dst.baseAddress!
                var j = 0
                while j < count {
                    let b = src[j]
                    out[j] = (b >= 0x61 && b <= 0x7A) ? (b &- 32) : b
                    j &+= 1
                }
                return count
            }
        }
    }
}

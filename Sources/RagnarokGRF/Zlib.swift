//
//  Zlib.swift
//  RagnarokGRF
//
//  Created by Leon Li on 2026/10/29.
//

import CRagnarokGRF
import Foundation

enum Zlib {
    struct Result {
        var data: [UInt8]
        var consumed: Int
    }

    /// Inflates a zlib or gzip stream.
    ///
    /// Bytes after the end of the stream are ignored. The output buffer starts at
    /// `capacity` and grows when the stream turns out to be larger.
    static func inflate(_ bytes: [UInt8], capacity: Int) throws -> Zlib.Result {
        var capacity = max(capacity, 1)

        while true {
            var output = [UInt8](repeating: 0, count: capacity)
            var consumed = 0
            var written = 0

            let status = bytes.withUnsafeBufferPointer { source in
                output.withUnsafeMutableBufferPointer { destination in
                    grf_inflate(
                        source.baseAddress,
                        source.count,
                        destination.baseAddress,
                        destination.count,
                        &consumed,
                        &written
                    )
                }
            }

            switch status {
            case GRF_INFLATE_OK:
                output.removeLast(capacity - written)
                return Zlib.Result(data: output, consumed: consumed)
            case GRF_INFLATE_BUFFER_FULL:
                capacity *= 2
            default:
                throw GRFError.dataCorrupted(Data(bytes))
            }
        }
    }
}

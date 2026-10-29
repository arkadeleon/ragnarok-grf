//
//  CRagnarokGRF.h
//  RagnarokGRF
//
//  Created by Leon Li on 2026/10/29.
//

#ifndef CRagnarokGRF_h
#define CRagnarokGRF_h

#include <stddef.h>
#include <stdint.h>

#define GRF_INFLATE_OK 0
#define GRF_INFLATE_BUFFER_FULL 1
#define GRF_INFLATE_ERROR -1

/// Inflates a zlib or gzip stream from `source` into `destination`.
///
/// Returns `GRF_INFLATE_OK` when the stream ended, `GRF_INFLATE_BUFFER_FULL` when
/// `destination` filled up before the end, and `GRF_INFLATE_ERROR` when the stream
/// is invalid or truncated. `consumed` and `written` receive the processed byte counts.
int grf_inflate(const uint8_t *source, size_t source_length,
                uint8_t *destination, size_t destination_capacity,
                size_t *consumed, size_t *written);

#endif /* CRagnarokGRF_h */

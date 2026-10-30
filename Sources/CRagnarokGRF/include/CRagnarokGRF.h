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

/// Decompresses a raw LZ4 block.
///
/// Returns the number of bytes written, or a negative value when the block is
/// invalid or does not fit in `destination`.
int grf_lz4_decompress(const uint8_t *source, int source_length,
                       uint8_t *destination, int destination_capacity);

/// Computes the XXH32 hash with a seed of 0.
uint32_t grf_xxh32(const void *data, size_t length);

/// Computes the XXH3 128-bit hash, written to `hash` as low64 then high64, both little-endian.
void grf_xxh3_128(const void *data, size_t length, uint64_t seed, uint8_t hash[16]);

#endif /* CRagnarokGRF_h */

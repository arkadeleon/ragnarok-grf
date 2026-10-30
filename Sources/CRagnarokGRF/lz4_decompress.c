//
//  lz4_decompress.c
//  RagnarokGRF
//
//  Created by Leon Li on 2026/10/29.
//

#include "CRagnarokGRF.h"

// Compiling LZ4 into this file with static linkage keeps its symbols from
// clashing with another copy of LZ4 linked into the same binary.
#define LZ4LIB_VISIBILITY static

// These internal functions are not declared through LZ4LIB_API, so prefix them instead.
#define LZ4_compress_destSize_extState grf_LZ4_compress_destSize_extState
#define LZ4_compress_fast_extState_fastReset grf_LZ4_compress_fast_extState_fastReset
#define LZ4_compress_forceExtDict grf_LZ4_compress_forceExtDict
#define LZ4_decompress_safe_forceExtDict grf_LZ4_decompress_safe_forceExtDict
#define LZ4_decompress_safe_partial_forceExtDict grf_LZ4_decompress_safe_partial_forceExtDict
#define LZ4_loadDict_internal grf_LZ4_loadDict_internal

#if defined(__GNUC__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-function"
#endif

#include "lz4/lz4.c"

#if defined(__GNUC__)
#pragma GCC diagnostic pop
#endif

int grf_lz4_decompress(const uint8_t *source, int source_length,
                       uint8_t *destination, int destination_capacity) {
    return LZ4_decompress_safe((const char *)source, (char *)destination, source_length, destination_capacity);
}

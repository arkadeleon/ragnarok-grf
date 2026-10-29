//
//  inflate.c
//  RagnarokGRF
//
//  Created by Leon Li on 2026/10/29.
//

#include "CRagnarokGRF.h"

#include <limits.h>
#include <string.h>
#include <zlib.h>

int grf_inflate(const uint8_t *source, size_t source_length,
                uint8_t *destination, size_t destination_capacity,
                size_t *consumed, size_t *written) {
    *consumed = 0;
    *written = 0;

    if (source_length > UINT_MAX || destination_capacity > UINT_MAX) {
        return GRF_INFLATE_ERROR;
    }

    z_stream stream;
    memset(&stream, 0, sizeof(stream));

    // MAX_WBITS + 32 accepts both zlib and gzip headers.
    if (inflateInit2(&stream, MAX_WBITS + 32) != Z_OK) {
        return GRF_INFLATE_ERROR;
    }

    stream.next_in = (Bytef *)source;
    stream.avail_in = (uInt)source_length;
    stream.next_out = destination;
    stream.avail_out = (uInt)destination_capacity;

    int status = inflate(&stream, Z_FINISH);

    *consumed = stream.total_in;
    *written = stream.total_out;

    inflateEnd(&stream);

    if (status == Z_STREAM_END) {
        return GRF_INFLATE_OK;
    } else if ((status == Z_OK || status == Z_BUF_ERROR) && stream.avail_out == 0) {
        return GRF_INFLATE_BUFFER_FULL;
    } else {
        return GRF_INFLATE_ERROR;
    }
}

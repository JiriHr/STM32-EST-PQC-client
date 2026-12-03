#include "tls_wire_meter.h"
#include <assert.h>

int main(void)
{
    /* A 256-byte record, an empty record and a two-byte record. */
    const uint8_t stream[273] = {
        22, 3, 3, 1, 0, [261] = 23, 3, 3, 0, 0, 23, 3, 3, 0, 2, 1, 2
    };
    for (size_t width = 1; width <= sizeof(stream); ++width) {
        tls_wire_meter_t m = {0};
        for (size_t pos = 0; pos < sizeof(stream); pos += width) {
            size_t n = sizeof(stream) - pos;
            tls_wire_frame(&m, stream + pos, n < width ? n : width);
        }
        assert(m.records == 3 && m.bytes == sizeof(stream) && m.header_used == 0);
        assert(m.frames == (sizeof(stream) + width - 1) / width);
    }
    tls_wire_meter_t partial = {0};
    tls_wire_frame(&partial, stream, sizeof(stream) - 1);
    assert(partial.records == 2 && partial.remaining == 1 && partial.header_used == 5);
    return 0;
}

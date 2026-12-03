#ifndef TLS_WIRE_METER_H
#define TLS_WIRE_METER_H

#include <stdint.h>
#include <stddef.h>

typedef struct {
    uint32_t bytes, frames, records;
    uint16_t remaining;
    uint8_t header_used, length_hi;
} tls_wire_meter_t;

/* Follow the five-byte TLS record header across transport frame boundaries.
 * This passive counter never controls which bytes the TLS stack accepts. */
static inline void tls_wire_frame(tls_wire_meter_t *m, const uint8_t *p, size_t n)
{
    m->bytes += n;
    m->frames++;
    while (n) {
        if (m->header_used < 5) {
            ++m->header_used;
            if (m->header_used == 4) m->length_hi = *p;
            if (m->header_used == 5) m->remaining = ((uint16_t)m->length_hi << 8) | *p;
            ++p;
            --n;
        } else {
            size_t used = n < m->remaining ? n : m->remaining;
            p += used;
            n -= used;
            m->remaining -= used;
        }
        if (m->header_used == 5 && !m->remaining) {
            m->records++;
            m->header_used = 0;
        }
    }
}

#endif

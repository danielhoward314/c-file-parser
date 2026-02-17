#include "core/binary/endian.h"

static uint16_t read_u16_le(const uint8_t *p) {
    return (uint16_t)(
        ((uint16_t)p[0]) |
        ((uint16_t)p[1] << 8)
    );
}

static uint16_t read_u16_be(const uint8_t *p) {
    return (uint16_t)(
        ((uint16_t)p[0] << 8) |
        (uint16_t)p[1]
    );
}

uint16_t read_u16(const uint8_t *p, Endian e) {
    return e == ENDIAN_LITTLE ? read_u16_le(p) : read_u16_be(p);
}

static uint32_t read_u32_le(const uint8_t *p) {
    return (uint32_t)p[0] |
        ((uint32_t)p[1] << 8) |
        ((uint32_t)p[2] << 16) |
        ((uint32_t)p[3] << 24);
}

static uint32_t read_u32_be(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) |
        ((uint32_t)p[1] << 16) |
        ((uint32_t)p[2] << 8) |
        (uint32_t)p[3];
}

uint32_t read_u32(const uint8_t *p, Endian e) {
    return e == ENDIAN_LITTLE ? read_u32_le(p) : read_u32_be(p);
}

static uint64_t read_u64_le(const uint8_t *p) {
    return (uint64_t)p[0] |
        ((uint64_t)p[1] << 8) |
        ((uint64_t)p[2] << 16) |
        ((uint64_t)p[3] << 24) |
        ((uint64_t)p[4] << 32) |
        ((uint64_t)p[5] << 40) |
        ((uint64_t)p[6] << 48) |
        ((uint64_t)p[7] << 56);
}

static uint64_t read_u64_be(const uint8_t *p) {
    return ((uint64_t)p[0] << 56) |
           ((uint64_t)p[1] << 48) |
           ((uint64_t)p[2] << 40) |
           ((uint64_t)p[3] << 32) |
           ((uint64_t)p[4] << 24) |
           ((uint64_t)p[5] << 16) |
           ((uint64_t)p[6] << 8)  |
           (uint64_t)p[7];
}

uint64_t read_u64(const uint8_t *p, Endian e) {
    return e == ENDIAN_LITTLE ? read_u64_le(p) : read_u64_be(p);
}

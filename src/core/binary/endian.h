#ifndef CORE_BINARY_ENDIAN_H
#define CORE_BINARY_ENDIAN_H

#include <stdint.h>

typedef enum {
    ENDIAN_LITTLE,
    ENDIAN_BIG
} Endian;

uint16_t read_u16(const uint8_t *p, Endian e);
uint32_t read_u32(const uint8_t *p, Endian e);
uint64_t read_u64(const uint8_t *p, Endian e);

#endif // CORE_BINARY_ENDIAN_H

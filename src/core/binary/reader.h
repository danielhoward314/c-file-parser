#ifndef CORE_BINARY_READER_H
#define CORE_BINARY_READER_H

#include <stddef.h>
#include <stdint.h>
#include "core/binary/endian.h"

typedef struct BinaryReader {
    const uint8_t *data;
    size_t size;
    size_t offset;
    Endian endian;
} BinaryReader;

void br_init(BinaryReader *br, const uint8_t *data, size_t size);

int br_read_u8(BinaryReader *br, uint8_t *out);
int br_read_u8_at(BinaryReader *br, size_t pos, uint8_t *out);
int br_read_u16(BinaryReader *br, uint16_t *out);
int br_read_u16_at(BinaryReader *br, size_t pos, uint16_t *out);
int br_read_u32(BinaryReader *br, uint32_t *out);
int br_read_u32_at(BinaryReader *br, size_t pos, uint32_t *out);
int br_read_u64(BinaryReader *br, uint64_t *out);
int br_read_u64_at(BinaryReader *br, size_t pos, uint64_t *out);

int br_skip(BinaryReader *br, size_t n);
int br_seek(BinaryReader *br, size_t offset);

#endif // CORE_BINARY_READER_H

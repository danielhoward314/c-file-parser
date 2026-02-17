#include "core/binary/endian.h"
#include "core/binary/reader.h"

void br_init(BinaryReader *br, const uint8_t *data, size_t size) {
    br->data = data;
    br->offset = 0;
    br->size = size;
    // safe default, parsers should detect endianness from format headers
    br->endian = ENDIAN_LITTLE;
}

/*
    br_read_u8 is a stream reader for a sequential read
    of a uint8_t starting from the binary reader's offset
    into the provided `out` pointer; mutates the offset
*/
int br_read_u8(BinaryReader *br, uint8_t *out) {
    if (br->offset + 1 > br->size) return -1;
    *out = br->data[br->offset];
    br->offset += 1;
    return 0;
}

/*
    br_read_u8_at is a random access reader that reads
    a uint8_t starting from the provided offset
    into the provided `out` pointer;
    does not mutate the binary reader's offset
*/
int br_read_u8_at(BinaryReader *br, size_t pos, uint8_t *out) {
    if (pos + 1 > br->size) return -1;
    *out = br->data[pos];
    return 0;
}

/*
    br_read_u16 is a stream reader for a sequential read
    of a uint16_t starting from the binary reader's offset
    into the provided `out` pointer; mutates the offset
*/
int br_read_u16(BinaryReader *br, uint16_t *out) {
    if (br->offset + 2 > br->size) return -1;
    *out = read_u16(&br->data[br->offset], br->endian);
    br->offset += 2;
    return 0;
}

/*
    br_read_u16_at is a random access reader that reads
    a uint16_t starting from the provided offset
    into the provided `out` pointer;
    does not mutate the binary reader's offset
*/
int br_read_u16_at(BinaryReader *br, size_t pos, uint16_t *out) {
    if (pos + 2 > br->size) return -1;
    *out = read_u16(&br->data[pos], br->endian);
    return 0;
}

/*
    br_read_u32 is a stream reader for a sequential read
    of a uint32_t starting from the binary reader's offset
    into the provided `out` pointer; mutates the offset
*/
int br_read_u32(BinaryReader *br, uint32_t *out) {
    if (br->offset + 4 > br->size) return -1;
    *out = read_u32(&br->data[br->offset], br->endian);
    br->offset += 4;
    return 0;
}

/*
    br_read_u32_at is a random access reader that reads
    a uint32_t starting from the provided offset
    into the provided `out` pointer;
    does not mutate the binary reader's offset
*/
int br_read_u32_at(BinaryReader *br, size_t pos, uint32_t *out) {
    if (pos + 4 > br->size) return -1;
    *out = read_u32(&br->data[pos], br->endian);
    return 0;
}

/*
    br_read_u64 is a stream reader for a sequential read
    of a uint64_t starting from the binary reader's offset
    into the provided `out` pointer; mutates the offset
*/
int br_read_u64(BinaryReader *br, uint64_t *out) {
    if (br->offset + 8 > br->size) return -1;
    *out = read_u64(&br->data[br->offset], br->endian);
    br->offset += 8;
    return 0;
}

/*
    br_read_u64_at is a random access reader that reads
    a uint64_t starting from the provided offset
    into the provided `out` pointer;
    does not mutate the binary reader's offset
*/
int br_read_u64_at(BinaryReader *br, size_t pos, uint64_t *out) {
    if (pos + 8 > br->size) return -1;
    *out = read_u64(&br->data[pos], br->endian);
    return 0;
}

int br_skip(BinaryReader *br, size_t n) {
    if (n > br->size || br->offset > br->size - n) {
        return -1; 
    }
    br->offset += n;
    return 0;
}

int br_seek(BinaryReader *br, size_t offset) {
    if (offset > br->size) {
        return -1;
    }
    br->offset = offset;
    return 0;
}

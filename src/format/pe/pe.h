#ifndef PE_H
#define PE_H

#include <stddef.h>
#include <stdint.h>
#include "output/output.h"

typedef struct {
    const uint8_t *data;
    size_t size;
    BinaryReader *br;
} PEContext;

int pe_parse(const uint8_t *data, size_t size, Output *out);

int read_pe(PEContext *ctx, const uint8_t *data, size_t size);

#endif // PE_H
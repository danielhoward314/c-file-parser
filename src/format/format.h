#ifndef FORMAT_H
#define FORMAT_H

#include <stddef.h>
#include <stdint.h>
#include "core/binary/endian.h"
#include "output/output.h"

typedef struct FileFormat {
    const char *name;
    int (*probe)(const uint8_t *data, size_t size);
    int (*parse)(const uint8_t *data, size_t size, Output *out);
} FileFormat;

FileFormat *detect_format(const uint8_t *data, size_t size);

#endif // FORMAT_H

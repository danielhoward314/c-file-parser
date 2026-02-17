#include "format/pe/pe.h"
#include "format/format.h"

#define IMAGE_DOS_HEADER 0x5a4d

static int pe_probe(const uint8_t *data, size_t size) {
    return size >= 2 && data[0] == 'M' && data[1] == 'Z';
}

FileFormat pe_format = {
    .name  = "portable_executable",
    .probe = pe_probe,
    .parse = pe_parse,
};

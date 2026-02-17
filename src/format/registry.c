#include "format/format.h"

extern FileFormat elf_format;

static FileFormat *formats[] = {
    &elf_format,
    &pe_format,
};

FileFormat *detect_format(const uint8_t *data, size_t size) {
    for (size_t i = 0; i < sizeof(formats)/sizeof(formats[0]); i++) {
        if (formats[i]->probe(data, size))
            return formats[i];
    }
    return NULL;
}

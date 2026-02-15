#include "format/elf/elf.h"
#include "format/format.h"

#define ELFCLASS64 2

static int elf_probe(const uint8_t *data, size_t size) {
    return size >= 5 &&
           data[0] == 0x7f &&
           data[1] == 'E' &&
           data[2] == 'L' &&
           data[3] == 'F' &&
           data[4] == ELFCLASS64;
}

FileFormat elf_format = {
    .name  = "elf64",
    .probe = elf_probe,
    .parse = elf_parse,
};

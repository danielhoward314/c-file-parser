#include "core/binary/reader.h"
#include "format/elf/elf.h"
#include "output/output.h"

int pe_parse(const uint8_t *data, size_t size, Output *out) {
    if (!data || !out) return -1;
    PEContext pe_ctx = {0};
    if (read_pe(&pe_ctx, data, size) != 0) {
        output_printf(out, "Error: Failed to read PE file.\n");
        return -1;
    }    
    output_printf(out, "PE format\n");
    return 0;
}

int read_pe(PEContext *ctx, const uint8_t *data, size_t size) {
    memset(ctx, 0, sizeof(*ctx));
    ctx->data = data;
    ctx->size = size;
    return 0;
}
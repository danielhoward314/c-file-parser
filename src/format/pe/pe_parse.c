#include <inttypes.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include "core/binary/reader.h"
#include "format/pe/pe.h"
#include "output/output.h"

int pe_parse(const uint8_t *data, size_t size, Output *out) {
    if (!data || !out) return -1;
    PEContext pe_ctx = {0};
    if (read_pe(&pe_ctx, data, size) != 0) {
        output_printf(out, "Error: Failed to read PE file.\n");
        return -1;
    }
    print_ms_dos_header(&pe_ctx, out);
    print_rich_header(&pe_ctx, out);
    print_pe_header(&pe_ctx, out);
    return 0;
}

int read_pe(PEContext *ctx, const uint8_t *data, size_t size) {
    ctx->data = data;
    ctx->size = size;
    ctx->br = calloc(1, sizeof(BinaryReader));
    if (!ctx->br) return -1;
    br_init(ctx->br, data, size);

    if (read_dos_header(ctx) != 0) {
        return -1;
    }

    if (read_rich_header(ctx) != 0) {
        return -1;
    }
    if (read_pe_header(ctx) != 0) {
        return -1;
    }
    return 0;
}

int read_dos_header(PEContext *ctx) {
    if (ctx->size < sizeof(ImageDOSHeader)) {
        return -1;
    }

    memset(&ctx->dos_header, 0, sizeof(ctx->dos_header));

    // Defensively reset the reader to the start of the file
    if (br_seek(ctx->br, 0) != 0) {
        return -1;
    }

    if (br_read_u16(ctx->br, &ctx->dos_header.e_magic) != 0) return -1;
    if (br_read_u16(ctx->br, &ctx->dos_header.e_cblp) != 0) return -1;
    if (br_read_u16(ctx->br, &ctx->dos_header.e_cp) != 0) return -1;
    if (br_read_u16(ctx->br, &ctx->dos_header.e_crlc) != 0) return -1;
    if (br_read_u16(ctx->br, &ctx->dos_header.e_cparhdr) != 0) return -1;
    if (br_read_u16(ctx->br, &ctx->dos_header.e_minalloc) != 0) return -1;
    if (br_read_u16(ctx->br, &ctx->dos_header.e_maxalloc) != 0) return -1;
    if (br_read_u16(ctx->br, &ctx->dos_header.e_ss) != 0) return -1;
    if (br_read_u16(ctx->br, &ctx->dos_header.e_sp) != 0) return -1;
    if (br_read_u16(ctx->br, &ctx->dos_header.e_csum) != 0) return -1;
    if (br_read_u16(ctx->br, &ctx->dos_header.e_ip) != 0) return -1;
    if (br_read_u16(ctx->br, &ctx->dos_header.e_cs) != 0) return -1;
    if (br_read_u16(ctx->br, &ctx->dos_header.e_lfarlc) != 0) return -1;
    if (br_read_u16(ctx->br, &ctx->dos_header.e_ovno) != 0) return -1;
    for (size_t i = 0; i < (size_t)DOS_HEADER_RES_WORDS_SZ; i++) {
        if (br_read_u16(ctx->br, &ctx->dos_header.e_res[i]) != 0) return -1;
    }
    if (br_read_u16(ctx->br, &ctx->dos_header.e_oemid) != 0) return -1;
    if (br_read_u16(ctx->br, &ctx->dos_header.e_oeminfo) != 0) return -1;
    for (size_t i = 0; i < (size_t)DOS_HEADER_RES2_WORDS_SZ; i++) {
        if (br_read_u16(ctx->br, &ctx->dos_header.e_res2[i]) != 0) return -1;
    }
    if (br_read_u32(ctx->br, (uint32_t *)&ctx->dos_header.e_lfanew) != 0) return -1;

    return 0;
}

int read_rich_header(PEContext *ctx) {
    memset(&ctx->rich_header, 0, sizeof(ctx->rich_header));

    size_t ms_dos_stub_start = (size_t)ctx->dos_header.e_lfarlc;
    size_t pe_header_start = (size_t)ctx->dos_header.e_lfanew;
    uint32_t rich_magic = 0;
    uint32_t xor_key    = 0;
    size_t rich_end_marker_offset = 0;

    /*
        Search backwards from the start of the PE header. Must initialize `pos` 8 bytes before that offset,
        to assume at least `RichEndMarker` struct size, before attempting 4-byte reads for the magic.
        When magic is found, look past the read magic (4 bytes) to read the XOR checksum key.
    */
    for (size_t pos = pe_header_start - sizeof(RichEndMarker); pos >= ms_dos_stub_start; pos -= sizeof(uint32_t)) {
        if (br_read_u32_at(ctx->br, pos, &rich_magic) != 0) {
            continue;
        }
        if (rich_magic == RICH_HDR_MAGIC) {
            if (br_read_u32_at(ctx->br, pos + sizeof(uint32_t), &xor_key) != 0) {
                return -1;
            }
            rich_end_marker_offset = pos;
            break;
        }
    }

    if (rich_magic != RICH_HDR_MAGIC) {
        /*
            while any binary built by MSVC toolset (LINK.exe) will have a Rich Header,
            it could be a valid PE built by other tooling.
        */
        return 0;
    }

    ctx->rich_header.end.magic = rich_magic;
    ctx->rich_header.end.xor_key = xor_key;

    /*
        After loop above, rich_end_marker_offset is offset to start of RichEndMarker. Rewind it at least the size of
        a RichStartBlock with zero entries. Search backwards from that point for the DanS magic, which will mark
        the starting offset for the RichStartBlock.
    */
    size_t dan_offset = rich_end_marker_offset - (sizeof(uint32_t) + (sizeof(uint32_t) * RICH_HEADER_START_PADDING_SZ));
    uint32_t dan_magic = 0;
    for (size_t pos = dan_offset; pos >= ms_dos_stub_start; pos -= sizeof(uint32_t)) {
        if (br_read_u32_at(ctx->br, pos, &dan_magic) != 0) {
            continue;
        }
        if (dan_magic == (DANS_HDR_MAGIC ^ ctx->rich_header.end.xor_key)) {
            dan_offset = pos;
            break;
        }
    }

    if (dan_magic != (DANS_HDR_MAGIC ^ ctx->rich_header.end.xor_key)) {
        /*
            it's fine to have no Rich Header, but having a malformed one is invalid.
        */
        return -1;
    }

    if (br_read_u32_at(ctx->br, dan_offset, &ctx->rich_header.start.magic) != 0) {
        return -1;
    }
    memset(&ctx->rich_header.start.padding, 0, (sizeof(uint32_t) * RICH_HEADER_START_PADDING_SZ));

    /*
        The dan_offset should be an offset to the RichStartBlock. Derive a new offset that
        skips the magic and padding, then read RichProdItem data until reaching the rich_end_marker_offset,
        or until not enough space between current offset and rich_end_marker_offset to fit a RichProdItem.
    */
    size_t start_magic_and_padding_sz = sizeof(uint32_t) + (sizeof(uint32_t) * RICH_HEADER_START_PADDING_SZ);
    size_t entries_offset = dan_offset + start_magic_and_padding_sz;
    ctx->rh_prod_entries_sz = (rich_end_marker_offset - entries_offset) / 8;
    ctx->rich_header.start.entries     = calloc(ctx->rh_prod_entries_sz, sizeof(RichProdItem));
    if (!ctx->rich_header.start.entries) {
        return -1;
    }
    for (size_t i = 0; i < ctx->rh_prod_entries_sz; i++) {
        if (rich_end_marker_offset - entries_offset < sizeof(RichProdItem)) {
            // will not fit a RichProdItem
            break;
        }
        uint32_t dword = 0;
        if (br_read_u32_at(ctx->br, entries_offset, &dword) != 0) {
            return -1;
        }
        dword = (dword ^ ctx->rich_header.end.xor_key);
        ctx->rich_header.start.entries[i].prod_id = (uint16_t)PE_RH_PROD_ID(dword);
        ctx->rich_header.start.entries[i].build = (uint16_t)PE_RH_PROD_BUILD(dword);

        uint32_t count = 0;
        if (br_read_u32_at(ctx->br, entries_offset + sizeof(uint32_t), &count) != 0) {
            return -1;
        }
        ctx->rich_header.start.entries[i].count = (count ^ ctx->rich_header.end.xor_key);

        entries_offset += sizeof(RichProdItem);
    }

    return 0;
}

int read_pe_header(PEContext *ctx) {
    if (br_seek(ctx->br, (size_t)ctx->dos_header.e_lfanew) != 0) {
        return -1;
    }
    memset(&ctx->pe_header, 0, sizeof(ctx->pe_header));
    if (br_read_u32(ctx->br, &ctx->pe_header.signature) != 0) return -1;
    if (br_read_u16(ctx->br, &ctx->pe_header.file_header.machine) != 0) return -1;
    if (br_read_u16(ctx->br, &ctx->pe_header.file_header.num_sections) != 0) return -1;
    if (ctx->pe_header.file_header.num_sections > WINDOWS_LOADER_SECTION_NUM_LIMIT) return -1;
    if (br_read_u32(ctx->br, &ctx->pe_header.file_header.datetime) != 0) return -1;
    if (br_read_u32(ctx->br, &ctx->pe_header.file_header.symbol_table_ptr) != 0) return -1;
    if (br_read_u32(ctx->br, &ctx->pe_header.file_header.num_symbols) != 0) return -1;
    if (br_read_u16(ctx->br, &ctx->pe_header.file_header.optional_header_sz) != 0) return -1;
    if (br_read_u16(ctx->br, &ctx->pe_header.file_header.characteristics) != 0) return -1;
    return 0;
}

void print_ms_dos_header(PEContext *ctx, Output *out) {
    output_printf(out, "MS-DOS Header:\n");
    output_printf(out, "  %-*s 0x%04" PRIx16 " ('%c%c')\n",
        PE_LABEL_WIDTH, "Magic:",
        ctx->dos_header.e_magic,
        ctx->dos_header.e_magic & 0xFF,
        ctx->dos_header.e_magic >> 8);
    output_printf(out, "  %-*s %" PRIu16 "\n", PE_LABEL_WIDTH, "Count Bytes Last Page:", ctx->dos_header.e_cblp);
    output_printf(out, "  %-*s %" PRIu16 "\n", PE_LABEL_WIDTH, "Count Pages:", ctx->dos_header.e_cp);
    output_printf(out, "  %-*s %" PRIu16 "\n", PE_LABEL_WIDTH, "Count Relocations:", ctx->dos_header.e_crlc);
    output_printf(out, "  %-*s %" PRIu16 "\n", PE_LABEL_WIDTH, "Count Paragraphs Header:", ctx->dos_header.e_cparhdr);
    output_printf(out, "  %-*s %" PRIu16 "\n", PE_LABEL_WIDTH, "Min Allocation:", ctx->dos_header.e_minalloc);
    output_printf(out, "  %-*s %" PRIu16 "\n", PE_LABEL_WIDTH, "Max Allocation:", ctx->dos_header.e_maxalloc);
    output_printf(out, "  %-*s 0x%04" PRIx16 "\n", PE_LABEL_WIDTH, "Initial Stack Segment:", ctx->dos_header.e_ss);
    output_printf(out, "  %-*s 0x%04" PRIx16 "\n", PE_LABEL_WIDTH, "Initial Stack Pointer:", ctx->dos_header.e_sp);
    output_printf(out, "  %-*s 0x%04" PRIx16 "\n", PE_LABEL_WIDTH, "Initial Code Segmetn:", ctx->dos_header.e_cs);
    output_printf(out, "  %-*s 0x%04" PRIx16 "\n", PE_LABEL_WIDTH, "Initial Instruction Pointer:", ctx->dos_header.e_ip);
    output_printf(out, "  %-*s 0x%04" PRIx16 "\n", PE_LABEL_WIDTH, "Checksum:", ctx->dos_header.e_csum);
    output_printf(out, "  %-*s 0x%04" PRIx16 "\n", PE_LABEL_WIDTH, "Long File Address Relocations:", ctx->dos_header.e_lfarlc);
    output_printf(out, "  %-*s %" PRIu16 "\n", PE_LABEL_WIDTH, "Overlay Number:", ctx->dos_header.e_ovno);
    output_printf(out, "  %-*s 0x%04" PRIx16 "\n", PE_LABEL_WIDTH, "OEM ID:", ctx->dos_header.e_oemid);
    output_printf(out, "  %-*s 0x%08" PRIx32 "\n",
        PE_LABEL_WIDTH,
        "Long File Address New (PE Header Offset):",
        (uint32_t)ctx->dos_header.e_lfanew);
    output_printf(out, "\n");
}

void print_rich_header(const PEContext *ctx, Output *out) {
    if (ctx->rh_prod_entries_sz > 0) {
        output_printf(out, "Rich Header:\n");
        output_printf(out, "  %-7s   %-20s    %10s    %-38s  %s\n",
                    "Product ID",
                    "Product Name (Raw)",
                    "Count",
                    "Product Name",
                    "Version");
        for (size_t i = 0; i < ctx->rh_prod_entries_sz; i++) {
            uint16_t prod_id = ctx->rich_header.start.entries[i].prod_id;
            uint32_t count   = ctx->rich_header.start.entries[i].count;

            const char *prod_name = ProdIdToName(prod_id);
            const char *vs_name = "<unknown>";
            const char *vs_ver  = "??";

            PRODID_VS_VERSION(prod_id, vs_name, vs_ver);
            output_printf(out, "  0x%04X       %-20s   %10u     %-38s  %s\n",
                prod_id,
                prod_name,
                count,
                vs_name,
                vs_ver);
        }
        output_printf(out, "\n");
    }
}

void print_pe_header(const PEContext *ctx, Output *out) {
    output_printf(out, "PE Header:\n");
    output_printf(out, "  %-*s 0x%04" PRIx16 " ('%c%c')\n",
        PE_LABEL_WIDTH, "Signature:",
        ctx->pe_header.signature,
        ctx->pe_header.signature & 0xFF,
        ctx->pe_header.signature >> 8);
    output_printf(out, "  Image File Header:\n");
    output_printf(out, "    %-*s 0x%04" PRIx16 " %s\n",
        PE_LABEL_WIDTH, "Machine:",
        ctx->pe_header.file_header.machine,
        get_pe_hdr_machine_type(ctx->pe_header.file_header.machine));
    output_printf(out, "    %-*s %" PRIu16 "\n", PE_LABEL_WIDTH, "Number of Sections:", ctx->pe_header.file_header.num_sections);
    output_printf(out, "    %-*s %s\n",
        PE_LABEL_WIDTH, "Timestamp:",
        get_image_file_header_timestamp(ctx->pe_header.file_header.datetime));
    output_printf(out, "    %-*s 0x%04" PRIu16 "\n", PE_LABEL_WIDTH, "Pointer to Symbol Table:", ctx->pe_header.file_header.symbol_table_ptr);
    output_printf(out, "    %-*s %" PRIu32 "\n", PE_LABEL_WIDTH, "Number of Symbols:", ctx->pe_header.file_header.symbol_table_ptr);
    output_printf(out, "    %-*s %" PRIu16 "\n", PE_LABEL_WIDTH, "Size of Optional Header:", ctx->pe_header.file_header.optional_header_sz);
    output_printf(out, "    %-*s %s\n",
        PE_LABEL_WIDTH, "Characteristics:",
        get_image_file_header_characteristics(ctx->pe_header.file_header.characteristics));
}

const char* get_pe_hdr_machine_type(uint16_t machine_type) {
    switch (machine_type) {
#define X(kind, val, str) case kind: return str;
    PE_HDR_MACHINE_TYPES
#undef X
        default: return "unknown";
    }
}

const char* get_image_file_header_characteristics(uint16_t characteristic) {
    switch (characteristic) {
#define X(kind, val, str) case kind: return str;
    IMAGE_FILE_CHARACTERISTICS
#undef X
        default: return "unknown";
    }
}

const char* get_image_file_header_timestamp(uint32_t ts) {
    static char buf[32];
    if (ts == 0) return "0 (not set / stripped)";
    if (ts == 0xFFFFFFFF) return "0xFFFFFFFF (invalid)";
    time_t t = (time_t)ts;
    struct tm* tm = gmtime(&t);
    if (!tm) {
        snprintf(buf, sizeof(buf), "%u (invalid)", ts);
        return buf;
    }
    strftime(buf, sizeof(buf), "%Y-%m-%d %H:%M:%S UTC", tm);
    return buf;
}
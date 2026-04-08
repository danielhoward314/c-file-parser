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

    if (br_read_u16(ctx->br, &ctx->pe_header.optional_header.magic) != 0) return -1;
    if (br_read_u8(ctx->br, &ctx->pe_header.optional_header.major_linker_version) != 0) return -1;
    if (br_read_u8(ctx->br, &ctx->pe_header.optional_header.minor_linker_version) != 0) return -1;
    if (br_read_u32(ctx->br, &ctx->pe_header.optional_header.code_sz) != 0) return -1;
    if (br_read_u32(ctx->br, &ctx->pe_header.optional_header.init_data_sz) != 0) return -1;
    if (br_read_u32(ctx->br, &ctx->pe_header.optional_header.unit_data_sz) != 0) return -1;
    if (br_read_u32(ctx->br, &ctx->pe_header.optional_header.addr_entrypoint) != 0) return -1;
    if (br_read_u32(ctx->br, &ctx->pe_header.optional_header.code_base) != 0) return -1;
    if (br_read_u64(ctx->br, &ctx->pe_header.optional_header.image_base) != 0) return -1;
    if (br_read_u32(ctx->br, &ctx->pe_header.optional_header.section_alignment) != 0) return -1;
    if (br_read_u32(ctx->br, &ctx->pe_header.optional_header.file_alignment) != 0) return -1;
    if (br_read_u16(ctx->br, &ctx->pe_header.optional_header.major_os_version) != 0) return -1;
    if (br_read_u16(ctx->br, &ctx->pe_header.optional_header.minor_os_version) != 0) return -1;
    if (br_read_u16(ctx->br, &ctx->pe_header.optional_header.major_image_version) != 0) return -1;
    if (br_read_u16(ctx->br, &ctx->pe_header.optional_header.minor_image_version) != 0) return -1;
    if (br_read_u16(ctx->br, &ctx->pe_header.optional_header.major_subsystem_version) != 0) return -1;
    if (br_read_u16(ctx->br, &ctx->pe_header.optional_header.minor_subsystem_version) != 0) return -1;
    if (br_read_u32(ctx->br, &ctx->pe_header.optional_header.win32_version_value) != 0) return -1;
    if (br_read_u32(ctx->br, &ctx->pe_header.optional_header.image_sz) != 0) return -1;
    if (br_read_u32(ctx->br, &ctx->pe_header.optional_header.headers_sz) != 0) return -1;
    if (br_read_u32(ctx->br, &ctx->pe_header.optional_header.checksum) != 0) return -1;
    if (br_read_u16(ctx->br, &ctx->pe_header.optional_header.subsystem) != 0) return -1;
    if (br_read_u16(ctx->br, &ctx->pe_header.optional_header.dll_characteristics) != 0) return -1;
    if (br_read_u64(ctx->br, &ctx->pe_header.optional_header.stack_reserve_sz) != 0) return -1;
    if (br_read_u64(ctx->br, &ctx->pe_header.optional_header.stack_commit_sz) != 0) return -1;
    if (br_read_u64(ctx->br, &ctx->pe_header.optional_header.heap_reserve_sz) != 0) return -1;
    if (br_read_u64(ctx->br, &ctx->pe_header.optional_header.heap_commit_sz) != 0) return -1;
    if (br_read_u32(ctx->br, &ctx->pe_header.optional_header.loader_flags) != 0) return -1;
    if (br_read_u32(ctx->br, &ctx->pe_header.optional_header.num_rva_and_sizes) != 0) return -1;
    for (size_t i = 0; i < ctx->pe_header.optional_header.num_rva_and_sizes && i < IMAGE_NUMBEROF_DIRECTORY_ENTRIES; i++) {
        if (br_read_u32(ctx->br, &ctx->pe_header.optional_header.data_directory[i].virtual_addr) != 0) return -1;
        if (br_read_u32(ctx->br, &ctx->pe_header.optional_header.data_directory[i].size) != 0) return -1;
    }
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
    output_printf(out, "    %-*s\n", PE_LABEL_WIDTH, "Characteristics:");
    print_image_file_characteristics(ctx->pe_header.file_header.characteristics, out);

    // output_printf(out, "%s %" PRIu16 "\n", "magic", ctx->pe_header.optional_header.magic);
    // output_printf(out, "%s %" PRIu8 "\n", "major_linker_version", ctx->pe_header.optional_header.major_linker_version);
    // output_printf(out, "%s %" PRIu8 "\n", "minor_linker_version", ctx->pe_header.optional_header.minor_linker_version);
    // output_printf(out, "%s %" PRIu32 "\n", "code_sz", ctx->pe_header.optional_header.code_sz);
    // output_printf(out, "%s %" PRIu32 "\n", "init_data_sz", ctx->pe_header.optional_header.init_data_sz);
    // output_printf(out, "%s %" PRIu32 "\n", "unit_data_sz", ctx->pe_header.optional_header.unit_data_sz);
    // output_printf(out, "%s %" PRIu32 "\n", "addr_entrypoint", ctx->pe_header.optional_header.addr_entrypoint);
    // output_printf(out, "%s %" PRIu32 "\n", "code_base", ctx->pe_header.optional_header.code_base);
    // output_printf(out, "%s %" PRIu64 "\n", "image_base", ctx->pe_header.optional_header.image_base);
    // output_printf(out, "%s %" PRIu32 "\n", "section_alignment", ctx->pe_header.optional_header.section_alignment);
    // output_printf(out, "%s %" PRIu32 "\n", "file_alignment", ctx->pe_header.optional_header.file_alignment);
    // output_printf(out, "%s %" PRIu16 "\n", "major_os_version", ctx->pe_header.optional_header.major_os_version);
    // output_printf(out, "%s %" PRIu16 "\n", "minor_os_version", ctx->pe_header.optional_header.minor_os_version);
    // output_printf(out, "%s %" PRIu16 "\n", "major_image_version", ctx->pe_header.optional_header.major_image_version);
    // output_printf(out, "%s %" PRIu16 "\n", "minor_image_version", ctx->pe_header.optional_header.minor_image_version);
    // output_printf(out, "%s %" PRIu16 "\n", "major_subsystem_version", ctx->pe_header.optional_header.major_subsystem_version);
    // output_printf(out, "%s %" PRIu16 "\n", "minor_subsystem_version", ctx->pe_header.optional_header.minor_subsystem_version);
    // output_printf(out, "%s %" PRIu32 "\n", "win32_version_value", ctx->pe_header.optional_header.win32_version_value);
    // output_printf(out, "%s %" PRIu32 "\n", "image_sz", ctx->pe_header.optional_header.image_sz);
    // output_printf(out, "%s %" PRIu32 "\n", "headers_sz", ctx->pe_header.optional_header.headers_sz);
    // output_printf(out, "%s %" PRIu32 "\n", "checksum", ctx->pe_header.optional_header.checksum);
    // output_printf(out, "%s %" PRIu16 "\n", "subsystem", ctx->pe_header.optional_header.subsystem);
    // output_printf(out, "%s %" PRIu16 "\n", "dll_characteristics", ctx->pe_header.optional_header.dll_characteristics);
    // output_printf(out, "%s %" PRIu64 "\n", "stack_reserve_sz", ctx->pe_header.optional_header.stack_reserve_sz);
    // output_printf(out, "%s %" PRIu64 "\n", "stack_commit_sz", ctx->pe_header.optional_header.stack_commit_sz);
    // output_printf(out, "%s %" PRIu64 "\n", "heap_reserve_sz", ctx->pe_header.optional_header.heap_reserve_sz);
    // output_printf(out, "%s %" PRIu64 "\n", "heap_commit_sz", ctx->pe_header.optional_header.heap_commit_sz);
    // output_printf(out, "%s %" PRIu32 "\n", "loader_flags", ctx->pe_header.optional_header.loader_flags);
    // output_printf(out, "%s %" PRIu32 "\n", "num_rva_and_sizes", ctx->pe_header.optional_header.num_rva_and_sizes);
    // for (size_t i = 0; i < ctx->pe_header.optional_header.num_rva_and_sizes && i < IMAGE_NUMBEROF_DIRECTORY_ENTRIES; i++) {
    //     output_printf(out, "%s %" PRIu32 "\n", "virtual_addr", ctx->pe_header.optional_header.data_directory[i].virtual_addr);
    //     output_printf(out, "%s %" PRIu32 "\n", "size", ctx->pe_header.optional_header.data_directory[i].size);
    // }
    output_printf(out, "  Image Optional Header:\n");

    const char* magic_desc = (ctx->pe_header.optional_header.magic == 0x10b) ? "PE32" :
                             (ctx->pe_header.optional_header.magic == 0x20b) ? "PE32+" :
                             "Unknown";
    output_printf(out, "    %-*s 0x%04" PRIx16 " (%s)\n",
                  PE_LABEL_WIDTH, "Magic:",
                  ctx->pe_header.optional_header.magic, magic_desc);

    output_printf(out, "    %-*s %u.%u\n",
                  PE_LABEL_WIDTH, "Linker Version:",
                  ctx->pe_header.optional_header.major_linker_version, ctx->pe_header.optional_header.minor_linker_version);

    output_printf(out, "    %-*s 0x%08" PRIx32 " (%u bytes)\n",
                  PE_LABEL_WIDTH, "Size of Code:",
                  ctx->pe_header.optional_header.code_sz, ctx->pe_header.optional_header.code_sz);
    output_printf(out, "    %-*s 0x%08" PRIx32 " (%u bytes)\n",
                  PE_LABEL_WIDTH, "Size of Initialized Data:",
                  ctx->pe_header.optional_header.init_data_sz, ctx->pe_header.optional_header.init_data_sz);
    output_printf(out, "    %-*s 0x%08" PRIx32 " (%u bytes)\n",
                  PE_LABEL_WIDTH, "Size of Uninitialized Data:",
                  ctx->pe_header.optional_header.unit_data_sz, ctx->pe_header.optional_header.unit_data_sz);

    output_printf(out, "    %-*s 0x%08" PRIx32 "\n",
                  PE_LABEL_WIDTH, "Address of Entry Point:",
                  ctx->pe_header.optional_header.addr_entrypoint);
    output_printf(out, "    %-*s 0x%08" PRIx32 "\n",
                  PE_LABEL_WIDTH, "Base of Code:",
                  ctx->pe_header.optional_header.code_base);

    output_printf(out, "    %-*s 0x%016" PRIx64 "\n",
                  PE_LABEL_WIDTH, "Image Base:",
                  ctx->pe_header.optional_header.image_base);

    output_printf(out, "    %-*s 0x%08" PRIx32 " (%u)\n",
                  PE_LABEL_WIDTH, "Section Alignment:",
                  ctx->pe_header.optional_header.section_alignment, ctx->pe_header.optional_header.section_alignment);
    output_printf(out, "    %-*s 0x%08" PRIx32 " (%u)\n",
                  PE_LABEL_WIDTH, "File Alignment:",
                  ctx->pe_header.optional_header.file_alignment, ctx->pe_header.optional_header.file_alignment);

    output_printf(out, "    %-*s %u.%u\n",
                  PE_LABEL_WIDTH, "Operating System Version:",
                  ctx->pe_header.optional_header.major_os_version, ctx->pe_header.optional_header.minor_os_version);
    output_printf(out, "    %-*s %u.%u\n",
                  PE_LABEL_WIDTH, "Image Version:",
                  ctx->pe_header.optional_header.major_image_version, ctx->pe_header.optional_header.minor_image_version);
    output_printf(out, "    %-*s %u.%u\n",
                  PE_LABEL_WIDTH, "Subsystem Version:",
                  ctx->pe_header.optional_header.major_subsystem_version, ctx->pe_header.optional_header.minor_subsystem_version);

    output_printf(out, "    %-*s 0x%08" PRIx32 "\n",
                  PE_LABEL_WIDTH, "Win32 Version Value:",
                  ctx->pe_header.optional_header.win32_version_value);

    output_printf(out, "    %-*s 0x%08" PRIx32 " (%u bytes)\n",
                  PE_LABEL_WIDTH, "Size of Image:",
                  ctx->pe_header.optional_header.image_sz, ctx->pe_header.optional_header.image_sz);
    output_printf(out, "    %-*s 0x%08" PRIx32 " (%u bytes)\n",
                  PE_LABEL_WIDTH, "Size of Headers:",
                  ctx->pe_header.optional_header.headers_sz, ctx->pe_header.optional_header.headers_sz);

    output_printf(out, "    %-*s 0x%08" PRIx32 "\n",
                  PE_LABEL_WIDTH, "Checksum:",
                  ctx->pe_header.optional_header.checksum);

    const char* subsystem_name = get_subsystem_name(ctx->pe_header.optional_header.subsystem);
    output_printf(out, "    %-*s 0x%04" PRIx16 " (%s)\n",
                  PE_LABEL_WIDTH, "Subsystem:",
                  ctx->pe_header.optional_header.subsystem, subsystem_name ? subsystem_name : "Unknown");

    output_printf(out, "    %-*s\n", PE_LABEL_WIDTH, "DLL Characteristics:");
    print_dll_characteristics(ctx->pe_header.optional_header.dll_characteristics, out);

    output_printf(out, "    %-*s 0x%016" PRIx64 " (%" PRIu64 " bytes)\n",
                  PE_LABEL_WIDTH, "Size of Stack Reserve:",
                  ctx->pe_header.optional_header.stack_reserve_sz, ctx->pe_header.optional_header.stack_reserve_sz);
    output_printf(out, "    %-*s 0x%016" PRIx64 " (%" PRIu64 " bytes)\n",
                  PE_LABEL_WIDTH, "Size of Stack Commit:",
                  ctx->pe_header.optional_header.stack_commit_sz, ctx->pe_header.optional_header.stack_commit_sz);
    output_printf(out, "    %-*s 0x%016" PRIx64 " (%" PRIu64 " bytes)\n",
                  PE_LABEL_WIDTH, "Size of Heap Reserve:",
                  ctx->pe_header.optional_header.heap_reserve_sz, ctx->pe_header.optional_header.heap_reserve_sz);
    output_printf(out, "    %-*s 0x%016" PRIx64 " (%" PRIu64 " bytes)\n",
                  PE_LABEL_WIDTH, "Size of Heap Commit:",
                  ctx->pe_header.optional_header.heap_commit_sz, ctx->pe_header.optional_header.heap_commit_sz);

    output_printf(out, "    %-*s 0x%08" PRIx32 "\n",
                  PE_LABEL_WIDTH, "Loader Flags:",
                  ctx->pe_header.optional_header.loader_flags);

    output_printf(out, "    %-*s %" PRIu32 " (max 16)\n",
                  PE_LABEL_WIDTH, "Number of RVA and Sizes:",
                  ctx->pe_header.optional_header.num_rva_and_sizes);

    output_printf(out, "    %-*s\n", PE_LABEL_WIDTH, "Data Directories:");
    uint32_t count = ctx->pe_header.optional_header.num_rva_and_sizes;
    if (count > IMAGE_NUMBEROF_DIRECTORY_ENTRIES) count = IMAGE_NUMBEROF_DIRECTORY_ENTRIES;

    for (uint32_t i = 0; i < count; i++) {
        const ImageDataDirectory *dir = &ctx->pe_header.optional_header.data_directory[i];
        const char *name = get_data_directory_name(i);

        if (dir->virtual_addr == 0 && dir->size == 0) {
            output_printf(out, "      [%02u] %-20s (empty)\n", i, name ? name : "Reserved/Unused");
            continue;
        }

        output_printf(out, "      [%02u] %-20s RVA=0x%08" PRIx32 ", Size=0x%08" PRIx32 "\n",
                      i, name ? name : "Unknown", dir->virtual_addr, dir->size);
    }
}

const char* get_pe_hdr_machine_type(uint16_t machine_type) {
    switch (machine_type) {
#define X(kind, val, str) case kind: return str;
    PE_HDR_MACHINE_TYPES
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

void print_image_file_characteristics(uint16_t characteristics, Output *out) {
    output_printf(out, "        Raw: 0x%04X\n", characteristics);

    bool any = false;
#define X(kind, val, str) \
    if (characteristics & kind) { \
        output_printf(out, "        %s\n", str); \
        any = true; \
    }
    IMAGE_FILE_CHARACTERISTICS
#undef X

    if (!any) {
        output_printf(out, "        No characteristics flags set\n");
    }
}

const char* get_subsystem_name(uint16_t subsystem) {
    switch(subsystem) {
#define X(kind, val, str) case kind: return str;
    SUBSYSTEMS
#undef X
    default: return "unknown";
    }
}

void print_dll_characteristics(uint16_t dll_characteristics, Output *out) {
    output_printf(out, "        Raw: 0x%04X\n", dll_characteristics);
    bool any = false;
#define X(kind, val, str) \
    if (dll_characteristics & kind) { \
        output_printf(out, "        %s\n", str); \
        any = true; \
    }
    DLL_CHARACTERISTICS
#undef X
    if (!any) {
        output_printf(out, "        No DLL characteristics flags set\n");
    }
}

const char* get_data_directory_name(uint32_t index) {
    static const char* names[IMAGE_NUMBEROF_DIRECTORY_ENTRIES] = {
        [0]  = "Export table address and size",
        [1]  = "Import table address and size",
        [2]  = "Resource table address and size",
        [3]  = "Exception table address and size",
        [4]  = "Certificate table address and size",
        [5]  = "Base relocation table address and size",
        [6]  = "Debugging information starting address and size",
        [7]  = "Architecture-specific data address and size",
        [8]  = "Global pointer register relative virtual address",
        [9]  = "Thread local storage (TLS) table address and size",
        [10] = "Load configuration table address and size",
        [11] = "Bound import table address and size",
        [12] = "Import address table address and size",
        [13] = "Delay import descriptor address and size",
        [14] = "The CLR header address and size",
        [15] = "Reserved"
    };

    if (index < IMAGE_NUMBEROF_DIRECTORY_ENTRIES) {
        return names[index];
    }
    return "Invalid Index";
}
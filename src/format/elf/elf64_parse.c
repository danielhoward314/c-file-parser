#include <inttypes.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "core/binary/reader.h"
#include "format/elf/elf.h"
#include "output/output.h"

int elf_parse(const uint8_t *data, size_t size, Output *out) {
    ElfContext elf_ctx = {0};
    if (read_elf(&elf_ctx, data, size) != 0) {
        output_printf(out, "Error: Failed to read ELF file.\n");
        return -1;
    }

    print_elf_header(&elf_ctx, out);
    print_section_headers(&elf_ctx, out);
    print_program_headers(&elf_ctx, out);
    print_section_to_segment_mapping(&elf_ctx, out);
    print_dynamic_section(&elf_ctx, out);
    print_relocations(&elf_ctx, out);
    print_dynamic_symbols(&elf_ctx, out);
    print_symbols(&elf_ctx, out);
    print_gnu_hash_histogram(&elf_ctx, out);
    print_gnu_version_symbols_section(&elf_ctx, out);
    print_gnu_version_needed_symbols_section(&elf_ctx, out);
    print_note_section(&elf_ctx, out, elf_ctx.note_gnu_property_sh);
    print_note_section(&elf_ctx, out, elf_ctx.note_gnu_build_id_sh);
    print_note_section(&elf_ctx, out, elf_ctx.note_abi_tag_sh);

    elf_context_free(&elf_ctx);
    return 0;
}

int read_elf(ElfContext *ctx, const uint8_t *data, size_t size) {
    memset(ctx, 0, sizeof(*ctx));
    ctx->data = data;
    ctx->size = size;

    ctx->br = calloc(1, sizeof(BinaryReader));
    if (!ctx->br) return -1;
    br_init(ctx->br, data, size);

    // Read ELF header and set the endianness
    if (read_ehdr(ctx) != 0) {
        return -1;
    }
    // Resolve program and section header counts from the ELF header
    // fields (e_phnum, e_shnum) or where overflows are expected
    if (resolve_real_counts(ctx) != 0) {
        return -1;
    }
    // Resolve the requested interpreter
    if (resolve_pt_interp(ctx) != 0) {
        return -1;
    }

    // Read Program and Section Headers into ELF context
    if (read_phdrs(ctx) != 0) return -1;
    if (read_shdrs(ctx) != 0) return -1;

    // Identify special sections and corresponding string tables to store in the ELF context
    if (read_special_sections(ctx) != 0) return -1;

    // Read the Dynamic Segments
    if (read_dynamic_info(ctx) != 0) return -1;

    return 0;
}

int read_ehdr(ElfContext *ctx) {
    if (ctx->size < sizeof(Elf64_Ehdr)) {
        return -1; 
    }

    // Defensively reset the reader to the start of the file
    br_seek(ctx->br, 0);

    /*
        e_ident
            This array of bytes specifies how to interpret the file, independent of the processor or the file's remaining contents.

        These bytes include the ELF magic number and, importantly, the ei_data field that signals endianness.
    */
    for (int i = 0; i < EI_NIDENT; i++) {
        if (br_read_u8(ctx->br, &ctx->eh.e_ident.raw[i]) != 0) {
            return -1;
        }
    }

    if (!is_valid_elf(&ctx->eh)) {
        return -1;
    }

    if (ctx->eh.e_ident.fields.ei_data == ELFDATA2LSB) {
        ctx->br->endian = ENDIAN_LITTLE;
    } else if (ctx->eh.e_ident.fields.ei_data == ELFDATA2MSB) {
        ctx->br->endian = ENDIAN_BIG;
    } else {
        return -1;
    }

    bool success = true;
    success &= (br_read_u16(ctx->br, &ctx->eh.e_type) == 0);
    success &= (br_read_u16(ctx->br, &ctx->eh.e_machine) == 0);
    success &= (br_read_u32(ctx->br, &ctx->eh.e_version) == 0);
    success &= (br_read_u64(ctx->br, &ctx->eh.e_entry) == 0);
    success &= (br_read_u64(ctx->br, &ctx->eh.e_phoff) == 0);
    success &= (br_read_u64(ctx->br, &ctx->eh.e_shoff) == 0);
    success &= (br_read_u32(ctx->br, &ctx->eh.e_flags) == 0);
    success &= (br_read_u16(ctx->br, &ctx->eh.e_ehsize) == 0);
    success &= (br_read_u16(ctx->br, &ctx->eh.e_phentsize) == 0);
    success &= (br_read_u16(ctx->br, &ctx->eh.e_phnum) == 0);
    success &= (br_read_u16(ctx->br, &ctx->eh.e_shentsize) == 0);
    success &= (br_read_u16(ctx->br, &ctx->eh.e_shnum) == 0);
    success &= (br_read_u16(ctx->br, &ctx->eh.e_shstrndx) == 0);

    if (!success) return -1;
    /*
        e_version
            This member identifies the file version:

            EV_NONE         Invalid version
            EV_CURRENT      Current version
    */
    if (ctx->eh.e_version != EV_CURRENT) return -1;

    return 0;
}

bool is_valid_elf(const Elf64_Ehdr *eh) {
    static const uint8_t magic[] = { 0x7f, 'E', 'L', 'F' };
    if (memcmp(eh->e_ident.raw, magic, 4) != 0) {
        return false;
    }

    if (eh->e_ident.raw[EI_VERSION] != EV_CURRENT) {
        return false;
    }

    // every padding byte should be set to 0
    for (size_t i = EI_PAD; i < EI_NIDENT; i++) {
        if (eh->e_ident.raw[i] != 0) return false;
    }

    return true;
}

int resolve_real_counts(ElfContext *ctx) {
    ctx->phnum = ctx->eh.e_phnum;
    ctx->shnum = ctx->eh.e_shnum;

    /*
        If the number of entries in the program header table is larger than or equal to PN_XNUM (0xffff),
        this member holds PN_XNUM (0xffff) and the real number of entries in the program header table
        is held in the sh_info member of the initial entry in section header table.
    */
    if (ctx->phnum >= PN_XNUM && ctx->eh.e_shoff != 0) {
        size_t info_pos = ctx->eh.e_shoff + offsetof(Elf64_Shdr, sh_info);
        if (br_read_u32_at(ctx->br, info_pos, &ctx->phnum) != 0) return -1;
    }

    /*
        If the number of entries in the section header table is larger than or equal to SHN_LORESERVE (0xff00),
        e_shnum holds the value zero and the real number of entries in the section header table is held
        in the sh_size member of the initial entry in section header table. Otherwise, the sh_size member of the
        initial entry in the section header table holds the value zero.
    */
    if (ctx->shnum == 0 && ctx->eh.e_shoff != 0) {
        size_t size_pos = ctx->eh.e_shoff + offsetof(Elf64_Shdr, sh_size);
        if (br_read_u32_at(ctx->br, size_pos, &ctx->shnum) != 0) return -1;
    }
    return 0;
}

int resolve_pt_interp(ElfContext *ctx) {
    /*
        The ELF header e_type ET_DYN is used for both PIE executables and Shared Obect files.
        Scan program headers for type PT_INTERP, the presence of which signals PIE.
    */
    for (uint16_t i = 0; i < ctx->eh.e_phnum; i++) {
        uint32_t p_type;
        size_t entry_pos = ctx->eh.e_phoff + (i * ctx->eh.e_phentsize);
        if (br_read_u32_at(ctx->br, entry_pos, &p_type) == 0) {
            if (p_type == PT_INTERP) {
                ctx->has_pt_interp = true;
                break;
            }
        }
    }
    return 0;
}

int read_phdrs(ElfContext *ctx) {
    if (ctx->phnum == 0) return 0;

    ctx->p_hdrs = calloc(ctx->phnum, sizeof(Elf64_Phdr));
    if (!ctx->p_hdrs) return -1;

    br_seek(ctx->br, ctx->eh.e_phoff);
    bool success = true;

    for (uint32_t i = 0; i < ctx->phnum; i++) {
        Elf64_Phdr *p = &ctx->p_hdrs[i];
        success &= (br_read_u32(ctx->br, &p->p_type) == 0);
        success &= (br_read_u32(ctx->br, &p->p_flags) == 0);
        success &= (br_read_u64(ctx->br, &p->p_offset) == 0);
        success &= (br_read_u64(ctx->br, &p->p_vaddr) == 0);
        success &= (br_read_u64(ctx->br, &p->p_paddr) == 0);
        success &= (br_read_u64(ctx->br, &p->p_filesz) == 0);
        success &= (br_read_u64(ctx->br, &p->p_memsz) == 0);
        success &= (br_read_u64(ctx->br, &p->p_align) == 0);
        if (!success) return -1;
    }
    return 0;
}

int read_shdrs(ElfContext *ctx) {
    if (ctx->shnum == 0) return 0;

    ctx->s_hdrs = calloc(ctx->shnum, sizeof(Elf64_Shdr));
    if (!ctx->s_hdrs) return -1;

    br_seek(ctx->br, ctx->eh.e_shoff);
    bool success = true;
    for (uint32_t i = 0; i < ctx->shnum; i++) {
        Elf64_Shdr *s = &ctx->s_hdrs[i];
        success &= (br_read_u32(ctx->br, &s->sh_name) == 0);
        success &= (br_read_u32(ctx->br, &s->sh_type) == 0);
        success &= (br_read_u64(ctx->br, &s->sh_flags) == 0);
        success &= (br_read_u64(ctx->br, &s->sh_addr) == 0);
        success &= (br_read_u64(ctx->br, &s->sh_offset) == 0);
        success &= (br_read_u64(ctx->br, &s->sh_size) == 0);
        success &= (br_read_u32(ctx->br, &s->sh_link) == 0);
        success &= (br_read_u32(ctx->br, &s->sh_info) == 0);
        success &= (br_read_u64(ctx->br, &s->sh_addralign) == 0);
        success &= (br_read_u64(ctx->br, &s->sh_entsize) == 0);
        if (!success) return -1;
    }
    return 0;
}

int read_special_sections(ElfContext *ctx) {
    for (uint32_t i = 0; i < ctx->shnum; i++) {
        Elf64_Shdr *sh = &ctx->s_hdrs[i];

        switch (sh->sh_type) {
            case SHT_STRTAB: {
                /*
                    .shstrtab / .strtab
                        This section holds null-terminated character sequences (strings). 
                        Commonly used for section names or symbol names. 
                        If loadable, attributes include SHF_ALLOC; otherwise, the bit is off. 
                        This section is of type SHT_STRTAB.
                */
                if (i == ctx->eh.e_shstrndx) {
                    ctx->shstrtab = (const char*)(ctx->data + sh->sh_offset);
                    ctx->shstrtab_sz = sh->sh_size;
                }
                break;
            }
            case SHT_DYNSYM: {
                /*
                    .dynsym
                        This section holds the dynamic linking symbol table, which is smaller
                        than .symtab and contains only symbols needed for dynamic linking. 
                        This section is of type SHT_DYNSYM. The attribute used is SHF_ALLOC.
                */
                ctx->dynsym_sh = sh;
                break;
            }
            case SHT_SYMTAB: {
                /*
                    .symtab
                        This section holds a complete symbol table, usually for debugging
                        and static linking. If included in a loadable segment, attributes
                        include SHF_ALLOC. This section is of type SHT_SYMTAB.
                */
                ctx->symtab_sh = sh;
                ctx->strtab_sz = sh->sh_size;
                break;
            }
            case SHT_GNU_HASH: {
                /*
                    .gnu.hash
                        This section holds a symbol hash table.
                        This section is of type SHT_GNU_HASH.
                        The attribute used is SHF_ALLOC.
                */
                ctx->hash_sh = sh;
                break;
            }
            case SHT_GNU_versym: {
                /*
                    .gnu.version
                        This section holds the symbol version table, an array of 16-bit
                        integers that associate symbol table entries with version definitions. 
                        This section is of type SHT_GNU_versym. The attribute used is SHF_ALLOC.
                */
                ctx->versym_sh = sh;
                ctx->versym = (const uint16_t *)(ctx->data + sh->sh_offset);
                ctx->versym_sz = sh->sh_size;
                break;
            }
            case SHT_GNU_verneed: {
                /*
                    .gnu.version_r
                        This section holds the version requirements for symbols provided
                        by external shared objects, stored as a list of ElfN_Verneed structures. 
                        This section is of type SHT_GNU_verneed. The attribute used is SHF_ALLOC.
                */
                ctx->verneed_sh = sh;
                ctx->verneed = (ctx->data + sh->sh_offset);
                ctx->verneed_sz = sh->sh_size;
                break;
            }
        }
    }
    // Resolve Dynamic Strings (.dynstr)
    if (resolve_dynstr(ctx) != 0) return -1;
    // Resolve Dynamic Strings (.strtab)
    if (resolve_strtab(ctx) != 0) return -1;
    /*
        The SHT_NOTE section header type handling is done in a second pass.
        This is done because distinguishing between various the SHT_NOTE sections
        depends on .shstrtab being populated for their section names,
        which may or may not be the case when these types are seen during the first pass.
    */
    for (uint32_t i = 0; i < ctx->shnum; i++) {
        Elf64_Shdr *sh = &ctx->s_hdrs[i];
        if (sh->sh_type != SHT_NOTE) {
            continue;
        }
        const char *name = get_section_name(ctx, sh->sh_name);
        if (strcmp(name, ".note.gnu.property") == 0) {
            ctx->note_gnu_property_sh = sh;
        } else if (strcmp(name, ".note.gnu.build-id") == 0) {
            ctx->note_gnu_build_id_sh = sh;
        } else if (strcmp(name, ".note.ABI-tag") == 0) {
            ctx->note_abi_tag_sh = sh;
        }
    }
    return 0;
}

int resolve_dynstr(ElfContext *ctx) {
    if (!ctx->dynsym_sh) return 0;
    /*
       .dynsym
              This section holds the dynamic linking symbol table. This section is of type SHT_DYNSYM. The attribute used is SHF_ALLOC.
        .dynstr
            This section holds strings needed for dynamic linking, most commonly the strings that represent the names associated with symbol table entries.
            This section is of type SHT_STRTAB. The attribute type used is SHF_ALLOC.

        The dynamic linking symbol table (.dynsym) doesn't store names as strings; it stores offsets.
        Its sh_link field points to the Dynamic String Table section (.dynstr) that holds the actual text for those symbols.
    */
    uint32_t link = ctx->dynsym_sh->sh_link;
    if (link < ctx->shnum) {
        Elf64_Shdr *sh = &ctx->s_hdrs[link];
        ctx->dynstr = (const char*)(ctx->data + sh->sh_offset);
        ctx->dynstr_sz = sh->sh_size;
    }
    return 0;
}

int resolve_strtab(ElfContext *ctx) {
    if (!ctx->symtab_sh) return 0;
    /*
       .symtab
              This section holds a symbol table. If the file has a loadable segment that includes the symbol table,
              the section's attributes will include the SHF_ALLOC bit.
              Otherwise, the bit will be off. This section is of type SHT_SYMTAB.
       .strtab
              This section holds strings, most commonly the strings that represent the names associated with symbol table entries.
              If the file has a loadable segment that includes the symbol string table, the section's attributes will include the SHF_ALLOC bit.
              Otherwise, the bit will be off. This section is of type SHT_STRTAB.

        The symbol table (.symtab) doesn't store names as strings; it stores offsets.
        Its sh_link field points to the String Table section (.strtab) that holds the actual text for those symbols.
    */
    uint32_t link = ctx->symtab_sh->sh_link;
    if (link < ctx->shnum) {
        Elf64_Shdr *sh = &ctx->s_hdrs[link];
        ctx->strtab    = (const char *)(ctx->data + sh->sh_offset);
        ctx->strtab_sz = sh->sh_size;
    }
    return 0;
}

int read_dynamic_info(ElfContext *ctx) {
    /*
        PT_DYNAMIC
        The array element specifies dynamic linking information.

        Scan the program header to find this one.
    */
    Elf64_Phdr *ph = NULL;
    for (uint32_t i = 0; i < ctx->phnum; i++) {
        if (ctx->p_hdrs[i].p_type == PT_DYNAMIC) {
            ph = &ctx->p_hdrs[i];
            break;
        }
    }
    if (!ph) return 0; // Not an error, just no dynamic info

    /*
        p_filesz
            This member holds the number of bytes in the file image of the segment.
        Get count from size of entire dynamic table divided the size of each element.
    */
    uint64_t calculated_count = ph->p_filesz / sizeof(Elf64_Dyn);
    // Check for overflow before casting
    if (calculated_count > UINT32_MAX) {
        // This is technically a corrupt ELF header
        return -1; 
    }
    // Safe cast
    ctx->dyn_count = (uint32_t)calculated_count;
    ctx->dyn_entries = calloc(ctx->dyn_count, sizeof(Elf64_Dyn));
    if (!ctx->dyn_entries) return -1;

    br_seek(ctx->br, ph->p_offset);
    for (uint32_t i = 0; i < ctx->dyn_count; i++) {
        br_read_u64(ctx->br, (uint64_t *)&ctx->dyn_entries[i].d_tag);
        br_read_u64(ctx->br, &ctx->dyn_entries[i].d_un.d_val);
        // Last dynamic entry is marked by DT_NULL, the rest is padding
        if (ctx->dyn_entries[i].d_tag == DT_NULL) {
            // Update count to include all elements and DT_NULL terminating element
            ctx->dyn_count = i + 1;
            break;
        }
    }

    /*
        The Dynamic Segment uses Virtual Addresses (VAs) for pointers. 
        We need the address (DT_STRTAB) and size (DT_STRSZ) 
        of the string table to resolve library names and search paths.
    */
    uint64_t vaddr = 0;
    for (uint32_t i = 0; i < ctx->dyn_count; i++) {
        if (ctx->dyn_entries[i].d_tag == DT_STRTAB) vaddr = ctx->dyn_entries[i].d_un.d_ptr;
        if (ctx->dyn_entries[i].d_tag == DT_STRSZ)  ctx->dynstr_sz = ctx->dyn_entries[i].d_un.d_val;
    }

    if (vaddr && ctx->dynstr_sz) {
        size_t off = vaddr_to_offset(vaddr, ctx->p_hdrs, ctx->phnum);
        // `(size_t)-1` is a sentinel value to signal the mapping was not found in file
        if (off != (size_t)-1 && off + ctx->dynstr_sz <= ctx->size) {
            ctx->dynstr = (const char *)(ctx->data + off);
        }
    }
    return 0;
}

size_t vaddr_to_offset(uint64_t vaddr, Elf64_Phdr *phdrs, uint32_t phnum) {
    /*
        the sentinel value `(size_t)-1` signals the virtual address was not found
        in the file. Used for invalid input, .bss variables that will exist in memory
        but do not exist in the file, or a virtual address not found in the segment
        of any PT_LOAD.

        The type size_t is unsigned. The cast of -1 to a size_t results in the largest
        possible size_t value, due to the wraparound behavior of two's complement.
    */
    if (!phdrs || phnum == 0) {
        return (size_t)-1;
    }

    /*
        The PT_DYNAMIC section provides pointers as Virtual Addresses (vaddr) 
        intended for runtime. Since we are parsing a static file, we must
        "back-map" these addresses to file offsets by finding the PT_LOAD
        segment that "owns" the memory range containing the vaddr.
    */
    for (uint32_t i = 0; i < phnum; i++) {
        /*
            Only PT_LOAD segments describe the actual mapping of bytes from
            the file into the process's virtual memory space.
        */
        if (phdrs[i].p_type != PT_LOAD) {
            continue;
        }

        // Get the segment virtual address range
        uint64_t seg_start = phdrs[i].p_vaddr;
        uint64_t seg_end   = phdrs[i].p_vaddr + phdrs[i].p_memsz;

        // Check if the requested virtual address falls within this segment's memory range
        if (vaddr >= seg_start && vaddr < seg_end) {
            /*
                Determine the relative displacement of the virtual address from
                the start of the segment. Since bytes are mapped contiguously, 
                this distance is identical in both memory and the file.
            */
            uint64_t offset_within_seg = vaddr - seg_start;

            /*
                ELF segments can have p_memsz > p_filesz. The difference
                represents the .bss section (uninitialized data).
                If the vaddr falls in this "extra" space, it has no
                corresponding byte in the file.
            */
            if (offset_within_seg >= phdrs[i].p_filesz) {
                // Address exists in RAM (as a zero), but not in the file.
                return (size_t)-1; 
            }

            /*
                Calculation: 
                (Target VAddr - Segment Start VAddr) + Segment File Offset
            */
            return (size_t)(offset_within_seg + phdrs[i].p_offset);
        }
    }

    return (size_t)-1; // VAddr does not belong to any loadable segment
}

void print_elf_header(ElfContext *ctx, Output *out) {
    Elf64_Ehdr *eh = &ctx->eh;

    output_printf(out, "ELF64 Header:\n");
    output_printf(out, "  Magic:   ");
    for (size_t i = 0; i < EI_NIDENT; i++) {
        output_printf(out, "%02x%s", eh->e_ident.raw[i], (i == EI_NIDENT - 1) ? "\n" : " ");
    }
    output_printf(out, "  %-*s %s\n", ELF_LABEL_WIDTH, "Class:", get_elf_class_str(eh->e_ident.fields.ei_class));
    output_printf(out, "  %-*s %s\n", ELF_LABEL_WIDTH, "Data:", get_elf_data_str(eh->e_ident.fields.ei_data));
    output_printf(out, "  %-*s %s\n", ELF_LABEL_WIDTH, "Version:", get_elf_e_ident_version_str(eh->e_ident.fields.ei_version));
    output_printf(out, "  %-*s %s\n", ELF_LABEL_WIDTH, "OS/ABI:", get_elf_osabi_str(eh->e_ident.fields.ei_osabi));
    output_printf(out, "  %-*s %u\n", ELF_LABEL_WIDTH, "ABI Version:", eh->e_ident.fields.ei_abiversion);
    // Use the flag cached by resolve_pt_interp
    output_printf(out, "  %-*s %s\n", ELF_LABEL_WIDTH, "Type:", get_elf_e_type_str(eh->e_type, ctx->has_pt_interp));
    output_printf(out, "  %-*s %s\n", ELF_LABEL_WIDTH, "Machine:", get_elf_machine_str(eh->e_machine));
    output_printf(out, "  %-*s %s\n", ELF_LABEL_WIDTH, "Version:", get_elf_version_str(eh->e_version));
    output_printf(out, "  %-*s 0x%" PRIx64 "\n", ELF_LABEL_WIDTH, "Entry point address:", eh->e_entry);
    output_printf(out, "  %-*s %" PRIu64 " (bytes into file)\n", ELF_LABEL_WIDTH, "Start of program headers:", eh->e_phoff);
    output_printf(out, "  %-*s %" PRIu64 " (bytes into file)\n", ELF_LABEL_WIDTH, "Start of section headers:", eh->e_shoff);
    output_printf(out, "  %-*s 0x%" PRIx32 "\n", ELF_LABEL_WIDTH, "Flags:", eh->e_flags);
    output_printf(out, "  %-*s %u (bytes)\n", ELF_LABEL_WIDTH, "Size of this header:", eh->e_ehsize);
    output_printf(out, "  %-*s %u (bytes)\n", ELF_LABEL_WIDTH, "Size of program headers:", eh->e_phentsize);
    // Use the real_phnum we computed in resolve_real_counts
    output_printf(out, "  %-*s %u\n", ELF_LABEL_WIDTH, "Number of program headers:", ctx->phnum);
    output_printf(out, "  %-*s %u (bytes)\n", ELF_LABEL_WIDTH, "Size of section headers:", eh->e_shentsize);
    // Use the real_shnum we computed in resolve_real_counts
    output_printf(out, "  %-*s %u\n", ELF_LABEL_WIDTH, "Number of section headers:", ctx->shnum);
    output_printf(out, "  %-*s %u\n\n", ELF_LABEL_WIDTH, "Section header string table index:", eh->e_shstrndx);
}

const char* get_elf_class_str(unsigned char ei_class) {
    switch (ei_class) {
        case ELFCLASSNONE: return "Invalid class";
        case ELFCLASS32: return "ELF32";
        case ELFCLASS64: return "ELF64";
        default: return "<unknown>";
    }
}

const char* get_elf_data_str(unsigned char ei_data) {
    switch (ei_data) {
        case ELFDATANONE: return "Unknown data format";
        case ELFDATA2LSB: return "2's complement, little endian";
        case ELFDATA2MSB: return "2's complement, big endian";
        default: return "<unknown>";
    }
}

const char* get_elf_e_ident_version_str(unsigned char ei_version) {
    switch (ei_version) {
        case EV_NONE: return "0 (invalid)";
        case EV_CURRENT: return "1 (current)";
        default: return "<unknown>";
    }
}

const char* get_elf_osabi_str(unsigned char ei_osbi) {
    switch (ei_osbi) {
        case ELFOSABI_NONE: /* same as ELFOSABI_SYSV */
            return "UNIX System V ABI";
        case ELFOSABI_HPUX:
            return "HP-UX ABI";
        case ELFOSABI_NETBSD:
            return "NetBSD ABI";
        case ELFOSABI_LINUX:
            return "Linux ABI";
        case ELFOSABI_SOLARIS:
            return "Solaris ABI";
        case ELFOSABI_IRIX:
            return "IRIX ABI";
        case ELFOSABI_FREEBSD:
            return "FreeBSD ABI";
        case ELFOSABI_TRU64:
            return "TRU64 UNIX ABI";
        case ELFOSABI_ARM:
            return "ARM architecture ABI";
        case ELFOSABI_STANDALONE:
            return "Stand-alone (embedded) ABI";
        default: return "<unknown>";
    }
}

const char* get_elf_e_type_str(uint16_t e_type, bool has_pt_interp) {
    /*
        e_type This member of the structure identifies the object file type:

            ET_NONE         An unknown type.
            ET_REL          A relocatable file.
            ET_EXEC         An executable file.
            ET_DYN          A shared object.
            ET_CORE         A core file.
    */
    switch (e_type) {
        case ET_NONE: return "Unknown file type";
        case ET_REL: return "Relocatable file";
        case ET_EXEC: return "Executable file";
        case ET_DYN: {
            /*
                ET_DYN is the type for both PIE executables and Shared object files
            */
            if (has_pt_interp) {
                return "DYN (Position-Independent Executable file)";
            } else {
                return "Shared object file";
            }
        }
        case ET_CORE: return "Core file";
        default: return "<unknown>";
    }   
}

const char* get_elf_machine_str(uint16_t e_machine) {
    switch (e_machine) {
#define X(kind, val, str) case kind: return str;
        ELF_MACHINES
#undef X
        default: return "<unknown machine>";
    }
}

const char* get_elf_version_str(uint32_t e_version) {
    switch (e_version) {
        case (uint32_t)0: return "0x0";
        case (uint32_t)1: return "0x1";
        default: return "<unknown version>";
    }
}

void print_section_headers(const ElfContext *ctx, Output *out) {
    output_printf(out, "Section Headers:\n");
    output_printf(out, "  [%s] %-17s %-16s %-17s %s\n", "Nr", "Name", "Type", "Address", "Offset");
    output_printf(out, "       %-17s %-16s %-6s %-5s %-5s %s\n", "Size", "EntSize", "Flags", "Link", "Info", "Align");
    for (uint32_t i = 0; i < ctx->shnum; i++) {
        Elf64_Shdr *sh = &ctx->s_hdrs[i];
        char flag_buf[16];
        sh_flags_to_string(sh->sh_flags, flag_buf, sizeof(flag_buf));

        // Clean name resolution using our helper
        const char *name = get_section_name(ctx, sh->sh_name);

        output_printf(out,
            "  [%2u] %-17.17s %-16s %016" PRIx64 "  %08" PRIx64 "\n",
            i, name, get_sh_type_str(sh->sh_type),
            sh->sh_addr, sh->sh_offset);

        output_printf(out,
            "       %016" PRIx64 "  %016" PRIx64 " %3s %5u %5u %5" PRIu64 "\n",
            sh->sh_size, sh->sh_entsize, flag_buf,
            sh->sh_link, sh->sh_info, sh->sh_addralign);
    }
    output_printf(out, "Key to Flags:\n"
        "W (write), A (alloc), X (execute), M (merge), S (strings), I (info),\n"
        "L (link order), O (extra OS processing required), G (group), T (TLS),\n"
        "C (compressed), x (unknown), o (OS specific), E (exclude),\n"
        "D (mbind), l (large), p (processor specific)\n\n");
}

void sh_flags_to_string(uint64_t flags, char *out, size_t outsz) {
    if (!out) return;
    char *p = out;
    char *end = out + outsz - 1;

    #define ADD(ch) do { if (p < end) *p++ = (ch); } while (0)

    if (flags & SHF_WRITE)            ADD('W');
    if (flags & SHF_ALLOC)            ADD('A');
    if (flags & SHF_EXECINSTR)        ADD('X');
    if (flags & SHF_MERGE)            ADD('M');
    if (flags & SHF_STRINGS)          ADD('S');
    if (flags & SHF_INFO_LINK)        ADD('I');
    if (flags & SHF_LINK_ORDER)       ADD('L');
    if (flags & SHF_OS_NONCONFORMING) ADD('O');
    if (flags & SHF_GROUP)            ADD('G');
    if (flags & SHF_TLS)              ADD('T');
    if (flags & SHF_COMPRESSED)       ADD('C');
    if (flags & SHF_EXCLUDE)           ADD('E');

    /* Handle classes */
    if (flags & SHF_MASKOS)   ADD('o');
    if (flags & SHF_MASKPROC) ADD('p');

    /* Any unknown bits left? */
    uint64_t known =
        SHF_WRITE | SHF_ALLOC | SHF_EXECINSTR | SHF_MERGE |
        SHF_STRINGS | SHF_INFO_LINK | SHF_LINK_ORDER |
        SHF_OS_NONCONFORMING | SHF_GROUP | SHF_TLS |
        SHF_COMPRESSED | SHF_EXCLUDE |
        SHF_MASKOS | SHF_MASKPROC;

    if (flags & ~known)
        ADD('x');

    *p = '\0';
}

const char* get_section_name(const ElfContext *ctx, uint32_t name_offset) {
    if (!ctx->shstrtab || name_offset >= ctx->shstrtab_sz) {
        return "<invalid>";
    }
    /*
        The Section Header found at the e_shstrndx index contains a member sh_offset.
        This value represents the byte offset from the beginning of the file to the start of the Section Name String Table (.shstrtab).
        For any other section header, the member sh_name points to the offset from the start of .shstrtab where
        its name occurs in a null-terminated string.
    */
    return ctx->shstrtab + name_offset;
}

const char* get_sh_type_str(uint32_t sh_type) {
    #define X(kind, val, str) if (sh_type == kind) return str;
    SECTION_HEADER_TYPES
    #undef X
    return "<unknown section header type>";
}

void print_program_headers(const ElfContext *ctx, Output *out) {
    if (ctx->phnum == 0) return;
    output_printf(out, "\nProgram Headers:\n");
    output_printf(out, "  %-14s %-18s %-18s %-18s\n", "Type", "Offset", "VirtAddr", "PhysAddr");
    output_printf(out, "  %-14s %-18s %-18s %-7s %s\n", "", "FileSiz", "MemSiz", "Flags", "Align");
    for (uint32_t i = 0; i < ctx->phnum; i++) {
        const Elf64_Phdr *ph = &ctx->p_hdrs[i];

        output_printf(out, "  %-14s 0x%016" PRIx64 " 0x%016" PRIx64 " 0x%016" PRIx64 "\n",
                    get_p_type_str(ph->p_type), ph->p_offset, ph->p_vaddr, ph->p_paddr);

        output_printf(out, "                 0x%016" PRIx64 " 0x%016" PRIx64 "  %s      0x%" PRIx64 "\n",
                    ph->p_filesz, ph->p_memsz, get_p_flags_str(ph->p_flags), ph->p_align);

        // Print the interpreter path if this is a PT_INTERP segment
        const char *interp = get_interpreter_path(ctx, ph);
        if (interp) {
            output_printf(out, "      [Requesting program interpreter: %.*s]\n",
                         (int)ph->p_filesz, interp);
        }
    }
}

const char* get_p_type_str(uint32_t p_type) {
    switch (p_type) {
        case PT_NULL:    return "NULL";
        case PT_LOAD:    return "LOAD";
        case PT_DYNAMIC: return "DYNAMIC";
        case PT_INTERP:  return "INTERP";
        case PT_NOTE:    return "NOTE";
        case PT_SHLIB:   return "SHLIB";
        case PT_PHDR:    return "PHDR";
        case PT_TLS:     return "TLS";
        case PT_GNU_EH_FRAME: return "GNU_EH_FRAME";
        case PT_GNU_STACK:    return "GNU_STACK";
        case PT_GNU_RELRO:    return "GNU_RELRO";
        case PT_GNU_PROPERTY: return "GNU_PROPERTY";
        default: return "<unknown>";
    }
}

const char* get_p_flags_str(uint32_t flags) {
    static char fstr[4];
    fstr[0] = (flags & 0x4) ? 'R' : ' '; // PF_R
    fstr[1] = (flags & 0x2) ? 'W' : ' '; // PF_W
    fstr[2] = (flags & 0x1) ? 'E' : ' '; // PF_X
    fstr[3] = '\0';
    return fstr;
}

const char* get_interpreter_path(const ElfContext *ctx, const Elf64_Phdr *ph) {
    if (ph->p_type != PT_INTERP) return NULL;
    
    // Safety check using our context size
    if (ph->p_offset + ph->p_filesz > ctx->size) return NULL;
    /*
        PT_INTERP
        The array element specifies the location and size of a null-terminated pathname to invoke as an interpreter.
        This segment type is meaningful only for executable files (though it may occur for shared objects).
        However it may not occur more than once in a file. If it is present, it must precede any loadable segment entry.
    */
    return (const char *)(ctx->data + ph->p_offset);
}

void print_section_to_segment_mapping(const ElfContext *ctx, Output *out) {
    output_printf(out, "\n Section to Segment mapping:\n");
    output_printf(out, "  Segment Sections...\n");
    for (uint32_t i = 0; i < ctx->phnum; i++) {
        const Elf64_Phdr *ph = &ctx->p_hdrs[i];
        output_printf(out, "   %02u     ", i);

        for (uint32_t j = 0; j < ctx->shnum; j++) {
            const Elf64_Shdr *sh = &ctx->s_hdrs[j];

            if (is_section_in_segment(sh, ph)) {
                const char *name = get_section_name(ctx, sh->sh_name);
                output_printf(out, "%s ", name);
            }
        }
        output_printf(out, "\n");
    }
    output_printf(out, "\n");
}

bool is_section_in_segment(const Elf64_Shdr *sh, const Elf64_Phdr *ph) {
    /*
        SHF_ALLOC
            This section occupies memory during process execution.
            Some control sections do not reside in the memory image of an object file.
            This attribute is off for those sections.
        
        Ignore sections that will not reside in memory during process execution.
    */
    if (!(sh->sh_flags & SHF_ALLOC)) return false;

    // Ignore empty sections
    if (sh->sh_size == 0) return false;
    /*
        Virtual Memory Address Matching
        Used for executables and shared libraries.
        If the segment has a memory size (p_memsz > 0), we check if the
        section's virtual address range [addr, addr + size] fits entirely
        within the segment's virtual address range [vaddr, vaddr + memsz].
        Note: This correctly handles the .bss section, which has a
        memory size but zero file size.
    */
    if (ph->p_memsz > 0) {
        if (sh->sh_addr >= ph->p_vaddr && 
            (sh->sh_addr + sh->sh_size) <= (ph->p_vaddr + ph->p_memsz)) {
            return true;
        }
    }

    /*
        File Offset Matching
        Used for non-loadable segments or relocatable object files.
        If the segment has a size on disk (p_filesz > 0), we check if
        the section's raw bytes in the file [offset, offset + size] 
        fit within the segment's file region [p_offset, p_offset + filesz].
        This is a fallback/secondary check for segments like PT_NOTE
        or PT_TLS that might be defined by their file position rather
        than their runtime address.
    */
    if (ph->p_filesz > 0) {
        if (sh->sh_offset >= ph->p_offset && 
            (sh->sh_offset + sh->sh_size) <= (ph->p_offset + ph->p_filesz)) {
            return true;
        }
    }

    // No match found in either Memory or File coordinates
    return false;
}

void print_dynamic_section(const ElfContext *ctx, Output *out) {
    if (!ctx->dyn_entries) return;
    output_printf(out, "\nDynamic section contains %u entries:\n", ctx->dyn_count);
    output_printf(out, "  %-18s %-20s %s\n", "Tag", "Type", "Name/Value");
    for (uint32_t i = 0; i < ctx->dyn_count; i++) {
        Elf64_Dyn *entry = &ctx->dyn_entries[i];
        const char *tag_name = get_dynamic_type_str(entry);
        
        output_printf(out, "  0x%016" PRIx64 " %-20s ", (uint64_t)entry->d_tag, tag_name);

        // Resolve strings for specific tags
        const char *str = NULL;
        if (entry->d_tag == DT_NEEDED || entry->d_tag == DT_SONAME || 
            entry->d_tag == DT_RPATH  || entry->d_tag == DT_RUNPATH) {
            str = get_dynamic_string(ctx, entry->d_un.d_val);
        }

        if (str) {
            output_printf(out, "Shared library: [%s]\n", str);
        } else if (entry->d_tag == DT_NULL) {
            output_printf(out, "\n");
        } else {
            char val_buf[128];
            format_dynamic_value(entry, ctx->dynstr, ctx->dynstr_sz, val_buf, sizeof(val_buf));
            output_printf(out, "%s\n", val_buf);
        }
    }
    output_printf(out, "\n");
}

const char* get_dynamic_type_str(const Elf64_Dyn *dyn) {
#define X(kind, val, str) if (dyn->d_tag == (val)) return str;
    DYNAMIC_ENTRY_TYPES
#undef X
    if (dyn->d_tag >= DT_LOOS && dyn->d_tag <= DT_HIOS){
        return "OS-specific";
    }
    if (dyn->d_tag >= DT_LOPROC && dyn->d_tag <= DT_HIPROC){
        return "Processor-specific";
    }
    return "<unknown dynamic tag>";
}

const char* get_dynamic_string(const ElfContext *ctx, uint64_t offset) {
    if (!ctx->dynstr || offset >= ctx->dynstr_sz) {
        return NULL;
    }
    return ctx->dynstr + offset;
}

const char *format_dynamic_value(const Elf64_Dyn *dyn,
                     const char *dynstr,
                     size_t dynstr_size,
                     char *buf,
                     size_t buflen) {
    if (!dynstr) return "Invalid dynamic string table address";
    size_t maxlen = 0;
    size_t used = 0;
    /*
        d_tag kind      | Meaning of d_un
        String tags     | d_un.d_val = offset into .dynstr
        Address tags	| d_un.d_ptr = virtual address
        Size tags       | d_un.d_val = byte count
        Enum tags       | d_un.d_val = symbolic constant
        Bitmask tags	| d_un.d_val = flags
    */
    switch (dyn->d_tag) {
    /*
        STRING OFFSETS
        These tags point to names (libraries, search paths) in the .dynstr table.
     */
    case DT_NEEDED:   /* Dependency library name (e.g., "libc.so.6") */
    case DT_SONAME:   /* Shared object "internal" name */
    case DT_RPATH:    /* Legacy library search path */
    case DT_RUNPATH:  /* Modern library search path */
        // Validation: Ensure the string offset doesn't exceed the table size
        if (dyn->d_un.d_val >= dynstr_size) {
            snprintf(buf, buflen, "<invalid dynstr offset>");
            break;
        }
        // Calculate remaining space in the string table to prevent buffer overflow
        maxlen = dynstr_size - dyn->d_un.d_val;
        if (maxlen >= buflen) maxlen = buflen - 1;
        // Extract the string directly from the mapped .dynstr section
        memcpy(buf, dynstr + dyn->d_un.d_val, maxlen);
        buf[maxlen] = '\0';
        break;
    /*
        VIRTUAL ADDRESSES (POINTERS)
        These tags provide the runtime location of other important ELF tables.
     */
    case DT_INIT:      /* Address of initialization function */
    case DT_FINI:      /* Address of termination function */
    case DT_PLTGOT:    /* Address of the Global Offset Table */
    case DT_HASH:      /* Address of the Symbol Hash table */
    case DT_GNU_HASH:  /* Address of the GNU-style Hash table */
    case DT_STRTAB:    /* Address of the Dynamic String Table */
    case DT_SYMTAB:    /* Address of the Dynamic Symbol Table */
    case DT_RELA:      /* Address of the Relocation Table (.rela.dyn) */
    case DT_JMPREL:    /* Address of the PLT Relocation Table (.rela.plt) */
    case DT_VERSYM:    /* Address of the Symbol Version Table (.gnu.version) */
    case DT_VERNEED:   /* Address of the Version Needed Table (.gnu.version_r) */
        snprintf(buf, buflen, "0x%" PRIx64, dyn->d_un.d_ptr);
        break;
    /*
        SIZE AND ENTSIZE (COUNTS)
        These describe the physical dimensions of the tables listed above.
     */
    case DT_INIT_ARRAYSZ:
    case DT_FINI_ARRAYSZ:
    case DT_STRSZ:      /* Size of the .dynstr table in bytes */
    case DT_SYMENT:     /* Size of one symbol entry (usually 24 bytes) */
    case DT_RELASZ:     /* Total size of the relocation table */
    case DT_RELAENT:    /* Size of one relocation entry (usually 24 bytes) */
    case DT_PLTRELSZ:   /* Total size of PLT relocations */
        snprintf(buf, buflen, "%" PRIu64 " (bytes)", dyn->d_un.d_val);
        break;
    /*
        ENUMERATIONS
        Tells the linker what logic to use for relocations (REL vs RELA).
     */
    case DT_PLTREL:
        snprintf(buf, buflen, "%s",
            dyn->d_un.d_val == DT_RELA ? "RELA" :
            dyn->d_un.d_val == DT_REL  ? "REL"  :
                                        "<unknown>");
        break;
    /*
        BITMASK FLAGS (LEGACY)
        General flags indicating how the object should be bound.
     */
    case DT_FLAGS:
        buf[0] = '\0';
        if (dyn->d_un.d_val & DF_BIND_NOW) {
            snprintf(buf, buflen, "BIND_NOW");
        }
        break;
    /*
        BITMASK FLAGS (MODERN / STATE)
        Precise flags for Position Independent Executables and immediate binding.
     */
    case DT_FLAGS_1:
        snprintf(buf, buflen, "Flags:");
        if (dyn->d_un.d_val & DF_1_NOW) {
            used = strlen(buf);
            snprintf(buf + used, buflen - used, " NOW");
        }
        if (dyn->d_un.d_val & DF_1_PIE) {
            used = strlen(buf);
            snprintf(buf + used, buflen - used, " PIE");
        }
        break;
    /*
        COUNTERS
        Basic integers representing a count of entries.
     */
    case DT_VERNEEDNUM: /* Number of entries in .gnu.version_r */
    case DT_RELACOUNT:  /* Relative relocation count (for optimization) */
        snprintf(buf, buflen, "%" PRIu64, dyn->d_un.d_val);
        break;
    case DT_NULL:       /* Terminator entry for the dynamic array */
        snprintf(buf, buflen, "0x0");
        break;
    default:
        // Fallback for processor-specific tags (DT_LOPROC through DT_HIPROC)
        snprintf(buf, buflen, "0x%" PRIx64, dyn->d_un.d_val);
        break;
    }
    return buf;
}

void print_relocations(const ElfContext *ctx, Output *out) {
    for (uint32_t i = 0; i < ctx->shnum; i++) {
        const Elf64_Shdr *sh = &ctx->s_hdrs[i];

        if (sh->sh_type != SHT_RELA) continue;

        const char *section_name = get_section_name(ctx, sh->sh_name);
        uint32_t entries_count = (uint32_t)(sh->sh_size / sh->sh_entsize);

        output_printf(out, "Relocation section '%s' at offset 0x%" PRIx64 " contains %u entries:\n",
                      section_name, sh->sh_offset, entries_count);
        output_printf(out, "  %-12s  %-12s %-17s %-16s %s\n",
                      "Offset", "Info", "Type", "Sym. Value", "Sym. Name + Addend");

        for (uint32_t j = 0; j < entries_count; j++) {
            // Memory-map access instead of br_read
            const Elf64_Rela *rel = (const Elf64_Rela *)(ctx->data + sh->sh_offset) + j;
            /*
                r_info is bit-packed. 
                Upper 32 bits = Index into the Symbol Table (.dynsym).
                    Which symbol?
                Lower 32 bits = Relocation Type (e.g., R_X86_64_64, R_X86_64_GLOB_DAT).
                    Answers the question of how the linker should do the patch.
            */
            uint32_t sym_idx = (uint32_t)ELF64_R_SYM(rel->r_info);
            uint32_t type = (uint32_t)ELF64_R_TYPE(rel->r_info);
            if (sym_idx == 0) {
                /*
                    A relative relocation.
                    Modern binaries are usually PIE (Position Independent Executables).
                    This means the OS can load the binary at a random base address in RAM (ASLR).
                    The Addend (e.g., 12c0): This is the "Base Offset."
                    
                    The relocation tells the loader: "Take the address where you loaded this program,
                    add 12c0 to it, and write that result into the memory at r_offset of this entry."
                */
                output_printf(out, "%012" PRIx64 "  %012" PRIx64 " %-17s %-16s %" PRIx64 "\n",
                              rel->r_offset, rel->r_info, get_rela_type_str(type), 
                              "", (uint64_t)rel->r_addend);
            } else {
                /*
                    If sym_idx > 0, this is a "Named Relocation" (like GLOB_DAT or JUMP_SLOT).
                    The binary is saying: "I don't know the address of this symbol; 
                    look it up by name in the Dynamic Symbol Table (.dynsym)."
                */
                SymbolInfo sym;
                resolve_dynamic_symbol_info(ctx, sym_idx, &sym);

                output_printf(out, "%012" PRIx64 "  %012" PRIx64 " %-17s %016" PRIx64 " %s + %" PRIx64 "\n",
                              rel->r_offset, rel->r_info, get_rela_type_str(type),
                              sym.value, sym.name, (uint64_t)rel->r_addend);
            }
        }
        output_printf(out, "\n");
    }
}

const char *get_rela_type_str(uint32_t type) {
    switch (type) {
        // x86-64 relocation types (System V AMD64 ABI)
        case R_X86_64_NONE:  return "R_X86_64_NONE";
        case R_X86_64_64:  return "R_X86_64_64";
        case R_X86_64_PC32:  return "R_X86_64_PC32";
        case R_X86_64_GOT32:  return "R_X86_64_GOT32";
        case R_X86_64_PLT32:  return "R_X86_64_PLT32";
        case R_X86_64_COPY:  return "R_X86_64_COPY";
        case R_X86_64_GLOB_DAT:  return "R_X86_64_GLOB_DAT";
        case R_X86_64_JUMP_SLOT:  return "R_X86_64_JUMP_SLO";  // R_X86_64_JUMP_SLOT truncated to 17 chars to match readelf
        case R_X86_64_RELATIVE:  return "R_X86_64_RELATIVE";
        case R_X86_64_GOTPCREL:  return "R_X86_64_GOTPCREL";
        case R_X86_64_32: return "R_X86_64_32";
        case R_X86_64_32S: return "R_X86_64_32S";
        case R_X86_64_16: return "R_X86_64_16";
        case R_X86_64_PC16: return "R_X86_64_PC16";
        case R_X86_64_8: return "R_X86_64_8";
        case R_X86_64_PC8: return "R_X86_64_PC8";
        case R_X86_64_DTPMOD64: return "R_X86_64_DTPMOD64";
        case R_X86_64_DTPOFF64: return "R_X86_64_DTPOFF64";
        case R_X86_64_TPOFF64: return "R_X86_64_TPOFF64";
        case R_X86_64_TLSGD: return "R_X86_64_TLSGD";
        case R_X86_64_TLSLD: return "R_X86_64_TLSLD";
        case R_X86_64_DTPOFF32: return "R_X86_64_DTPOFF32";
        case R_X86_64_GOTTPOFF: return "R_X86_64_GOTTPOFF";
        case R_X86_64_TPOFF32: return "R_X86_64_TPOFF32";
        case R_X86_64_PC64: return "R_X86_64_PC64";
        case R_X86_64_GOTOFF64: return "R_X86_64_GOTOFF64";
        case R_X86_64_GOTPC32: return "R_X86_64_GOTPC32";
        case R_X86_64_SIZE32: return "R_X86_64_SIZE32";
        case R_X86_64_SIZE64: return "R_X86_64_SIZE64";
        case R_X86_64_GOTPC32_TLSDESC: return "R_X86_64_GOTPC32_TLSDESC";
        case R_X86_64_TLSDESC_CALL: return "R_X86_64_TLSDESC_CALL";
        case R_X86_64_TLSDESC: return "R_X86_64_TLSDESC";
        case R_X86_64_IRELATIVE: return "R_X86_64_IRELATIVE";
        case R_X86_64_RELATIVE64: return "R_X86_64_RELATIVE64";
        case R_X86_64_GOTPCRELX: return "R_X86_64_GOTPCRELX";
        case R_X86_64_REX_GOTPCRELX: return "R_X86_64_REX_GOTPCRELX";
        default: return "<unknown>";
    }
}

void resolve_dynamic_symbol_info(const ElfContext *ctx, uint32_t sym_idx, SymbolInfo *info) {
    memset(info, 0, sizeof(*info));
    if (!ctx->dynsym_sh || sym_idx >= (ctx->dynsym_sh->sh_size / sizeof(Elf64_Sym))) return;
    /*
        The function read_special_sections found the section header for the dynamic symbol table
        and stored it in the context. Its sh_offset member points to the start of the dynamic symbol
        table. The sym_idx index is used to access an Elf64_Sym element in that table.
        The same sym_idx index used here for .dynsm[sym_idx] is also used below for .gnu.version[sym_idx];
        the tables have parallel entries for the symbol string and its version id.
        The version ID is resolved by walking the .gnu.version_r linked list until finding a Elf64_Vernaux
        where vna_other equals the version ID, which gives you the string offset for "GLIBC_2.2.5".
        Example:
        sym_idx = 1 (e.g., free):
        .dynsym[1]  → Elf64_Sym  { st_name → "free", st_value = 0, ... }
        .gnu.version[1] → uint16_t 0x0002  (version ID 2)
        .gnu.version_r → Elf64_Verneed linked list → Elf64_Vernaux entries → vna_other ID match
    */
    const Elf64_Sym *sym = (const Elf64_Sym *)(ctx->data + ctx->dynsym_sh->sh_offset) + sym_idx;
    info->value = sym->st_value;
    
    // Safety check for string table index
    const char *base_name = "";
    if (sym->st_name < ctx->dynstr_sz) {
        /*
            st_name
            This member holds an index into the object file's symbol string table,
            which holds character representations of the symbol names.
            If the value is non‐zero, it represents a string table index that gives the symbol name.
            Otherwise, the symbol has no name.
        */
        base_name = ctx->dynstr + sym->st_name;
    }

    const char *ver = get_gnu_version_string(ctx, sym_idx, false);

    if (ver && *ver) {
        snprintf(info->full_name, sizeof(info->full_name), "%s@%s", base_name, ver);
    } else {
        snprintf(info->full_name, sizeof(info->full_name), "%s", base_name);
    }
    info->name = info->full_name;
}

const char *get_gnu_version_string(const ElfContext *ctx, uint32_t sym_idx, bool print_special_versions) {
    /*
        We need three pieces of data to resolve a version:
            - versym: The index table (corresponds 1:1 with the symbol table).
            - verneed: The "dictionary" of version requirement structures.
            - dynstr: The string table where the actual text (e.g., "GLIBC_2.2.5") lives.
     */
    if (!ctx->versym || !ctx->verneed || !ctx->dynstr) {
        return NULL;
    }

    /*
        Each entry in .gnu.version is a 16-bit integer (Elf64_Half). 
        We must ensure the symbol index we're looking up isn't past the end of the section.
     */
    if ((uint64_t)sym_idx * sizeof(uint16_t) >= ctx->versym_sz) {
        return NULL;
    }

    /*
        The .gnu.version table uses the high bit (0x8000) as a "hidden" flag
        (meaning the symbol is not available to the linker, only to the loader).
        We mask with 0x7FFF to get the actual Version ID.
        Special IDs:
        0: Local symbol - No versioning.
        1: Global symbol - Unversioned (default).
        Example of same version ID with either hidden flag value:
        0x0002  → version 2, not hidden
        0x8002  → version 2, hidden
     */
    uint16_t ver_idx = ctx->versym[sym_idx] & 0x7FFF;
    if (ver_idx <= 1) {
        if (print_special_versions) {
            if (ver_idx == 0) return "*local*";
            if (ver_idx == 1) return "*global*";
        }
        return NULL;
    }

    /*
        The .gnu.version_r section is a linked list of Elf64_Verneed structures.
        Each Verneed represents a LIBRARY (e.g., "libc.so.6").
        The offset is initialized to 0 for the start of this linked list.
        The condition of the while loop accounts for the current offset, always
        pointing to the start of a Elf64_Verneed struct, and the size needed to fit
        one of those structs. The function read_special_sections derived verneed_sz
        from the dynamic symbol section header sh_size.
     */
    uint32_t need_off = 0;
    while (need_off + sizeof(Elf64_Verneed) <= ctx->verneed_sz) {
        const Elf64_Verneed *vn = (const Elf64_Verneed *)(ctx->verneed + need_off);
        
        /*
            vn->vn_aux is a byte offset from the start of THIS Verneed
            to the first 'Auxiliary' record (Elf64_Vernaux).

            need_off: absolute byte offset of the current Verneed from ctx->verneed
            vn->vn_aux: byte offset from that Verneed to its first Vernaux

            A Vernaux represents a specific VERSION within that library (e.g., "GLIBC_2.34").
         */
        uint32_t aux_off = need_off + vn->vn_aux;
        /*
            vn->vn_cnt tells us how many Vernaux records this Verneed owns.
            Loop through all version records associated with this specific library.
         */
        for (uint16_t k = 0; k < vn->vn_cnt; k++) {
            // Bounds check before dereferencing.
            if (aux_off + sizeof(Elf64_Vernaux) > ctx->verneed_sz) break;
            
            const Elf64_Vernaux *vna = (const Elf64_Vernaux *)(ctx->verneed + aux_off);

            /*
                MATCHING:
                vna->vna_other is the ID that the loader uses to match symbols.
                Mirrors the high bit (0x8000) usage as a "hidden" flag from .gnu.version ID.
                We mask with 0x7FFF to get the actual Version ID.
                Example of same version ID with either hidden flag value:
                0x0002  → version 2, not hidden
                0x8002  → version 2, hidden
             */
            if ((vna->vna_other & 0x7FFF) == ver_idx) {
                /*
                    vna->vna_name is an offset into the .dynstr table.
                    This is where "GLIBC_2.X" is actually stored.
                 */
                return get_dynamic_string(ctx, vna->vna_name);
            }

            /*
                Move to the next version record (Vernaux) within the same library.
                vna_next is a byte offset from the start of the current Vernaux.
             */
            if (vna->vna_next == 0) break;
            aux_off += vna->vna_next;
        }

        /*
            Move to the next Library record (Verneed).
            vn_next is a byte offset from the start of the current Verneed.
         */
        if (vn->vn_next == 0) break;
        need_off += vn->vn_next;
    }

    return NULL;
}

void print_dynamic_symbols(const ElfContext *ctx, Output *out) {
    if (!ctx->dynsym_sh) return;

    uint32_t dynsym_count = (uint32_t)(ctx->dynsym_sh->sh_size / sizeof(Elf64_Sym));

    output_printf(out, "Symbol table '.dynsym' contains %u %s:\n",
                  dynsym_count, dynsym_count == 1 ? "entry" : "entries");
    output_printf(out, "%5s %-16s %5s %-7s %-6s %-8s %3s %s\n",
                "Num:", "Value", "Size", "Type", "Bind", "Vis", "Ndx", "Name");

    for (uint32_t i = 0; i < dynsym_count; i++) {
        const Elf64_Sym *sym = (const Elf64_Sym *)(ctx->data + ctx->dynsym_sh->sh_offset) + i;

        SymbolInfo info;
        resolve_dynamic_symbol_info(ctx, i, &info);

        char ndx_buf[8];
        get_sym_ndx_str(sym->st_shndx, ndx_buf, sizeof(ndx_buf));

        uint16_t ver_idx = 0;
        if (ctx->versym && (uint64_t)i * sizeof(uint16_t) < ctx->versym_sz) {
            ver_idx = ctx->versym[i] & 0x7FFF;
        }

        if (ver_idx > 1) {
            output_printf(out,
                "%4u: %016" PRIx64 " %5" PRIu64 " %-7s %-6s %-8s %3s %s (%u)\n",
                i,
                sym->st_value,
                sym->st_size,
                get_sym_type_str(sym->st_info),
                get_sym_bind_str(sym->st_info),
                get_sym_vis_str(sym->st_other),
                ndx_buf,
                info.name,
                ver_idx);
        } else {
            output_printf(out,
                "%4u: %016" PRIx64 " %5" PRIu64 " %-7s %-6s %-8s %3s %s\n",
                i,
                sym->st_value,
                sym->st_size,
                get_sym_type_str(sym->st_info),
                get_sym_bind_str(sym->st_info),
                get_sym_vis_str(sym->st_other),
                ndx_buf,
                info.name);
        }
    }
    output_printf(out, "\n");
}

const char *get_sym_type_str(uint8_t info) {
    switch (ELF64_ST_TYPE(info)) {
        case STT_NOTYPE:  return "NOTYPE";
        case STT_OBJECT:  return "OBJECT";
        case STT_FUNC:    return "FUNC";
        case STT_SECTION: return "SECTION";
        case STT_FILE:    return "FILE";
        case STT_COMMON:  return "COMMON";
        case STT_TLS:     return "TLS";
        default:          return "UNKNOWN";
    }
}

const char *get_sym_bind_str(uint8_t info) {
    switch (ELF64_ST_BIND(info)) {
        case STB_LOCAL:  return "LOCAL";
        case STB_GLOBAL: return "GLOBAL";
        case STB_WEAK:   return "WEAK";
        default:         return "UNKNOWN";
    }
}

const char *get_sym_vis_str(uint8_t other) {
    /*
        st_other encodes the symbol's visibility, which controls
        how the symbol is seen by other objects at link/load time.
        STV_DEFAULT   - Governed by binding (global/weak = externally visible).
        STV_INTERNAL  - Processor-specific hidden class.
        STV_HIDDEN    - Not visible outside the defining component.
        STV_PROTECTED - Visible but cannot be preempted/overridden.
    */
    switch (ELF64_ST_VISIBILITY(other)) {
        case STV_DEFAULT:   return "DEFAULT";
        case STV_INTERNAL:  return "INTERNAL";
        case STV_HIDDEN:    return "HIDDEN";
        case STV_PROTECTED: return "PROTECTED";
        default:            return "UNKNOWN";
    }
}

void get_sym_ndx_str(uint16_t shndx, char *buf, size_t buf_sz) {
    /*
        st_shndx is usually a normal section index, but a few magic
        values carry special meaning:
        SHN_UNDEF   (0)      - Symbol is undefined; must be resolved at link time.
        SHN_ABS     (0xfff1) - Absolute value; not affected by relocation.
        SHN_COMMON  (0xfff2) - Unallocated C-style common block (BSS-like).
        SHN_XINDEX  (0xffff) - Actual index lives in SHT_SYMTAB_SHNDX table.
                               (Used when section count exceeds 16-bit range.)
    */
    switch (shndx) {
        case SHN_UNDEF:  snprintf(buf, buf_sz, "UND"); break;
        case SHN_ABS:    snprintf(buf, buf_sz, "ABS"); break;
        case SHN_COMMON: snprintf(buf, buf_sz, "COM"); break;
        case SHN_XINDEX: snprintf(buf, buf_sz, "XID"); break;
        default:         snprintf(buf, buf_sz, "%3u", shndx); break;
    }
}

void print_symbols(const ElfContext *ctx, Output *out) {
    if (!ctx->symtab_sh) return;

    uint32_t symtab_count = (uint32_t)(ctx->symtab_sh->sh_size / sizeof(Elf64_Sym));

    output_printf(out, "Symbol table '.symtab' contains %u %s:\n",
                  symtab_count, symtab_count == 1 ? "entry" : "entries");
    output_printf(out, "%5s %-16s %5s %-7s %-6s %-8s %3s %s\n",
                "Num:", "Value", "Size", "Type", "Bind", "Vis", "Ndx", "Name");

    for (uint32_t i = 0; i < symtab_count; i++) {
        const Elf64_Sym *sym = (const Elf64_Sym *)(ctx->data + ctx->symtab_sh->sh_offset) + i;

        SymbolInfo info;
        resolve_symbol_info(ctx, i, &info);

        char ndx_buf[8];
        get_sym_ndx_str(sym->st_shndx, ndx_buf, sizeof(ndx_buf));

        output_printf(out,
            "%4u: %016" PRIx64 " %5" PRIu64 " %-7s %-6s %-8s %3s %s\n",
            i,
            sym->st_value,
            sym->st_size,
            get_sym_type_str(sym->st_info),
            get_sym_bind_str(sym->st_info),
            get_sym_vis_str(sym->st_other),
            ndx_buf,
            info.name);
    }
    output_printf(out, "\n");
}

void resolve_symbol_info(const ElfContext *ctx, uint32_t sym_idx, SymbolInfo *info) {
    memset(info, 0, sizeof(*info));
    if (!ctx->symtab_sh || sym_idx >= (ctx->symtab_sh->sh_size / sizeof(Elf64_Sym))) return;
    /*
        The function read_special_sections found the section header for the symbol table
        and stored it in the context. Its sh_offset member points to the start of the symbol
        table. The sym_idx index is used to access an Elf64_Sym element in that table, .symtab[sym_idx].
        The same sym_idx index used here for  is also used below for .gnu.version[sym_idx];
    */
    const Elf64_Sym *sym = (const Elf64_Sym *)(ctx->data + ctx->symtab_sh->sh_offset) + sym_idx;
    info->value = sym->st_value;

    // Safety check for string table index
    if (sym->st_name < ctx->strtab_sz) {
        snprintf(info->full_name, sizeof(info->full_name), "%s", ctx->strtab + sym->st_name);
    } else {
        info->full_name[0] = '\0';
    }
    info->name = info->full_name;
}

void print_gnu_hash_histogram(const ElfContext *ctx, Output *out) {
    const Elf64_Shdr *hash_sh = ctx->hash_sh;
    if (!hash_sh) return;
    /*
        The .gnu.hash section is a hash table structure for fast symbol lookup during dynamic linking.
        Layout: header (4 uint32_t values), bloom filter, buckets array, chain array.

        Header fields:
        - nbuckets: Number of hash buckets
        - symoffset: First symbol index covered by the hash table
        - bloom_size: Number of 64-bit bloom filter words
        - bloom_shift: Bloom filter hash shift value
    */
    const uint32_t *data = (const uint32_t *)(ctx->data + hash_sh->sh_offset);
    uint32_t nbuckets   = data[0];
    uint32_t symoffset  = data[1];
    uint32_t bloom_size = data[2];
    // uint32_t bloom_shift = data[3]; /* unneeded, for illustration of layout */

    /*
        Navigate through the structure using typed pointers.
        Cast first, then navigate pattern - each pointer type determines the stride.

        header: Start of the section (4 uint32_t: nbuckets, symoffset, bloom_size, bloom_shift)
        bloom: Bloom filter array (bloom_size uint64_t entries)
        buckets: Hash bucket array (nbuckets uint32_t entries, each is 0 or an index into .dynsym)
        chain: Hash chain array (remaining uint32_t entries, one per hashed symbol)
    */
    const uint32_t *header  = data;
    const uint64_t *bloom   = (const uint64_t *)(header + 4);
    const uint32_t *buckets = (const uint32_t *)(bloom + bloom_size);
    const uint32_t *chain   = buckets + nbuckets;

    /*
        Compute chain length for each bucket.
        Each bucket either points to 0 (empty) or an index into .dynsym.
        The chain array stores consecutive symbol indices for each bucket.
        The low bit of each chain entry is used as an end-of-chain marker (1 = last in chain).
    */
    uint32_t *lengths = (uint32_t *)malloc(nbuckets * sizeof(uint32_t));
    if (!lengths) return;
    for (uint32_t i = 0; i < nbuckets; i++) {
        uint32_t len = 0;
        uint32_t idx = buckets[i];

        if (idx >= symoffset) {
            /*
                Walk the chain starting at this bucket's index.

                The bucket points to an index into .dynsym. Symbols with indices
                below symoffset are not covered by the hash table, so we only
                process if idx >= symoffset.

                The chain array is zero-indexed from symoffset, so:
                - chain[0] corresponds to .dynsym symbol at index symoffset
                - chain[idx - symoffset] gives us the hash value for .dynsym[idx]

                The hash value's low bit serves dual purpose:
                - Bit 0 = 1: end of chain marker (this is the last symbol in the bucket)
                - Bit 0 = 0: chain continues to the next consecutive index

                So symbols that hash to the same bucket are stored consecutively
                in .dynsym, and we count them until we hit the end marker.

                Example chain walk with symoffset=5, buckets[i]=7:
                    idx=7: chain[7-5]=chain[2], low bit is 0, len becomes 1, idx becomes 8
                    idx=8: chain[8-5]=chain[3], low bit is 1 (end marker), len becomes 2, break
                Result: this bucket has a chain of length 2 (symbols at indices 7 and 8)
            */
            while (idx >= symoffset) {
                len++;
                if (chain[idx - symoffset] & 1) break;  // low bit = end marker
                idx++;
            }
        }
        lengths[i] = len;
    }
    /*
        Build histogram: map from chain length to count of buckets with that length.

        Example visualization with nbuckets=5:
            lengths[] = {0, 1, 1, 2, 0}  (chain length for each bucket)

        We want to count how many buckets have each length:
            Length 0: 2 buckets (buckets[0] and buckets[4])
            Length 1: 2 buckets (buckets[1] and buckets[2])
            Length 2: 1 bucket  (buckets[3])

        So histogram[] will be: {2, 2, 1}
            histogram[0] = 2  (two buckets with length 0)
            histogram[1] = 2  (two buckets with length 1)
            histogram[2] = 1  (one bucket with length 2)
    */
    uint32_t max_len = 0;
    for (uint32_t i = 0; i < nbuckets; i++) {
        if (lengths[i] > max_len) max_len = lengths[i];
    }
    /*
        Allocate histogram array sized to hold counts for lengths 0 through max_len.
        Index is the chain length, value is the count of buckets with that length.
        calloc zero-initializes, so all counts start at 0.
    */
    uint32_t *histogram = (uint32_t *)calloc(max_len + 1, sizeof(uint32_t));
    if (!histogram) {
        free(lengths);
        return;
    }
    /*
        Populate histogram by using each bucket's chain length as an index.
        lengths[i] tells us the chain length of bucket i.
        We increment histogram[that_length] to count one more bucket with that length.

        Example iteration with lengths[] = {0, 1, 1, 2, 0}:
            i=0: lengths[0]=0, so histogram[0]++ → histogram[0] becomes 1
            i=1: lengths[1]=1, so histogram[1]++ → histogram[1] becomes 1
            i=2: lengths[2]=1, so histogram[1]++ → histogram[1] becomes 2
            i=3: lengths[3]=2, so histogram[2]++ → histogram[2] becomes 1
            i=4: lengths[4]=0, so histogram[0]++ → histogram[0] becomes 2
        Result: histogram[] = {2, 2, 1}
    */
    for (uint32_t i = 0; i < nbuckets; i++) {
        histogram[lengths[i]]++;
    }

    /*
        Print the histogram showing hash table quality.

        For each chain length, we show:
        - Length: the chain length value
        - Number: how many buckets have this length (from histogram)
        - % of total: what percentage of all buckets have this length
        - Coverage: cumulative percentage of symbols accounted for

        Coverage calculation:
            Each bucket of length L contains L symbols.
            cumulative tracks total symbols seen so far across all lengths ≤ current.
            coverage = (cumulative / total_symbols) × 100

        Example with histogram[] = {2, 2, 1} and total_symbols = 4:
            Length 0: 2 buckets, 0 symbols total → cumulative=0, coverage=0%
            Length 1: 2 buckets, 2 symbols total → cumulative=2, coverage=50%
            Length 2: 1 bucket,  2 symbols total → cumulative=4, coverage=100%
    */
    output_printf(out, "Histogram for '.gnu.hash' bucket list length (total of %u buckets):\n",
                  nbuckets);
    output_printf(out, " Length  Number     %% of total  Coverage\n");
    /*
        Calculate total_symbols: sum of all chain lengths.
        This tells us how many symbols are covered by the hash table.
    */
    uint32_t cumulative = 0;
    uint32_t total_symbols = 0;
    for (uint32_t i = 0; i < nbuckets; i++) {
        total_symbols += lengths[i];
    }
    /*
        Print one row per chain length that has at least one bucket.
        Skip lengths with histogram[len] == 0 (no buckets of that length).
    */
    for (uint32_t len = 0; len <= max_len; len++) {
        if (histogram[len] == 0) continue;
        /*
            Add this length's contribution to the running total.
            len * histogram[len] = (chain length) × (number of buckets with that length)
                                 = total symbols in all buckets of this length
        */
        cumulative += len * histogram[len];
        double pct = (100.0 * (double)histogram[len]) / (double)nbuckets;

        output_printf(out, " %6u  %-10u (%5.1f%%)", len, histogram[len], pct);

        /*
            Coverage is only meaningful for non-empty buckets (len > 0).
            Empty buckets (len=0) contribute no symbols, so coverage stays at 0%.
            For len > 0, coverage shows the cumulative percentage of symbols
            accounted for by buckets of length ≤ current length.
        */
        if (len > 0 && total_symbols > 0) {
            double coverage = (100.0 * (double)cumulative) / (double)total_symbols;
            output_printf(out, "    %5.1f%%", coverage);
        }
        output_printf(out, "\n");
    }
    output_printf(out, "\n");

    free(histogram);
    free(lengths);
}

void print_gnu_version_symbols_section(ElfContext *ctx, Output *out) {
    if (!ctx->versym || !ctx->versym_sh) return;

    uint32_t count = (uint32_t)(ctx->versym_sz / sizeof(uint16_t));

    output_printf(out, "Version symbols section '.gnu.version' contains %u entr%s:\n",
                  count, count == 1 ? "y" : "ies");

    uint32_t link = ctx->versym_sh->sh_link;
    const char *link_name = (link < ctx->shnum) ? get_section_name(ctx, ctx->s_hdrs[link].sh_name) : "?";
    output_printf(out, " Addr: 0x%016" PRIx64 "  Offset: 0x%06" PRIx64 "  Link: %u (%s)\n",
                  ctx->versym_sh->sh_addr,
                  ctx->versym_sh->sh_offset,
                  link,
                  link_name);

    // 4 entries per row
    for (uint32_t i = 0; i < count; i++) {
        // print row label at the start of each group of 4
        if (i % 4 == 0) {
            output_printf(out, "  %03x:", i);
        }

        uint16_t ver_idx = ctx->versym[i] & 0x7FFF;
        const char *ver_str = get_gnu_version_string(ctx, i, true);
        output_printf(out, "  %2u (%s)%-*s",
                      ver_idx,
                      ver_str,
                      // pad so each entry occupies the same width
                      (int)(12 - strlen(ver_str)), "");

        // newline at end of each group of 4, or at the last entry
        if (i % 4 == 3 || i == count - 1) {
            output_printf(out, "\n");
        }
    }
    output_printf(out, "\n");
}

void print_gnu_version_needed_symbols_section(ElfContext *ctx, Output *out) {
    if (!ctx->verneed || !ctx->verneed_sh) return;
    uint32_t count = ctx->verneed_sh->sh_info;
    uint32_t link  = ctx->verneed_sh->sh_link;
    const char *link_name = (link < ctx->shnum) ? get_section_name(ctx, ctx->s_hdrs[link].sh_name) : "?";

    output_printf(out, "Version needs section '.gnu.version_r' contains %u entr%s:\n",
                count, count == 1 ? "y" : "ies");
    output_printf(out, " Addr: 0x%016" PRIx64 "  Offset: 0x%06" PRIx64 "  Link: %u (%s)\n",
                ctx->verneed_sh->sh_addr,
                ctx->verneed_sh->sh_offset,
                link, link_name);

    uint32_t need_off = 0;
    while (need_off + sizeof(Elf64_Verneed) <= ctx->verneed_sz) {
        const Elf64_Verneed *vn = (const Elf64_Verneed *)(ctx->verneed + need_off);
        output_printf(out, "  %06x: Version: %u  File: %s  Cnt: %u\n",
                    need_off,
                    vn->vn_version,
                    get_dynamic_string(ctx, vn->vn_file),
                    vn->vn_cnt);

        uint32_t aux_off = need_off + vn->vn_aux;
        for (uint16_t k = 0; k < vn->vn_cnt; k++) {
            if (aux_off + sizeof(Elf64_Vernaux) > ctx->verneed_sz) break;
            const Elf64_Vernaux *vna = (const Elf64_Vernaux *)(ctx->verneed + aux_off);
            output_printf(out, "  0x%04x:   Name: %s  Flags: %s  Version: %u\n",
                        aux_off,
                        get_dynamic_string(ctx, vna->vna_name),
                        (vna->vna_flags == 0) ? "none" : "weak",
                        vna->vna_other & 0x7FFF);
            if (vna->vna_next == 0) break;
            aux_off += vna->vna_next;
        }
        output_printf(out, "\n");

        if (vn->vn_next == 0) {
            break;  // end of chain
        }

        need_off += vn->vn_next;
    }
}

void print_note_section(const ElfContext *ctx, Output *out, const Elf64_Shdr *sh) {
    /*
        Notes (Nhdr)
            ELF notes allow for appending arbitrary information for the system to use.
            They are largely used by core files (e_type of ET_CORE), but many projects define
            their own set of extensions. For example, the GNU tool chain uses ELF notes to pass information from the linker to the C library.

            Note sections contain a series of notes (Elf64_Nhdr).
            Each note is followed by the name field (whose length is defined in n_namesz) and
            then by the descriptor field (whose length is defined in n_descsz) and whose starting address has a 4 byte alignment.
            Neither field is defined in the note struct due to their arbitrary lengths.
    */
    if (!sh) return;

    output_printf(out, "Displaying notes found in: %s\n", get_section_name(ctx, sh->sh_name));
    output_printf(out, "  %-20s %-10s\tDescription\n", "Owner", "Data size");

    uint32_t off = 0;
    while (off + sizeof(Elf64_Nhdr) <= sh->sh_size) {
        const Elf64_Nhdr *nhdr = (const Elf64_Nhdr *)(ctx->data + sh->sh_offset + off);
        const char *name = (const char *)(ctx->data + sh->sh_offset + off + sizeof(Elf64_Nhdr));
        const uint8_t *desc = (const uint8_t *)(ctx->data + sh->sh_offset + off + sizeof(Elf64_Nhdr) + ALIGN4(nhdr->n_namesz));
        output_printf(out, "  %-20s 0x%08x\t%s\n", 
                      name, 
                      nhdr->n_descsz,
                      get_note_type_string(nhdr->n_type));

        switch (nhdr->n_type) {
            case NT_GNU_BUILD_ID: {
                output_printf(out, "    Build ID: ");
                for (uint32_t i = 0; i < nhdr->n_descsz; i++) {
                    output_printf(out, "%02x", desc[i]);
                }
                output_printf(out, "\n");
                break;
            }
            case NT_GNU_ABI_TAG: {
                if (nhdr->n_descsz >= 16) {
                    const uint32_t *abi = (const uint32_t *)desc;
                    const char *os_name = (abi[0] == 0) ? "Linux" : "Unknown";
                    output_printf(out, "    OS: %s, ABI: %u.%u.%u\n",
                                  os_name, abi[1], abi[2], abi[3]);
                }
                break;
            }
            case NT_GNU_PROPERTY_TYPE_0: {
                print_gnu_properties(out, desc, nhdr->n_descsz);
                break;
            }
        }
        output_printf(out, "\n");
        off += (uint32_t)(sizeof(Elf64_Nhdr) + ALIGN4(nhdr->n_namesz) + ALIGN4(nhdr->n_descsz));
    }
}

const char *get_note_type_string(uint32_t type) {
    switch (type) {
        case NT_GNU_BUILD_ID:        return "NT_GNU_BUILD_ID (unique build ID bitstring)";
        case NT_GNU_ABI_TAG:         return "NT_GNU_ABI_TAG (ABI version tag)";
        case NT_GNU_PROPERTY_TYPE_0: return "NT_GNU_PROPERTY_TYPE_0";
        default:                     return "UNKNOWN";
    }
}

void print_gnu_properties(Output *out, const uint8_t *data, uint32_t size) {
    uint32_t off = 0;
    while (off + 8 <= size) {
        uint32_t pr_type = *(const uint32_t *)(data + off);
        uint32_t pr_datasz = *(const uint32_t *)(data + off + 4);
        const uint8_t *pr_data = data + off + 8;

        if (pr_type == GNU_PROPERTY_X86_FEATURE_1_AND) {
            uint32_t flags = *(const uint32_t *)pr_data;
            output_printf(out, "      Properties: x86 feature:");
            if (flags & 0x1) output_printf(out, " IBT");
            if (flags & 0x2) output_printf(out, " SHSTK");
            output_printf(out, "\n");
        } else if (pr_type == GNU_PROPERTY_X86_ISA_1_NEEDED) {
            uint32_t isa = *(const uint32_t *)pr_data;
            output_printf(out, "\tx86 ISA needed: ");
            if (isa & 0x1) output_printf(out, "x86-64-baseline");
            output_printf(out, "\n");
        }

        off += 8 + ALIGN4(pr_datasz);
    }
}

void elf_context_free(ElfContext *ctx) {
    if (!ctx) return;
    free(ctx->br);
    free(ctx->p_hdrs);
    free(ctx->s_hdrs);
}

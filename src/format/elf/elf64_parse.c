// #include <elf.h>
#include <inttypes.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "elf.h"
#include "output/output.h"
#include "core/binary/reader.h"

#define CHECK_RANGE(off, len, size) \
    ((off) <= (size) && (len) <= (size) - (off))

#define FAIL_IF_RANGE_INVALID(off, len, size, msg) \
    do { \
        if (!CHECK_RANGE((off), (len), (size))) { \
            output_printf(out, "Error: %s\n", (msg)); \
            result = -1; \
            goto cleanup; \
        } \
    } while (0)


int elf_parse(const uint8_t *data, size_t size, Output *out) {
    /*-------------------------------------------------------------------------
    Variable Initialization
    -------------------------------------------------------------------------*/    
    int result = 0;
    BinaryReader *br = NULL;
    Elf64_Shdr *shstr = NULL;
    Elf64_Phdr *p_hdrs = NULL;
    Elf64_Shdr *s_hdrs = NULL;
    Elf64_Dyn *dyn = NULL;
    Elf64_Rela *rela_arr = NULL;
    Elf64_Ehdr eh = {0};
    uint32_t real_phnum = 0;
    uint32_t real_shnum = 0;
    uint32_t string_table_index = 0;
    const char *shstrtab = NULL;
    bool has_pt_interp = false;
    const char *dynamic_strings = NULL;
    uint64_t strtab_vaddr = 0;
    uint64_t strtab_size = 0;
    Elf64_Xword dyn_count = 0;
    Elf64_Shdr *dynsym_sh = NULL;
    const char *dynsym_strtab = NULL;
    Elf64_Shdr *gnu_versym_sh = NULL;
    const uint16_t *gnu_versym = NULL;
    Elf64_Shdr *gnu_verneed_sh = NULL;
    const uint8_t *gnu_verneed = NULL;

    br = calloc(1, sizeof(BinaryReader));
    if (!br) {
        result = -1;
        goto cleanup;
    }
    br_init(br, data, size);

    /*-------------------------------------------------------------------------
    ELF Header Read
    -------------------------------------------------------------------------*/
    if (size < EI_NIDENT) {
        result = -1;
        goto cleanup;
    }
    switch (data[5]) {
        case 1:  // ELFDATA2LSB
        br->endian = ENDIAN_LITTLE;
        break;
        case 2:  // ELFDATA2MSB
        br->endian = ENDIAN_BIG;
        break;
        default:
        result = -1;
        goto cleanup;
    }
    if (size < sizeof(Elf64_Ehdr)) {
        result = -1;
        goto cleanup;
    }
    
    for (int i = 0; i < EI_NIDENT; i++) {
        if (br_read_u8(br, &eh.e_ident.raw[i]) != 0) {
            result = -1;
            goto cleanup;
        }
    }
    if (!is_valid_elf(&eh)) {
        output_printf(out, "Error: Invalid ELF.\n");
        result = -1;
        goto cleanup;
    }

    if (eh.e_ident.fields.ei_data == ELFDATA2LSB) {
        br->endian = ENDIAN_LITTLE;
    } else if (eh.e_ident.fields.ei_data == ELFDATA2MSB) {
        br->endian = ENDIAN_BIG;
    } else {
        output_printf(out, "Error: Invalid EI_DATA.\n");
        result = -1;
        goto cleanup;
    }

    if (br_read_u16(br, &eh.e_type) != 0) {
        output_printf(out, "Error: Failed to read e_type");
        result = -1;
        goto cleanup;
    }
    if (br_read_u16(br, &eh.e_machine) != 0) {
        output_printf(out, "Error: Failed to read e_machine");
        result = -1;
        goto cleanup;
    }
    if (br_read_u32(br, &eh.e_version) != 0) {
        output_printf(out, "Error: Failed to read e_version");
        result = -1;
        goto cleanup;
    }
    if (eh.e_version != EV_CURRENT) {
        output_printf(out, "Error: Invalid internal ELF version.\n");
        result = -1;
        goto cleanup;
    }
    if (br_read_u64(br, &eh.e_entry) != 0) {
        output_printf(out, "Error: Failed to read e_entry");
        result = -1;
        goto cleanup;
    }
    if (br_read_u64(br, &eh.e_phoff) != 0) {
        output_printf(out, "Error: Failed to read e_phoff");
        result = -1;
        goto cleanup;
    }
    if (br_read_u64(br, &eh.e_shoff) != 0) {
        output_printf(out, "Error: Failed to read e_shoff");
        result = -1;
        goto cleanup;
    }
    if (br_read_u32(br, &eh.e_flags) != 0) {
        output_printf(out, "Error: Failed to read e_flags");
        result = -1;
        goto cleanup;
    }
    if (br_read_u16(br, &eh.e_ehsize) != 0) {
        output_printf(out, "Error: Failed to read e_ehsize");
        result = -1;
        goto cleanup;
    }
    if (br_read_u16(br, &eh.e_phentsize) != 0) {
        output_printf(out, "Error: Failed to read e_phentsize");
        result = -1;
        goto cleanup;
    }
    if (br_read_u16(br, &eh.e_phnum) != 0) {
        output_printf(out, "Error: Failed to read e_phnum");
        result = -1;
        goto cleanup;
    }
    if (br_read_u16(br, &eh.e_shentsize) != 0) {
        output_printf(out, "Error: Failed to read e_shentsize");
        result = -1;
        goto cleanup;
    }
    if (br_read_u16(br, &eh.e_shnum) != 0) {
        output_printf(out, "Error: Failed to read e_shnum");
        result = -1;
        goto cleanup;
    }
    if (br_read_u16(br, &eh.e_shstrndx) != 0) {
        output_printf(out, "Error: Failed to read e_shstrndx");
        result = -1;
        goto cleanup;
    }

    /*-------------------------------------------------------------------------
    ELF Header Print
    -------------------------------------------------------------------------*/
    output_printf(out, "ELF64 Header:\n");
    output_printf(out, "  Magic:   ");
    for (size_t i = 0; i < EI_NIDENT; i++) {
        output_printf(out, "%02x%s", eh.e_ident.raw[i], (i == EI_NIDENT - 1) ? "\n" : " ");
    }
    
    output_printf(out, "  %-*s %s\n", LABEL_WIDTH, "Class:", get_elf_class_str(eh.e_ident.fields.ei_class));
    output_printf(out, "  %-*s %s\n", LABEL_WIDTH, "Data:", get_elf_data_str(eh.e_ident.fields.ei_data));
    output_printf(out, "  %-*s %s\n", LABEL_WIDTH, "Version:", get_elf_e_ident_version_str(eh.e_ident.fields.ei_version));
    output_printf(out, "  %-*s %s\n", LABEL_WIDTH, "OS/ABI:", get_elf_osabi_str(eh.e_ident.fields.ei_osabi));
    // ei_abiversion is unsigned char, 8 bits, with possible values 0-255
    // buffer of 16 is safe for 3 chars for this value and a null terminator
    char abi_ver_buf[16];
    if (eh.e_ident.fields.ei_abiversion == 0) {
        strcpy(abi_ver_buf, "0");
    } else {
        snprintf(abi_ver_buf, sizeof(abi_ver_buf), "%hhu", eh.e_ident.fields.ei_abiversion);
    }
    output_printf(out, "  %-*s %s\n", LABEL_WIDTH, "ABI Version:", abi_ver_buf);

    // cannot print `e_type` value until Program Table is parsed,
    // since `ET_DYN` is reused by both Shared Object files and Position Independent Executables  
    for (int i = 0; i < eh.e_phnum; i++) {
        size_t entry_pos = eh.e_phoff + (size_t)i * eh.e_phentsize;

        FAIL_IF_RANGE_INVALID(entry_pos, sizeof(uint32_t), size, "Program header entry outside file");
        
        uint32_t p_type;
        if (br_read_u32_at(br, entry_pos, &p_type) != 0) {
            output_printf(out, "Error: Failed to read p_type");
            result = -1;
            goto cleanup;
        }
        
        if (p_type == PT_INTERP) {
            has_pt_interp = true;
            break;
        }
    }
    output_printf(out, "  %-*s %s\n", LABEL_WIDTH, "Type:", get_elf_e_type_str(eh.e_type, has_pt_interp));
    output_printf(out, "  %-*s %s\n", LABEL_WIDTH, "Machine:", get_elf_machine_str(eh.e_machine));
    output_printf(out, "  %-*s %s\n", LABEL_WIDTH, "Version:", get_elf_version_str(eh.e_version));
    output_printf(out, "  %-*s 0x%" PRIx64 "\n", LABEL_WIDTH, "Entry point address:", eh.e_entry);
    output_printf(out, "  %-*s %" PRIu64 " (bytes into file)\n", LABEL_WIDTH, "Start of program headers:", eh.e_phoff);
    output_printf(out, "  %-*s %" PRIu64 " (bytes into file)\n", LABEL_WIDTH, "Start of section headers:", eh.e_shoff);
    output_printf(out, "  %-*s 0x%" PRIx32 "\n", LABEL_WIDTH, "Flags:", eh.e_flags);
    output_printf(out, "  %-*s %" PRIu16 " (bytes)\n", LABEL_WIDTH, "Size of this header:", eh.e_ehsize);
    output_printf(out, "  %-*s %" PRIu16 " (bytes)\n", LABEL_WIDTH, "Size of program headers:", eh.e_phentsize);
    real_phnum = eh.e_phnum;
    /*
        If the number of entries in the program header table is larger than or equal to PN_XNUM (0xffff),
        this member holds PN_XNUM (0xffff) and the real number of entries in the program header table
        is held in the sh_info member of the initial entry in section header table.
    */
    if (eh.e_phnum >= PN_XNUM) {
        uint32_t sh_info_overflow;
        // we expect an Elf64_Shdr to start at eh.e_shoff and
        // can use offsetof to know the offset of member sh_info in bytes        
        size_t info_pos = eh.e_shoff + offsetof(Elf64_Shdr, sh_info);

        FAIL_IF_RANGE_INVALID(eh.e_shoff, sizeof(Elf64_Shdr), size, "Section header 0 outside file (PN_XNUM overflow read)");
        if (br_read_u32_at(br, info_pos, &sh_info_overflow) != 0) {
            result = -1;
            goto cleanup;
        }
        real_phnum = sh_info_overflow;
    }
    output_printf(out, "  %-*s %" PRIu16 "\n", LABEL_WIDTH, "Number of program headers:", real_phnum);
    output_printf(out, "  %-*s %" PRIu16 " (bytes)\n", LABEL_WIDTH, "Size of section headers:", eh.e_shentsize);
    real_shnum = eh.e_shnum;
    /*
        If the number of entries in the section header table is larger than or equal to SHN_LORESERVE (0xff00),
        e_shnum holds the value zero and the real number of entries in the section header table is held
        in the sh_size member of the initial entry in section header table. Otherwise, the sh_size member of the
        initial entry in the section header table holds the value zero.
    */
    if (eh.e_shnum == 0) {
        uint32_t sh_size_overflow;
        size_t info_pos = eh.e_shoff + offsetof(Elf64_Shdr, sh_size);

        FAIL_IF_RANGE_INVALID(eh.e_shoff, sizeof(Elf64_Shdr), size, "Section header 0 outside file (e_shnum overflow read)");
        if (br_read_u32_at(br, info_pos, &sh_size_overflow) != 0) {
            result = -1;
            goto cleanup;
        }
        real_shnum = sh_size_overflow;
    }
    output_printf(out, "  %-*s %" PRIu16 "\n", LABEL_WIDTH, "Number of section headers:", real_shnum);
    output_printf(out, "  %-*s %" PRIu16 "\n\n", LABEL_WIDTH, "Section header string table index:", eh.e_shstrndx);

    /*-------------------------------------------------------------------------
    Program Headers Read
    -------------------------------------------------------------------------*/
    if (br_seek(br, eh.e_phoff) != 0) {
        output_printf(out, "Error: Failed to seek to program headers\n");
        result = -1;
        goto cleanup;
    }
    FAIL_IF_RANGE_INVALID(eh.e_phoff,
                      (size_t)real_phnum * eh.e_phentsize,
                      size,
                      "Program header table outside file");
    p_hdrs = real_phnum ? calloc(real_phnum, sizeof(Elf64_Phdr)) : NULL;
    if (!p_hdrs) {
        output_printf(out, "Error: Memory allocation failed for program headers");
        result = -1;
        goto cleanup;
    }
    for (uint32_t i = 0; i < real_phnum; i++) {
        Elf64_Phdr *curr = &p_hdrs[i];

        if (br_read_u32(br, &curr->p_type)   != 0 ||
            br_read_u32(br, &curr->p_flags)  != 0 ||
            br_read_u64(br, &curr->p_offset) != 0 ||
            br_read_u64(br, &curr->p_vaddr)  != 0 ||
            br_read_u64(br, &curr->p_paddr)  != 0 ||
            br_read_u64(br, &curr->p_filesz) != 0 ||
            br_read_u64(br, &curr->p_memsz)  != 0 ||
            br_read_u64(br, &curr->p_align)  != 0) {
            output_printf(out, "Error: Failed to read program header %u\n", i);
            result = -1;
            goto cleanup;
        }
    }

    /*-------------------------------------------------------------------------
    Section Headers Read
    -------------------------------------------------------------------------*/
    if (br_seek(br, eh.e_shoff) != 0) {
        output_printf(out, "Error: Failed to seek to section headers");
        result = -1;
        goto cleanup;        
    }
    FAIL_IF_RANGE_INVALID(eh.e_shoff,
                      (size_t)real_shnum * eh.e_shentsize,
                      size,
                      "Section header table outside file");
    s_hdrs = real_shnum ? calloc(real_shnum, sizeof(Elf64_Shdr)) : NULL;
    if (!s_hdrs) {
        output_printf(out, "Error: Memory allocation failed for section headers");
        result = -1;
        goto cleanup;
    }

    for (uint32_t i = 0; i < real_shnum; i++) {
        Elf64_Shdr *curr = &s_hdrs[i];
        if (br_read_u32(br, &curr->sh_name) != 0 ||
            br_read_u32(br, &curr->sh_type) != 0 ||
            br_read_u64(br, &curr->sh_flags) != 0 ||
            br_read_u64(br, &curr->sh_addr) != 0 ||
            br_read_u64(br, &curr->sh_offset) != 0 ||
            br_read_u64(br, &curr->sh_size) != 0 ||
            br_read_u32(br, &curr->sh_link) != 0 ||
            br_read_u32(br, &curr->sh_info) != 0 ||
            br_read_u64(br, &curr->sh_addralign) != 0 ||
            br_read_u64(br, &curr->sh_entsize) != 0) {
            output_printf(out, "Error: Failed to read section header %u\n", i);
            result = -1;
            goto cleanup;
        }
        // save some of the section headers required later in parsing
        /*
            .dynsym
            This section holds the dynamic linking symbol table. This section is of type SHT_DYNSYM. The attribute used is SHF_ALLOC.
        */
        if (s_hdrs[i].sh_type == SHT_DYNSYM) {
            dynsym_sh = &s_hdrs[i];
        }
        /*
            SHT_GNU_versym: An array of 16-bit integers where each entry corresponds to a symbol in .dynsym, providing a version index.
        */
        if (s_hdrs[i].sh_type == SHT_GNU_versym) {
            gnu_versym_sh = &s_hdrs[i];
        }
        /*
            SHT_GNU_versym: An array of 16-bit integers where each entry corresponds to a symbol in .dynsym, providing a version index.
        */
        if (s_hdrs[i].sh_type == SHT_GNU_verneed) {
            gnu_verneed_sh = &s_hdrs[i];
        }
    }

    /*
        The dynamic linking symbol table doesn't store names as strings; it stores offsets.
        Its sh_link field points to the specific Dynamic String Table section (.dynstr) that holds the actual text for those symbols.
    */
    if (dynsym_sh && dynsym_sh->sh_link < real_shnum) {
        Elf64_Shdr *dynstr_sh = &s_hdrs[dynsym_sh->sh_link];
        if (CHECK_RANGE(dynstr_sh->sh_offset, dynstr_sh->sh_size, size)) {
            dynsym_strtab = (const char *)(data + dynstr_sh->sh_offset);
        }
    }

    /*
        gnu_versym is a simple lookup table for "Version IDs".
        It is a shadow of the symbol table: 
        Symbol #10 in .dynsym <---> Index #10 in this array.
        
        Example: It tells us Symbol #10 has Version ID "3".
    */
    if (gnu_versym_sh && CHECK_RANGE(gnu_versym_sh->sh_offset, gnu_versym_sh->sh_size, size)) {
        gnu_versym = (const uint16_t *)(data + gnu_versym_sh->sh_offset);
    }

    /*
        SHT_GNU_verneed: The "Version Dictionary"
        This section contains a linked list of structures (Elf64_Verneed) that define 
        what version strings (like "GLIBC_2.2.5") correspond to the indices found 
        in gnu_versym. 
        
        Without this, the '3' from the table above is just a meaningless number.
        This table allows us to resolve 'memcpy' + 'index 3' -> 'memcpy@GLIBC_2.14'.
    */
    if (gnu_verneed_sh && CHECK_RANGE(gnu_verneed_sh->sh_offset, gnu_verneed_sh->sh_size, size)) {
        gnu_verneed = data + gnu_verneed_sh->sh_offset;
    }

    /*-------------------------------------------------------------------------
    Section Headers Print
    -------------------------------------------------------------------------*/
    // The ELF header has a member e_shstrndx that is an index into the Section Header Table.
    string_table_index = eh.e_shstrndx;
    /*
        If the index of section name string table section is larger than or equal to SHN_LORESERVE (0xff00),
        this member holds SHN_XINDEX (0xffff) and the real index of the section name string table section
        is held in the sh_link member of the initial entry in section header table.
    */
    if (string_table_index >= SHN_LORESERVE) {
        string_table_index = s_hdrs[0].sh_link;
    }

    if (string_table_index >= real_shnum) {
        output_printf(out, "Error: Invalid section string table index\n");
        result = -1;
        goto cleanup;
    }
    // The Section Header found at the e_shstrndx index contains a member sh_offset.
    // This value represents the byte offset from the beginning of the file to the start of the Section Name String Table (.shstrtab).
    shstr = &s_hdrs[string_table_index];
    FAIL_IF_RANGE_INVALID(shstr->sh_offset, shstr->sh_size, size,".shstrtab outside file");
    shstrtab = (const char *)(data + shstr->sh_offset);

    output_printf(out, "Section Headers:\n");
    output_printf(out, "  [%s] %-17s %-16s %-17s %s\n", "Nr", "Name", "Type", "Address", "Offset");
    output_printf(out, "       %-17s %-16s %-6s %-5s %-5s %s\n", "Size", "EntSize", "Flags", "Link", "Info", "Align");
    for (uint32_t i = 0; i < real_shnum; i++) {
        Elf64_Shdr *sh = &s_hdrs[i];
        char flag_buf[16];
        sh_flags_to_string(sh->sh_flags, flag_buf, sizeof(flag_buf));
        char sh_name_buf[128];
        if (sh->sh_name >= shstr->sh_size) {
            snprintf(sh_name_buf, sizeof(sh_name_buf), "<invalid>");
        } else {
            const char *name = shstrtab + sh->sh_name;
            size_t maxlen = shstr->sh_size - sh->sh_name;

            if (maxlen >= sizeof(sh_name_buf)) {
                maxlen = sizeof(sh_name_buf) - 1;
            }

            snprintf(sh_name_buf, sizeof(sh_name_buf), "%.*s", (int)maxlen, name);
        }
        
        output_printf(out,
            "  [%2" PRIu32 "] %-17.17s %-16s %016" PRIx64 "  %08" PRIx64 "\n",
            i,
            sh_name_buf,
            get_sh_type_str(sh->sh_type),
            sh->sh_addr,
            sh->sh_offset);

        output_printf(out,
            "       %016" PRIx64 "  %016" PRIx64 " %3s %5u %5u %5" PRIu64 "\n",
            sh->sh_size,
            sh->sh_entsize,
            flag_buf,
            sh->sh_link,
            sh->sh_info,
            sh->sh_addralign);
    }

    output_printf(out, "Key to Flags:\n");
    output_printf(out, "W (write), A (alloc), X (execute), M (merge), S (strings), I (info),\n");
    output_printf(out, "L (link order), O (extra OS processing required), G (group), T (TLS),\n");
    output_printf(out, "C (compressed), x (unknown), o (OS specific), E (exclude),\n");
    output_printf(out, "D (mbind), l (large), p (processor specific)\n\n");

    /*-------------------------------------------------------------------------
    Program Headers Print
    -------------------------------------------------------------------------*/
    if (br_seek(br, eh.e_phoff) != 0) {
        output_printf(out, "Error: Failed to seek to program headers");
        result = -1;
        goto cleanup;
    }
    output_printf(out, "\nProgram Headers:\n");
    output_printf(out, "  %-14s %-18s %-18s %-18s\n", "Type", "Offset", "VirtAddr", "PhysAddr");
    output_printf(out, "  %-14s %-18s %-18s %-7s %s\n", "", "FileSiz", "MemSiz", "Flags", "Align");
    for (uint32_t i = 0; i < real_phnum; i++) {
        output_printf(out, "  %-14s 0x%016" PRIx64 " 0x%016" PRIx64 " 0x%016" PRIx64 "\n",
                    get_p_type_str(p_hdrs[i].p_type), p_hdrs[i].p_offset, p_hdrs[i].p_vaddr, p_hdrs[i].p_paddr);

        output_printf(out, "                 0x%016" PRIx64 " 0x%016" PRIx64 "  %s      0x%" PRIx64 "\n",
                    p_hdrs[i].p_filesz, p_hdrs[i].p_memsz, get_p_flags_str(p_hdrs[i].p_flags), p_hdrs[i].p_align);
        /*
            PT_INTERP
            The  array element specifies the location and size of a null-terminated pathname to invoke as an interpreter.
            This segment type is meaningful only for executable files (though it may occur for shared objects).
            However it may not occur more than once in a file. If it is present, it must precede any loadable segment entry.
        */
        if (p_hdrs[i].p_type == PT_INTERP) {
            FAIL_IF_RANGE_INVALID(p_hdrs[i].p_offset, p_hdrs[i].p_filesz, size, "PT_INTERP outside file");
            const char *path = (const char *)(data + p_hdrs[i].p_offset);
            size_t maxlen = p_hdrs[i].p_filesz;
            output_printf(out,
                "      [Requesting program interpreter: %.*s]\n",
                (int)maxlen, path);
        }
    }

    /*-------------------------------------------------------------------------
    Section to Segment Mapping Print
    -------------------------------------------------------------------------*/
    output_printf(out, "\n Section to Segment mapping:\n");
    output_printf(out, "  Segment Sections...\n");

    for (uint32_t i = 0; i < real_phnum; i++) {
        Elf64_Phdr *ph = &p_hdrs[i];
        output_printf(out, "   %02u     ", i);

        for (uint32_t j = 0; j < real_shnum; j++) {
            Elf64_Shdr *sh = &s_hdrs[j];

            // 1. Check Memory Range (for Executables/Shared Libs)
            bool in_mem = (sh->sh_addr >= ph->p_vaddr && 
                        (sh->sh_addr + sh->sh_size) <= (ph->p_vaddr + ph->p_memsz));

            // 2. Check File Range (for Relocatable files or non-loadable segments)
            // We only check file range if the segment actually has a size on disk
            bool in_file = (ph->p_filesz > 0 &&
                            sh->sh_offset >= ph->p_offset && 
                            (sh->sh_offset + sh->sh_size) <= (ph->p_offset + ph->p_filesz));
            
            // SHF_ALLOC: "This section occupies memory during process execution."
            // If a section will not be loaded into memory during execution, exclude it (matches `readelf -l` behavior).
            if (!(sh->sh_flags & SHF_ALLOC)) {
                continue;
            }

            if (sh->sh_size > 0 && (in_mem || in_file)) {
                /*
                    Every Section Header in the table, besides the one at index e_shstrndx, has a member sh_name.
                    This value is a byte offset into the Section Name String Table (.shstrtab).
                    To find the section's name, you add sh_name to the file-relative address
                    pointed to by the string table's sh_offset.
                    The string at that resulting address is a null-terminated sequence of characters.
                */
                const char *section_name = (shstrtab + sh->sh_name);
                if (sh->sh_name >= shstr->sh_size) {
                    output_printf(out, "%s ", "<Invalid sh_name offset into .shstrtab>");
                } else {
                    size_t max_section_name = shstr->sh_size - sh->sh_name;
                    output_printf(out, "%.*s ", (int)max_section_name, section_name);
                }
            }
        }
        output_printf(out, "\n");
    }
    output_printf(out, "\n");

    /*-------------------------------------------------------------------------
    Dynamic Section Print
    -------------------------------------------------------------------------*/  
    for (uint32_t i = 0; i < real_phnum; i++) {
        Elf64_Phdr *ph = &p_hdrs[i];

        dyn = NULL;
        dyn_count = 0;
        strtab_vaddr = 0;
        strtab_size = 0;
        dynamic_strings = NULL;

        /*
            We only care about the program header of type PT_DYNAMIC:
            PT_DYNAMIC
            The array element specifies dynamic linking information.
        */
        if (ph->p_type != PT_DYNAMIC) {
            continue;
        }

        // The program header size member must be big enough to hold at least one Elf64_Dyn.
        if (ph->p_filesz < sizeof(Elf64_Dyn)) {
            continue;
        }

        FAIL_IF_RANGE_INVALID(ph->p_offset, ph->p_filesz, size, "PT_DYNAMIC outside file");

        Elf64_Xword max_dyn = ph->p_filesz / sizeof(Elf64_Dyn);
        dyn = calloc(max_dyn, sizeof(*dyn));
        if (!dyn) {
            output_printf(out, "Error: Memory allocation failed\n");
            result = -1;
            goto cleanup;
        }

        if (br_seek(br, ph->p_offset) != 0) {
            output_printf(out, "Error: Failed to seek to dynamic section\n");
            result = -1;
            free(dyn);
            dyn = NULL;
            goto cleanup;
        }

        /* Read dynamic entries, bounded by `max_dyn` and DT_NULL-terminated */
        for (Elf64_Xword j = 0; j < max_dyn; j++) {
            uint64_t tag = 0, val = 0;

            if (br_read_u64(br, &tag) != 0 || br_read_u64(br, &val) != 0) {
                break;
            }

            dyn[j].d_tag = (Elf64_Sxword)tag;
            dyn[j].d_un.d_val = val;
            dyn_count++;

            // last dynamic entry is marked by DT_NULL, the rest is padding
            if (dyn[j].d_tag == DT_NULL) {
                break;
            }
        }

        /* 
            The Dynamic Section uses Virtual Addresses (VAs) for pointers. 
            We specifically need the address (DT_STRTAB) and size (DT_STRSZ) 
            of the string table to resolve library names and search paths.
        */
        for (Elf64_Xword j = 0; j < dyn_count; j++) {
            if (dyn[j].d_tag == DT_STRTAB) {
                strtab_vaddr = dyn[j].d_un.d_ptr;
            } else if (dyn[j].d_tag == DT_STRSZ) {
                strtab_size = dyn[j].d_un.d_val;
            }
        }

        /*
            Convert the Virtual Address of the string table into a file offset.
            This is necessary because the ELF is being read as a flat file, but
            DT_STRTAB is an address intended for when the file is loaded into RAM.
        */
        if (strtab_vaddr && strtab_size) {
            size_t off = vaddr_to_offset(strtab_vaddr, p_hdrs, real_phnum);
            if (off != (size_t)-1 && off + strtab_size <= size) {
                dynamic_strings = (const char *)(data + off);
            } else {
                dynamic_strings = NULL; // cannot safely read
            }
        }

        output_printf(out,
                    "\nDynamic section at offset 0x%" PRIx64
                    " contains %" PRIu64 " entries:\n",
                    ph->p_offset, (uint64_t)dyn_count);
        output_printf(out, "  %-18s %-20s %s\n", "Tag", "Type", "Name/Value");

        for (Elf64_Xword j = 0; j < dyn_count; j++) {
            char val_buf[256];

            if (!dynamic_strings || dyn[j].d_tag == DT_NULL) {
                snprintf(val_buf, sizeof(val_buf), "0x%" PRIx64, dyn[j].d_un.d_val);
            } else if ((dyn[j].d_tag == DT_NEEDED ||
                        dyn[j].d_tag == DT_SONAME ||
                        dyn[j].d_tag == DT_RPATH ||
                        dyn[j].d_tag == DT_RUNPATH) &&
                    dyn[j].d_un.d_val < strtab_size) {

                size_t maxlen = strtab_size - dyn[j].d_un.d_val;
                if (maxlen >= sizeof(val_buf))
                    maxlen = sizeof(val_buf) - 1;

                // Ensure null termination
                memcpy(val_buf, dynamic_strings + dyn[j].d_un.d_val, maxlen);
                val_buf[maxlen] = '\0';
            } else {
                format_dynamic_value(&dyn[j],
                                    dynamic_strings,
                                    strtab_size,
                                    val_buf,
                                    sizeof(val_buf));
            }

            output_printf(out,
                        "  0x%016" PRIx64 " %-20s %s\n",
                        (uint64_t)dyn[j].d_tag,
                        get_dynamic_type_str(&dyn[j]),
                        val_buf);
        }

        free(dyn);
        dyn = NULL;
    }
    output_printf(out, "\n");


    /*-------------------------------------------------------------------------
    Relocation Section Print
    -------------------------------------------------------------------------*/
    for (uint32_t i = 0; i < real_shnum; i++) {
        Elf64_Shdr *sh = &s_hdrs[i];
        if (sh->sh_name >= shstr->sh_size) {
            continue;
        }
        char sh_name_buf[128];
        size_t max_rela_name = shstr->sh_size - sh->sh_name;
        if (max_rela_name >= sizeof(sh_name_buf)) {
            max_rela_name = sizeof(sh_name_buf) - 1;
        }
        snprintf(sh_name_buf, sizeof(sh_name_buf), "%.*s", (int)max_rela_name, shstrtab + sh->sh_name);
        /*
            The relocation section headers start with .rela. Disregard the rest.
        */
        if (strncmp(sh_name_buf, ".rela", 5) != 0) {
            continue;
        }
        if (sh->sh_entsize == 0) {
            continue;
        }
        // Modulo total size by entry size to ensure alignment at sensible byte boundary
        if (sh->sh_entsize == 0 || sh->sh_size % sh->sh_entsize != 0) {
            output_printf(out, "Error: Invalid relocation entry size\n");
            result = -1;
            goto cleanup;
        }

        FAIL_IF_RANGE_INVALID(sh->sh_offset, sh->sh_size, size, "Relocation section outside file");

        /*
            A Relocation section is an array of Elf64_Rela structures.
            These are to-dos for the linker: "when you know the memory address for
            symbol X, come back to this offset and patch it."
            Each structure tells us where to patch (r_offset), what symbol to use (r_info), 
            and a constant adjustment value (r_addend).
        */
        size_t rela_entries_count = sh->sh_size / sh->sh_entsize;
        rela_arr = calloc(rela_entries_count, sizeof(Elf64_Rela));
        if (!rela_arr) {
            output_printf(out, "Error: Memory allocation failed for %s\n", sh_name_buf);
            result = -1;
            goto cleanup;
        }
        if (br_seek(br, sh->sh_offset) != 0) {
            output_printf(out, "Error: Failed to seek to %s\n", sh_name_buf);
            result = -1;
            goto cleanup;
        }

        for (size_t j = 0; j < rela_entries_count; j++) {
            uint64_t raw_addend;
            if (br_read_u64(br, &rela_arr[j].r_offset) != 0 ||
                br_read_u64(br, &rela_arr[j].r_info) != 0 ||
                br_read_u64(br, &raw_addend) != 0) {
                output_printf(out, "Error: Failed to read %s entry %zu\n", sh_name_buf, j);
                result = -1;
                goto cleanup;
            }
            rela_arr[j].r_addend = (Elf64_Sxword)raw_addend;
        }

        output_printf(
            out, "Relocation section '%s' at offset 0x%" PRIx64 " contains %zu entries:\n",
            sh_name_buf, sh->sh_offset, rela_entries_count
        );

        output_printf(out, "  %-12s  %-12s %-17s %-16s %s\n",
            "Offset", "Info", "Type", "Sym. Value", "Sym. Name + Addend");

        for (size_t j = 0; j < rela_entries_count; j++) {
            /*
                r_info is bit-packed. 
                Upper 32 bits = Index into the Symbol Table (.dynsym).
                    Which symbol?
                Lower 32 bits = Relocation Type (e.g., R_X86_64_64, R_X86_64_GLOB_DAT).
                    Answers the question of how the linker should do the patch.
            */
            uint32_t sym_idx  = (uint32_t)ELF64_R_SYM(rela_arr[j].r_info);
            uint32_t rel_type = (uint32_t)ELF64_R_TYPE(rela_arr[j].r_info);

            uint64_t sym_value = 0;
            const char *sym_name  = "";

            /*
                If sym_idx > 0, this is a "Named Relocation" (like GLOB_DAT or JUMP_SLOT).
                The binary is saying: "I don't know the address of this symbol; 
                look it up by name in the Dynamic Symbol Table (.dynsym)."
            */
            if (sym_idx > 0 && dynsym_sh && dynsym_strtab) {
                /*
                    Calculate the file offset for the Nth symbol entry. 
                    Each entry is an Elf64_Sym struct containing the symbol's name pointer and value.
                */
                size_t sym_off = dynsym_sh->sh_offset + (size_t)sym_idx * dynsym_sh->sh_entsize;
                // Entry size must be enough to hold at least one Elf64_Sym
                // and the offset must be within bounds of the symbol table.
                if (dynsym_sh->sh_entsize >= sizeof(Elf64_Sym) && CHECK_RANGE(sym_off, dynsym_sh->sh_entsize, size)) {

                    uint32_t st_name = 0;
                    if (br_read_u32_at(br, sym_off + offsetof(Elf64_Sym, st_name), &st_name) != 0) {
                        output_printf(out, "Error: Failed to read st_name\n");
                        result = -1;
                        goto cleanup;
                    }
                    
                    if (br_read_u64_at(br, sym_off + offsetof(Elf64_Sym, st_value), &sym_value) != 0) {
                        output_printf(out, "Error: Failed to read st_value\n");
                        result = -1;
                        goto cleanup;
                    }
                    /*
                        st_name
                        This member holds an index into the object file's symbol string table,
                        which holds character representations of the symbol names.
                        If the value is non‐zero, it represents a string table index that gives the symbol name.
                        Otherwise, the symbol has no name.
                    */
                    Elf64_Shdr *dynstr_sh = &s_hdrs[dynsym_sh->sh_link];
                    if (st_name < dynstr_sh->sh_size) {
                        sym_name = dynsym_strtab + st_name;
                    }

                    char sym_name_buf[128] = {0};
                    const char *ver = get_version_string(
                        sym_idx,
                        gnu_versym, gnu_versym_sh,
                        gnu_verneed, gnu_verneed_sh,
                        dynsym_strtab,
                        &s_hdrs[dynsym_sh->sh_link]);

                    if (ver) {
                        snprintf(sym_name_buf, sizeof(sym_name_buf),
                                 "%s@%s", sym_name, ver);
                    } else {
                        snprintf(sym_name_buf, sizeof(sym_name_buf),
                                 "%s", sym_name);
                    }
                    sym_name = sym_name_buf;
                }
            }

            /*
                Printing the final relocation entry.
                Note: If sym_idx is 0, it's often a 'relative' relocation that 
                doesn't depend on a specific named symbol, so we leave those columns blank.
            */
            if (sym_idx == 0) {
                /*
                    Printing a relocation entry that refers to an named internal symbol.
                    Modern binaries are usually PIE (Position Independent Executables).
                    This means the OS can load the binary at a random base address in RAM (ASLR).
                    The Addend (e.g., 12c0): This is the "Base Offset."
                    
                    The relocation tells the loader: "Take the address where you loaded this program,
                    add 12c0 to it, and write that result into the memory at r_offset of this entry."
                */
                output_printf(out,
                    "%012" PRIx64 "  %012" PRIx64 " %-17s %-16s %" PRIx64 "\n",
                    rela_arr[j].r_offset,
                    rela_arr[j].r_info,
                    get_rela_type_str(rel_type),
                    "",
                    (uint64_t)rela_arr[j].r_addend);
            } else {
                /*
                    Printing a relocation entry that refers to a named external symbol (e.g., GLOB_DAT or JUMP_SLOT).
                    The binary is saying: "I don't know the address of this symbol (like 'printf') 
                    because it lives in an external library (like libc)."

                    The relocation tells the loader: "Search all loaded libraries for the name 
                    'sym_name'. Once you find its actual memory address, add the Addend (usually 0) 
                    to it, and write that final address into the memory at r_offset of this entry."
                */
                output_printf(out,
                    "%012" PRIx64 "  %012" PRIx64 " %-17s %016" PRIx64 " %s + %" PRIx64 "\n",
                    rela_arr[j].r_offset,
                    rela_arr[j].r_info,
                    get_rela_type_str(rel_type),
                    sym_value,
                    sym_name,
                    (uint64_t)rela_arr[j].r_addend);
            }
        }
        // each iteration must free allocated memory for its rela_arr
        free(rela_arr);
        rela_arr = NULL;
    }

    result = 0;

cleanup:
    free(br);
    free(p_hdrs);
    free(s_hdrs);
    free(dyn);
    free(rela_arr);
    return result;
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
    switch (e_type) {
        case ET_NONE: return "Unknown file type";
        case ET_REL: return "Relocatable file";
        case ET_EXEC: return "Executable file";
        case ET_DYN: {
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

const char* get_sh_type_str(uint32_t sh_type) {
    #define X(kind, val, str) if (sh_type == kind) return str;
    SECTION_HEADER_TYPES
    #undef X
    return "<unknown section header type>";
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

const char* get_dynamic_type_str(const Elf64_Dyn *dyn) {
#define X(kind, val, str) if (dyn->d_tag == (val)) return str;
    DYNAMIC_ENTRY_TYPES
#undef X

    if (dyn->d_tag >= DT_LOOS && dyn->d_tag <= DT_HIOS)
        return "OS-specific";

    if (dyn->d_tag >= DT_LOPROC && dyn->d_tag <= DT_HIPROC)
        return "Processor-specific";

    return "<unknown dynamic tag>";
}

const char *format_dynamic_value(const Elf64_Dyn *dyn,
                     const char *dynstr,
                     size_t dynstr_size,
                     char *buf,
                     size_t buflen) {

    if (!dynstr) return "Invalid dynamic string table address";
    size_t maxlen = 0;
    /*
        d_tag kind      | Meaning of d_un
        String tags     | d_un.d_val = offset into .dynstr
        Address tags	| d_un.d_ptr = virtual address
        Size tags       | d_un.d_val = byte count
        Enum tags       | d_un.d_val = symbolic constant
        Bitmask tags	| d_un.d_val = flags
    */
    switch (dyn->d_tag) {
        case DT_NEEDED:
        case DT_SONAME:
        case DT_RPATH:
        case DT_RUNPATH:
            // The dyn value for these cases is an offset from the start of the
            // dynamic string table to the start of a null-terminated string
            // of the library name.
            if (dyn->d_un.d_val >= dynstr_size) {
                snprintf(buf, buflen, "<invalid dynstr offset>");
                break;
            }
            maxlen = dynstr_size - dyn->d_un.d_val;
            if (maxlen >= buflen) maxlen = buflen - 1;
            memcpy(buf, dynstr + dyn->d_un.d_val, maxlen);
            buf[maxlen] = '\0';
            break;

        case DT_INIT:
        case DT_FINI:
        case DT_PLTGOT:
        case DT_HASH:
        case DT_GNU_HASH:
        case DT_STRTAB:
        case DT_SYMTAB:
        case DT_RELA:
        case DT_JMPREL:
        case DT_VERSYM:
        case DT_VERNEED:
            snprintf(buf, buflen, "0x%" PRIx64, dyn->d_un.d_ptr);
            break;

        case DT_INIT_ARRAYSZ:
        case DT_FINI_ARRAYSZ:
        case DT_STRSZ:
        case DT_SYMENT:
        case DT_RELASZ:
        case DT_RELAENT:
        case DT_PLTRELSZ:
            snprintf(buf, buflen, "%" PRIu64 " (bytes)", dyn->d_un.d_val);
            break;

        case DT_PLTREL:
            snprintf(buf, buflen, "%s",
                dyn->d_un.d_val == DT_RELA ? "RELA" :
                dyn->d_un.d_val == DT_REL  ? "REL"  :
                                            "<unknown>");
            break;

        case DT_FLAGS:
            buf[0] = '\0';
            if (dyn->d_un.d_val & DF_BIND_NOW)
                strncat(buf, "BIND_NOW", buflen - 1);
            break;

        case DT_FLAGS_1:
            snprintf(buf, buflen, "Flags:");
            if (dyn->d_un.d_val & DF_1_NOW)
                strncat(buf, " NOW", buflen - strlen(buf) - 1);
            if (dyn->d_un.d_val & DF_1_PIE)
                strncat(buf, " PIE", buflen - strlen(buf) - 1);
            break;

        case DT_VERNEEDNUM:
        case DT_RELACOUNT:
            snprintf(buf, buflen, "%" PRIu64, dyn->d_un.d_val);
            break;

        case DT_NULL:
            snprintf(buf, buflen, "0x0");
            break;

        default:
            snprintf(buf, buflen, "0x%" PRIx64, dyn->d_un.d_val);
            break;
    }

    return buf;
}

size_t vaddr_to_offset(uint64_t vaddr, Elf64_Phdr *phdrs, uint32_t phnum) {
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

const char *get_version_string(
        uint32_t sym_idx,
        const uint16_t *gnu_versym,
        Elf64_Shdr *gnu_versym_sh,
        const uint8_t *gnu_verneed,
        Elf64_Shdr *gnu_verneed_sh,
        const char *dynstr,
        Elf64_Shdr *dynstr_sh) {

    if (!gnu_versym || !gnu_verneed || !dynstr) return NULL;

    // We check if this symbol index actually has a corresponding version entry.
    if ((size_t)(sym_idx * sizeof(uint16_t)) >= gnu_versym_sh->sh_size) return NULL;

    /* 
        Retrieve the Version ID.
        Indices 0 and 1 are special constants:
            0: Local symbol (not exported)
            1: Global symbol (unversioned/default)
        Neither of these have a descriptive string like "GLIBC_2.x".
    */
    uint16_t ver_idx = gnu_versym[sym_idx];
    if (ver_idx <= 1) return NULL;

    /*
        Search gnu_verneed
        This is a nested structure: 
            - Verneed: Represents a Library (e.g., "libc.so.6")
            - Vernaux: Represents specific Versions inside that library (e.g., "GLIBC_2.2")
    */
    size_t need_off = 0;
    while (need_off + sizeof(Elf64_Verneed) <= gnu_verneed_sh->sh_size) {
        const Elf64_Verneed *vn = (const Elf64_Verneed *)(gnu_verneed + need_off);

        // Jump to the first 'Auxiliary' (version detail) record for this library
        size_t aux_off = need_off + vn->vn_aux;
        
        for (uint16_t k = 0; k < vn->vn_cnt; k++) {
            if (aux_off + sizeof(Elf64_Vernaux) > gnu_verneed_sh->sh_size) break;
            const Elf64_Vernaux *vna = (const Elf64_Vernaux *)(gnu_verneed + aux_off);

            /*
                Match the Version ID from our symbol (ver_idx) 
                against the ID defined in this ledger entry (vna_other).
            */
            if (vna->vna_other == ver_idx && vna->vna_name < dynstr_sh->sh_size) {
                // Found a match! Return the string (e.g., "GLIBC_2.14") from .dynstr
                return dynstr + vna->vna_name;
            }

            // Move to the next version record for this same library
            if (vna->vna_next == 0) break;
            aux_off += vna->vna_next;
        }

        // Move to the next library in the list
        if (vn->vn_next == 0) break;
        need_off += vn->vn_next;
    }

    return NULL;
}
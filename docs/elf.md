# Executable and Linkable Format (ELF)

This format's parser emulates the behavior of the `readelf` utility. For portability, it borrows
heavily from the header file `elf.h` available on Linux, rather than include it.

## Resources

- [Chapter 4 from the cpu.land series](https://cpu.land/becoming-an-elf-lord)
- [man page on elf](https://www.man7.org/linux/man-pages/man5/elf.5.html)
- [Wikipedia](https://en.wikipedia.org/wiki/Executable_and_Linkable_Format)

## ELF overview

From `info elf` on Linux:

> An executable file using the ELF file format consists of an ELF header, followed by a program
header table or a section header table, or both. The ELF header is always at offset zero of the
file. The program header table and the section header table's offset in the file are defined in the
ELF header. The two tables describe the rest of the particularities of the file.

ELF files can be the following types:

- normal executable files
- relocatable object files
- core files
- shared objects
- a position-independent executable (PIE), marked with the same type as a shared object

The format is map-and-territory style. The ELF header is always at the start and provides some
basic guidelines of interpretation (like endianness); the program header table and the section
header table are both maps to the same territory, segments, for different use cases:

- The program header table provides a runtime map of the territory for the OS.
- The section header table provides a map of the segments as they exist in an ELF file on disk that
isn't being executed; the section headers exist for tools like `readelf`, `objdump`, and debuggers
like `gdb`.
- Compilers take `.c` files as inputs and output `.o` files, filling out the section headers and
the raw binary for the code and its data. It leaves placeholders for external symbols of several
types:
    - placeholders for external symbols that the linker will find in other `.o` files in your
    project to be merged
    - placeholders for external symbols in other `.o` files in static libraries to be linked
    (usually one `.o` among many in a `.a` static library, which is an uncompressed archive of
    several `.o` files)
    - placeholders for external symbols in dynamic libraries `.so` files that the dynamic linker
    will load into memory at runtime and fill in with virtual addresses of the dynamic library's
    symbol.
- Compilers do not create program headers in the `.o` files they output. Object files are not meant
to be run, so compilers do not put into them the program headers needed for the OS to execute an
ELF file. Object files (`.o`) are themselves ELF files of the "relocatable" type.
- Linkers take one or more `.o` files as inputs and output normal executables, other relocatable
object files, core files, or shared object files. The linker merges the section headers of multiple
`.o` files, making no distinction between `.o` files from your project or static libraries, and
fills out the program header table, the addresses sections and segments, patches the placeholders
described above, and creates an ELF header that describes the final file layout that can only be
known after completing the previous tasks.
- At execution time for a statically compiled ELF, the kernel does the following:
    - reads the program header table and for each entry maps all the `PT_LOAD` segments into the
    process' memory;
    - zeros out the uninitialized data `.bss`;
    - finds no program header marked with `PT_INTERP` which signals it does not require dynamic
    loading;
    - sets the instruction pointer to the entrypoint address found in the ELF header.
- The process is similar for ELF files that require dynamically linking at runtime. There is a
program header marked with `PT_INTERP` that has a member that points to the path of the program
to use for dynamic linking. In the case, the kernel will load this interpreter program into memory
and set the instruction pointer to that program's entrypoint address. The kernel executes the
interpreter, which does the following:
    - reads the `PT_DYNAMIC` segment of the executable to find a list of required libraries
    (`DT_NEEDED`);
    - locates these `.so` files on disk (following `LD_LIBRARY_PATH`, etc.);
    - maps those shared libraries into memory;
    - goes through the program's Procedure Linkage Table (`PLT`) and Global Offset Table (`GOT`)
    and fills in the real memory addresses of the functions from the shared libraries;
    - only after all placeholders are patched, does the interpreter jump to the executable's
    entrypoint.

There are compile-, link-, run-, debug- and analysis-time perspectives for viewing an ELF file.
The section headers are more for compile-, link-, debug-, and analysis-time; the program headers
are more for run- and debug-time.

### ELF header

From cpu.land:

> Every ELF file has an ELF header. It has the very important job of conveying basic information
about the binary. The ELF header is always at the start of the file. It specifies the locations of
the program header table and section header, which can be anywhere within the file. Those tables,
in turn, point to data stored elsewhere in the file.

The ELF header always starts with its magic number bytes, a field marking its endianness, a field
for whether it is 32- or 64-bit, and various versioning fields.

```c
typedef struct E_Ident {
    unsigned char ei_magic0;        /* 0x7f */
    unsigned char ei_magic1;        /* 'E' */
    unsigned char ei_magic2;        /* 'L' */
    unsigned char ei_magic3;        /* 'F' */
    unsigned char ei_class;         /* ELFCLASSNONE|ELFCLASS32|ELFCLASS64 */
    unsigned char ei_data;          /* ELFDATANONE|ELFDATA2LSB|ELFDATA2MSB */
    unsigned char ei_version;       /* EV_NONE|EV_CURRENT */
    unsigned char ei_osabi;         /* OS and ABI target */
    unsigned char ei_abiversion;    /* ABI version target */
    /* Padding starts at index 9 and fills the rest of the 16 bytes */
    unsigned char ei_pad[EI_NIDENT - EI_PAD];
} E_Ident;
```

The rest of the header has the fields that specify where to find the program header table, where
to find the section table header, the size of a single entry in either of these tables, the count
of entries in these tables, and an index into a special section header table entry. The offsets
assume the address 0 is the start of the ELF file.

```c
typedef struct Elf64_Ehdr {
    union {
        E_Ident fields;
        unsigned char raw[EI_NIDENT];
    } e_ident;
    uint16_t	e_type;         /* Object file type */
    uint16_t	e_machine;      /* Architecture */
    uint32_t	e_version;      /* Object file version */
    uint64_t	e_entry;        /* Entry point virtual address */
    uint64_t	e_phoff;        /* Program header table file offset */
    uint64_t	e_shoff;        /* Section header table file offset */
    uint32_t	e_flags;        /* Processor-specific flags */
    uint16_t	e_ehsize;       /* ELF header size in bytes */
    uint16_t	e_phentsize;    /* Program header table entry size */
    uint16_t	e_phnum;        /* Program header table entry count */
    uint16_t	e_shentsize;    /* Section header table entry size */
    uint16_t	e_shnum;        /* Section header table entry count */
    uint16_t	e_shstrndx;     /* Section header string table index */
} Elf64_Ehdr;
```
- The `e_type` signals whether the ELF file is a relocatable (object `.o`) file, an executable
file, a shared object file, a core file, or a position independent executable (PIE) file.
    - Shared objects and PIE files have the same `e_type` of `ET_DYN`. To know whether an ELF file
    is one or the other takes not just knowing its `e_type`, but also checking the program headers
    to see if any of them have a `p_type` of `PT_DYNAMIC`. A PIE will have this.
- The `e_entry` is the virtual address to use as the entrypoint of the program.
- The `e_phoff` is the offset address from the start of the file to the program header table.
- The `e_shoff` is the same kind of offset to the section header table.
- If reading data from the `e_phoff`, you can read `e_phentsize` number of bytes for a `e_phnum`
count of program headers. The same can be done with `e_shoff`, `e_shentsize`, and `e_shnum`.
- The `e_shstrndx` is an index of a special section header entry in the table. This entry contains a
member `sh_offset`, which is a value representing the byte offset from the beginning of the file to
the start of the Section Name String Table (`.shstrtab`). For the rest of the Section Headers in
the table, the entry has a member `sh_name`. To find the section's name, you add `sh_name` to the
starting address of the Section Name String Table (`.shstrtab`) address. The string at that
resulting address is a null-terminated sequence of characters. This is done because section names
like `.text`, `.data`, `.bss`, and `.rodata` have variable lengths; storing their names in a
separate string table allows the format to keep section headers the same size.

---

### Program Header Table

From cpu.land:

> The program header table is a series of entries containing specific details for how to load and
execute the binary at runtime. Each entry has a type field that says what detail it’s specifying —
for example, `PT_LOAD` means it contains data that should be loaded into memory, but `PT_NOTE`
means the segment contains informational text that shouldn’t necessarily be loaded anywhere.

The program header table has the runtime metadata for the segments. The segments are the binary
data with the machine code, when the segment corresponds to a `.text` section's contents, with the
binary for a null-terminated string (or similar for other kinds of literals known at compile time),
when the segment corresponds to a `.rodata` or `.data` section, or with `0`s, when the segment
falls within the `.bss` range (see `p_filesz` and `p_memsz` description below). As noted in the
quote above, segments are coarse and may mix together different section types with the same
permission flags, e.g. `.text` and `.init` sections may go into one segment because both have read
and execute permissions.

The table is an array of the following structure. The address of the first element is pointed by
the `e_phoff` member of the ELF header.

```c
typedef struct {
  Elf64_Word	p_type;			/* Segment type */
  Elf64_Word	p_flags;		/* Segment flags (RWX permission bits) */
  Elf64_Off	    p_offset;		/* Segment file offset */
  Elf64_Addr	p_vaddr;		/* Segment virtual address */
  Elf64_Addr	p_paddr;		/* Segment physical address */
  Elf64_Xword	p_filesz;		/* Segment size in file */
  Elf64_Xword	p_memsz;		/* Segment size in memory */
  Elf64_Xword	p_align;		/* Segment alignment */
} Elf64_Phdr;
```

The common types in `p_type`:

- `PT_LOAD` for data to be loaded into memory
- `PT_NOTE` for text not meant to be loaded like license or copyright text
- `PT_DYNAMIC` for data to be dynamically linked at runtime
- `PT_INTERP` with a path to the ELF interpreter (e.g. `/lib64/ld-linux-x86-64.so.2`)

The `p_offset` is the offset from the beginning of the file to the first byte of the segment.

The `p_addr` is only used on systems where physical addresses are relevant.

If the segment is meant to be loaded into memory (`p_type` is `PT_LOAD`), the `p_vaddr` is the
virtual address where the first byte of the segment should be loaded.

The flags mark the permissions for the segment:

- `PF_X`: An executable segment.
- `PF_W`: A writable segment.
- `PF_R`: A readable segment.

These flags apply to segments, or regions of memory that will be in the virtual address space at
runtime. 

Nice summary of the use of `p_filesz` and `p_memsz` by cpu.land:

> Two fields specify the length of the data: one for the length of the data in the file, and one
for the length of the memory region to be created. If the memory region length is longer than the
length in the file, the extra memory will be filled with zeroes. This is beneficial for programs
that might want a static segment of memory to use at runtime; these empty segments of memory are
typically called BSS segments.

---

### Section Header Table

From cpu.land:

> The section header table is a series of entries containing information about sections. This
section information is like a map, charting the data inside the ELF file. It makes it easy for
programs like debuggers to understand the intended uses of different portions of the data.

The section headers are optional and not required for the execution of a program. A program like a
debugger or a utility like `readelf` (or this parser) requires section headers to understand the
different roles of things that may be combined in the program headers and segments.

The table is an array of the following structures. The address of the first element is pointed by
the `e_shoff` member of the ELF header.

```c
typedef struct
{
  Elf64_Word	sh_name;		/* Section name (string tbl index) */
  Elf64_Word	sh_type;		/* Section type */
  Elf64_Xword	sh_flags;		/* Section flags */
  Elf64_Addr	sh_addr;		/* Section virtual addr at execution */
  Elf64_Off	    sh_offset;		/* Section file offset */
  Elf64_Xword	sh_size;		/* Section size in bytes */
  Elf64_Word	sh_link;		/* Link to another section */
  Elf64_Word	sh_info;		/* Additional section information */
  Elf64_Xword	sh_addralign;	/* Section alignment */
  Elf64_Xword	sh_entsize;		/* Entry size if section holds table */
} Elf64_Shdr;
```

- The `sh_name` is, as previously described, an index into the Section Name String Table
(`.shstrtab`).
- The `sh_type` signals the section's content and semantics:
    - `SHT_NULL` This  value marks  the  section header as inactive. It does not have an
    associated section.
    - `SHT_PROGBITS` This section holds information defined by the program, whose format and
    meaning are determined solely by the program.
    - `SHT_SYMTAB` This section holds a symbol table.
    - `SHT_STRTAB` This section holds a string table.
    - `SHT_RELA` This section  holds  relocation entries with explicit addends.
    - `SHT_HASH` This section holds a symbol hash table. An object using in dynamic linking must
    contain a symbol hash table. An object file may have only one hash table.
    - `SHT_DYNAMIC` This section holds information for dynamic linking. An object file may have
    only one dynamic section.
    - `SHT_NOTE` This section holds notes (`ElfN_Nhdr`).
    - `SHT_NOBITS` A section of this type occupies no space in the file but otherwise resembles
    `SHT_PROGBITS`.
    - `SHT_REL` This section holds relocation offsets without explicit addends.
    - `SHT_SHLIB` This section is reserved but has unspecified semantics.
    - `SHT_DYNSYM` This section holds a minimal set of dynamic linking symbols. An object file can
    also contain a `SHT_SYMTAB` section.
    - `SHT_LOPROC`, `SHT_HIPROC` Values in the inclusive range [`SHT_LOPROC`, `SHT_HIPROC`] are
    reserved for processor-specific semantics.
    - `SHT_LOUSER` This value specifies the lower bound of the range of indices reserved for
    application programs.
    - `SHT_HIUSER` This value specifies the upper bound of the range of indices reserved for
    application programs.  Section types between `SHT_LOUSER` and `SHT_HIUSER` may be used by the
    application, without conflicting with current or future system-defined section types.

---

### Section to Segment Mapping

While the program header table and the section header table are two different maps of the same territory, they are not disconnected. A segment is essentially a collection of one or more sections that share the same runtime attributes (like memory permissions).

When an ELF file is loaded, the operating system doesn't look at sections at all; it only cares about segments. However, for a developer or a debugger, knowing which sections were packed into which segment is vital for understanding how the program's code and data are organized in memory.

#### The Mapping Logic

To determine if a section "belongs" to a segment, we check if the section's data range is entirely contained within the segment's data range. In a standard tool like `readelf`, this mapping typically follows these rules:

1. **Memory Range Check**: For loadable segments (like `PT_LOAD`), a section belongs to a segment if the section's virtual address (`sh_addr`) and its size (`sh_size`) fall within the segment's virtual address space (`p_vaddr` to `p_vaddr + p_memsz`).
2. **File Range Check**: For segments that might not be loaded into memory but exist in the file (or for relocatable files), we check if the section's file offset (`sh_offset`) and size fall within the segment's file range (`p_offset` to `p_offset + p_filesz`).
3. **The `SHF_ALLOC` Filter**: By convention, sections that do not occupy memory during process execution (those without the `SHF_ALLOC` flag, such as `.debug_info` or `.symtab`) are excluded from the mapping.

#### Implementation Example

The mapping is often visualized as a list of segment indices followed by the names of the sections they contain.

```c
bool is_section_in_segment(const Elf64_Shdr *sh, const Elf64_Phdr *ph) {
    // 1. Only consider sections that occupy memory at runtime
    if (!(sh->sh_flags & SHF_ALLOC)) return false;

    // 2. Ignore empty sections (optional, matches readelf convention)
    if (sh->sh_size == 0) return false;

    // 3. Check virtual address range (Memory View)
    if (ph->p_memsz > 0) {
        if (sh->sh_addr >= ph->p_vaddr && 
            (sh->sh_addr + sh->sh_size) <= (ph->p_vaddr + ph->p_memsz)) {
            return true;
        }
    }

    // 4. Check file offset range (Disk View)
    if (ph->p_filesz > 0) {
        if (sh->sh_offset >= ph->p_offset && 
            (sh->sh_offset + sh->sh_size) <= (ph->p_offset + ph->p_filesz)) {
            return true;
        }
    }

    return false;
}
```

#### Why One Segment Contains Many Sections

This mapping reveals the "coarseness" of segments. Because memory is mapped in pages (usually 4KB), the linker packs sections with similar permissions together to save space and reduce the number of memory mappings the kernel has to perform.

For example, a "Read/Execute" `PT_LOAD` segment might contain:

* `.init`: Hardware/Environment initialization code.
* `.plt`: The Procedure Linkage Table (stubs for library calls).
* `.text`: The actual program machine code.
* `.fini`: Cleanup code.

Conversely, a "Read/Write" `PT_LOAD` segment might contain:

* `.data`: Initialized global variables.
* `.bss`: Uninitialized global variables (which occupy `p_memsz` but not `p_filesz`).

#### Section vs. Segment Attributes

| Attribute | Section Header (`sh_flags`) | Program Header (`p_flags`) |
| --- | --- | --- |
| **Read Only** | `SHF_ALLOC` | `PF_R` |
| **Read/Write** | `SHF_ALLOC` | `SHF_WRITE` |
| **Read/Execute** | `SHF_ALLOC` | `SHF_EXECINSTR` |

By analyzing the mapping, you can see how the fine-grained logical divisions of the compiler (Sections) are translated into the coarse-grained physical requirements of the Operating System (Segments).

---

### The Dynamic Section (`.dynamic`)

While the Program Header Table tells the kernel how to load the file, the Dynamic Section tells the **Dynamic Linker** (the interpreter specified in `PT_INTERP`) how to link the program at runtime.

It is essentially an array of structures consisting of a "Tag" and a "Value." The tag defines how to interpret the value.

```c
typedef struct {
    Elf64_Sxword d_tag;   /* Dynamic entry type */
    union {
        Elf64_Xword d_val; /* Integer value */
        Elf64_Addr  d_ptr; /* Program virtual address */
    } d_un;
} Elf64_Dyn;

```

#### Categories of Dynamic Entries

The entries in the dynamic section generally fall into one of the following categories:

* **Dependencies (`DT_NEEDED`)**: These contain offsets into the dynamic string table (`.dynstr`) that name the libraries required by this binary (e.g., `libc.so.6`).
* **Table Pointers (`DT_STRTAB`, `DT_SYMTAB`, `DT_RELA`)**: These provide the **Virtual Addresses** of the string table, symbol table, and relocation tables.
* **Table Sizes (`DT_STRSZ`, `DT_RELASZ`)**: These provide the sizes (in bytes) of the corresponding tables.
* **Lifecycle Hooks (`DT_INIT`, `DT_FINI`)**: Pointers to functions that must be executed when the program starts or exits.
* **Flags (`DT_FLAGS`, `DT_FLAGS_1`)**: State markers that tell the linker to use specific behaviors, such as `BIND_NOW` (resolve all symbols immediately) or `PIE` (Position Independent Executable).
* **Termination (`DT_NULL`)**: A mandatory entry with a tag of 0 that marks the end of the dynamic array.

---

#### Data Interpretation and Logic

One of the complexities of parsing the dynamic section is that the values are polymorphic. Depending on the tag, the parser must treat the `d_un` union differently:

| Tag Type | Field Used | Meaning | Example |
| --- | --- | --- | --- |
| **String** | `d_val` | Offset into `.dynstr` | `DT_NEEDED` (Shared library name) |
| **Address** | `d_ptr` | Virtual Address in RAM | `DT_SYMTAB` (Start of symbol table) |
| **Value** | `d_val` | Constant or Size | `DT_RELAENT` (Size of one rela entry) |

#### Resolving Strings

Because the dynamic section only provides an offset for strings, the parser must first locate the string table (`DT_STRTAB`) and its size (`DT_STRSZ`). When the parser encounters a `DT_NEEDED` tag, it adds the value to the base address of the string table to find the null-terminated library name.

#### Virtual Address vs. File Offset

Note that the addresses provided in the dynamic section (like `DT_SYMTAB`) are **Virtual Addresses**. To read these tables from a file on disk, the parser must use the `vaddr_to_offset` translation logic by cross-referencing the `PT_LOAD` segments.

---

### Relocation Sections

Relocations are the "fix-up" instructions used by linkers and loaders to patch code and data addresses that cannot be known until the final memory layout is determined. In a Position Independent Executable (PIE), for example, the program can be loaded at any random address in memory (due to Address Space Layout Randomization, or ASLR), so every internal pointer must be adjusted by the loader before the program starts.

Relocation sections (typically named starting with `.rela`) consist of an array of `Elf64_Rela` structures. Each entry defines a specific "hole" in the binary that needs to be filled with a calculated address.

```C
typedef struct {
  Elf64_Addr    r_offset;       /* Address to be patched */
  Elf64_Xword   r_info;         /* Relocation type and symbol index */
  Elf64_Sxword  r_addend;       /* Additive constant */
} Elf64_Rela;
```

- `r_offset`: This is the virtual address (the "location") that needs to be patched. In many cases, this offset points into the Global Offset Table (GOT).
- `r_info`: This is a bit-packed field. The upper 32 bits contain the Symbol Index (which symbol are we talking about?), and the lower 32 bits contain the Relocation Type (how should we do the math?).
- `r_addend`: A constant value used to compute the final value to be stored in the relocatable field.

#### Relative vs. Named Relocations

Relocations fall into two primary categories based on whether they point to internal or external targets:

- Unnamed Internal Relocations (`R_X86_64_RELATIVE`):
    - These occur when the Symbol Index is 0. They represent pointers to data within the same binary. Because the whole binary shifts in memory during ASLR, these pointers must be updated.
    - The Logic: "Take the address where you loaded this program, add the r_addend to it, and write that result into the memory at r_offset."
- Named External Relocations (`R_X86_64_GLOB_DAT` or `R_X86_64_JUMP_SLOT`):
    - These occur when the Symbol Index is greater than 0. These refer to symbols (like printf or stdin) that live in external shared libraries like libc.so.
    - The Logic: "Search all loaded libraries for the symbol name associated with this index. Once you find its actual memory address, add the r_addend to it, and write that result into the memory at r_offset."

#### Relocation Grouping

In most modern ELF files, relocations are split into two sections to optimize the loading process:
- `.rela.dyn`: Contains relocations for global variables and internal data pointers. These are usually resolved by the dynamic linker immediately at startup.
- `.rela.plt`: Contains relocations for function calls. These point to the Procedure Linkage Table (PLT) and are often resolved "lazily"—the linker only finds the address of the function the first time it is actually called by the program.

---

### Symbol Tables (`.dynsym` and `.symtab`)

ELF files use symbol tables to associate names (strings) with locations (addresses) in the binary. A symbol might represent a function, a global variable, or a source file reference. In a typical dynamically linked executable, you will find two distinct symbol tables: `.dynsym` and `.symtab`.

#### .dynsym (Dynamic Symbol Table)

The `.dynsym` table is **essential for execution**. It contains the minimal set of symbols needed for runtime dynamic linking.

* **Runtime Dependency**: The dynamic linker reads this table to resolve references to external libraries (like `malloc` or `printf`).
* **Memory Residency**: Because the linker needs it at runtime, `.dynsym` is marked with the `SHF_ALLOC` flag and is allocated a spot in a `PT_LOAD` segment.
* **Size**: Usually much smaller than `.symtab` to keep the runtime footprint light.

#### .symtab (Static Symbol Table)

The `.symtab` table is **essential for debugging and linking**, but not for running.

* **Development Use**: It contains every symbol from the source code, including local variables and functions used for static linking.
* **Non-Allocated**: It is typically not loaded into memory when the program runs.
* **Stripping**: This is the table that is removed when you run the `strip` command on a binary. Removing it reduces file size but makes debugging (via `gdb` or `objdump`) much harder as you lose the names of internal functions.

---

### Symbol Structure

Each entry in both tables is an `Elf64_Sym` structure (24 bytes):

```c
typedef struct {
    uint32_t      st_name;  /* Index into the string table (.strtab or .dynstr) */
    unsigned char st_info;  /* Type and Binding (packed) */
    unsigned char st_other; /* Visibility (usually 0 or STV_HIDDEN) */
    uint16_t      st_shndx; /* Section index where the symbol is defined */
    Elf64_Addr    st_value; /* Address or value of the symbol */
    Elf64_Xword   st_size;  /* Size of the symbol object (in bytes) */
} Elf64_Sym;

```

#### Key Columns Explained

| Column | Field | Meaning |
| --- | --- | --- |
| **Value** | `st_value` | The virtual address of the symbol. If `UND` (undefined), this is often `0`. |
| **Type** | `st_info` | `FUNC` (function), `OBJECT` (variable), `FILE` (source file), or `NOTYPE`. |
| **Bind** | `st_info` | `LOCAL` (static/internal), `GLOBAL` (exported), or `WEAK` (replaceable). |
| **Ndx** | `st_shndx` | The section index containing the symbol. `UND` means the symbol is defined in an external library; `ABS` means the value is absolute and won't change. |

---

### Symbol Versioning

In the `.dynsym` output, you often see suffixes like `free@GLIBC_2.2.5 (2)`. This is **Symbol Versioning**.

Since libraries like `libc` change over time, versioning allows an executable to specify exactly which version of a function it was compiled against. This prevents a program written for an old version of `glibc` from crashing when run on a system with a newer, slightly different version of the same function.

* **@**: The symbol is bound to a specific version.
* **@@**: The "default" version used if no specific version is requested.
* **(2)**: An internal index into the `.gnu.version` table, used by the parser to look up the version string.

### Understanding "UND" Symbols

When you see a symbol with `Ndx` set to `UND` (Undefined) and a `Value` of `0`, it means the program **calls** this function but does not **own** it.

```text
 15: 0000000000000000     0 FUNC    GLOBAL DEFAULT  UND malloc@GLIBC_2.2.5 (2)

```

In the example above, the program knows it needs `malloc`, but it expects the dynamic linker to find the address of `malloc` inside `libc.so.6` at runtime and "patch" the call.

### GNU Hash Section (`.gnu.hash`)

Modern ELF binaries use the `.gnu.hash` section to perform high-speed symbol lookups during dynamic linking. This section replaces or complements the older `SHT_HASH` (`.hash`) section. It uses a combination of a Bloom filter and a hash bucket system to allow the dynamic linker to determine almost instantly if a symbol exists in a library without walking the entire symbol table.

#### Section Layout

The `.gnu.hash` section is laid out contiguously in memory with four distinct parts:

1. **Header**: A set of four `uint32_t` values defining the table's parameters.
2. **Bloom Filter**: An array of 64-bit words used to perform a probabilistic membership test.
3. **Buckets**: An array of `uint32_t` indices into the symbol table.
4. **Chains**: An array of hash values used to resolve collisions and mark the end of a bucket's list.

```c
struct {
    uint32_t nbuckets;    /* Number of hash buckets */
    uint32_t symoffset;   /* First symbol index in .dynsym covered by this hash */
    uint32_t bloom_size;  /* Number of 64-bit words in the bloom filter */
    uint32_t bloom_shift; /* Hash shift count for the bloom filter */
};
```

#### Hash Buckets and Chains

The "Histogram" functionality of `readelf` (and this parser) works by analyzing the distribution of symbols across these buckets.

* **The Buckets**: Each entry in the bucket array represents a "starting point." If a bucket contains `0`, it is empty. If it contains a value, it is an index into the `.dynsym` table.
* **The Chains**: Because multiple symbols can hash to the same bucket (a collision), symbols are grouped into chains. In `.gnu.hash`, these chains are stored consecutively in the `chain` array.
* **Termination**: The end of a chain is marked using the least significant bit of the hash value in the chain array. If `(chain[i] & 1)` is true, the current symbol is the last one for that bucket.

#### Analyzing Hash Quality

The histogram output provides a "health check" for the hash table. A high-quality hash table will have most symbols distributed into chains of length 1.

* **Length**: The number of symbols assigned to a single bucket.
* **Number**: How many buckets in the file have that specific chain length.
* **Coverage**: The cumulative percentage of total hashed symbols accounted for by buckets of that length or shorter.

By examining the **Coverage**, we can see how efficiently the dynamic linker can find symbols. If a significant percentage of coverage is locked behind "Length 3" or "Length 4" buckets, the linker has to perform more string comparisons during startup, slowing down the program's initialization.

#### Implementation Logic: Counting Chain Lengths

To build the histogram, the parser must manually walk each bucket's chain:

```c
for (uint32_t i = 0; i < nbuckets; i++) {
    uint32_t len = 0;
    uint32_t idx = buckets[i];

    // Symbols below symoffset are not part of the hash table
    if (idx >= symoffset) {
        while (true) {
            len++;
            // The chain array is parallel to the .dynsym table starting at symoffset
            // The 1-bit marks the end of the chain for this bucket
            if (chain[idx - symoffset] & 1) break; 
            idx++;
        }
    }
    lengths[i] = len; // Store the length of the chain for bucket 'i'
}

```

---

## Virtual Address to File Offset Translation

### The Problem

Dynamic section entries like `DT_STRTAB` store **virtual addresses** — the address where that data
will live in the process's memory at runtime. But when parsing an ELF file on disk, we need **file
offsets** — byte positions from the start of the file. These are two different coordinate systems
and cannot be used interchangeably.

For example, a `DT_STRTAB` entry might hold the value `0x5a0`. That is not a position in the file
you can seek to directly; it is where the dynamic string table will be mapped in the process's
virtual address space when the program runs. To read `.dynstr` from disk, you need to know where
`0x5a0` maps to in the file.

### Why PT_LOAD Segments Are the Key

The translation is possible because `PT_LOAD` segments are the bridge between the two coordinate
systems. Each `PT_LOAD` entry in the program header table describes exactly one such mapping:
```c
typedef struct {
    Elf64_Word  p_type;    /* PT_LOAD */
    Elf64_Word  p_flags;   /* RWX permissions */
    Elf64_Off   p_offset;  /* Where this segment starts in the file */
    Elf64_Addr  p_vaddr;   /* Where this segment will be mapped in memory */
    Elf64_Addr  p_paddr;   /* Physical address (usually ignored) */
    Elf64_Xword p_filesz;  /* How many bytes this segment occupies in the file */
    Elf64_Xword p_memsz;   /* How many bytes this segment occupies in memory */
    Elf64_Xword p_align;   /* Alignment */
} Elf64_Phdr;
```

A `PT_LOAD` entry establishes a linear mapping: the byte at virtual address `p_vaddr` corresponds
to the byte at file offset `p_offset`, and this correspondence holds for every byte in the segment.
The relationship is a simple subtraction:
```
file_offset = vaddr - p_vaddr + p_offset
```

### The Translation Algorithm

To translate a virtual address to a file offset, walk every `PT_LOAD` segment and check whether
the target address falls within that segment's virtual address range:
```
segment_start = p_vaddr
segment_end   = p_vaddr + p_memsz

if vaddr >= segment_start AND vaddr < segment_end:
    file_offset = vaddr - segment_start + p_offset
```

If no `PT_LOAD` segment contains the address, the translation fails. This can legitimately happen
for addresses in `.bss`, whose bytes exist in memory (zeroed by the kernel) but occupy no space in
the file — `p_memsz` exceeds `p_filesz` specifically to describe this situation.

### Why p_memsz and Not p_filesz for the Range Check

The range check uses `p_memsz` rather than `p_filesz` to determine whether a virtual address
belongs to a segment. This is intentional: `p_memsz` describes the full extent of the segment in
the virtual address space, including the `.bss` region at the end that has no file backing. Using
`p_filesz` for the range check would incorrectly reject valid virtual addresses that fall in the
zero-filled tail of a `PT_LOAD` segment.

The translation result must then be separately validated against `p_filesz` before using it as a
file offset — if the translated offset falls beyond `p_filesz`, the address maps to the zero-filled
region and there is nothing on disk to read.

### Concrete Example

Given this `PT_LOAD` segment from the program header table:
```
Type    Offset     VirtAddr           FileSiz    MemSiz
LOAD    0x000000   0x0000000000000000 0x000008f8 0x000008f8
```

And a `DT_STRTAB` virtual address of `0x5a0`:
```
vaddr        = 0x5a0
p_vaddr      = 0x000000
p_offset     = 0x000000

file_offset  = 0x5a0 - 0x0 + 0x0 = 0x5a0
```

The `.dynstr` section at virtual address `0x5a0` is at file offset `0x5a0` in this case because
the first `PT_LOAD` segment maps virtual address `0x0` directly to file offset `0x0`. In general
the two values will differ, which is why the translation step cannot be skipped.

## ELF from different points of view

At run- or debug-time:

```
[ HIGHEST ADDRESSES ]
+---------------------------------------+
| Stack (Grows Downward)                | <-- Environment variables, 
| ↓ ↓ ↓ ↓ ↓ ↓ ↓ ↓ ↓ ↓                   |     Arguments (argc, argv)
+---------------------------------------+
|            ( Memory Gap )             |
+---------------------------------------+
| Shared Libraries (.so)                | <-- libc.so, libm.so, etc.
| (Mapped via PT_LOAD in the .so files) |     mapped by the Dynamic Loader
+---------------------------------------+
|            ( Memory Gap )             |
+---------------------------------------+
| ↑ ↑ ↑ ↑ ↑ ↑ ↑ ↑ ↑ ↑                   |
| Heap (Grows Upward via brk/mmap)      | <-- Dynamic memory (malloc)
+---------------------------------------+
| .bss Section                          | <-- Uninitialized Globals
| (Part of Read/Write PT_LOAD)          |     (Zeroed by Kernel)
+---------------------------------------+
| .data Section                         | <-- Initialized Globals
| (Part of Read/Write PT_LOAD)          |
+---------------------------------------+
| .rodata Section                       | <-- String literals, Constants
| (Part of Read-Only PT_LOAD)           |
+---------------------------------------+
| .text Section                         | <-- Machine Code / Instructions
| (Part of Read/Execute PT_LOAD)        |
+---------------------------------------+
| ELF Header & Program Header Table     | <-- Usually mapped into the first 
| (Mapped for the program to see itself)|     PT_LOAD segment.
+---------------------------------------+
[ LOWEST ADDRESSES (0x00000000...) ]
```

What a compiler and linker constructs in separate steps and how an ELF file will exist on disk:

```
[ START OF FILE (Offset 0x00) ]
+---------------------------------------+
|              ELF Header               |  ---[ Tells you where the tables are ]
+---------------------------------------+         |
|      Program Header Table (Phdr)      | <-------+ (Address: e_phoff)
|  [Entry 0: PT_PHDR  ] ----------------|--+
|  [Entry 1: PT_INTERP] ----------------|--|--+    (These are just small
|  [Entry 2: PT_LOAD  ] ----------------|--|--|--+  metadata structs,
|  [Entry 3: PT_LOAD  ] ----------------|--|--|--|--+ NOT the data itself)
+---------------------------------------+  |  |  |  |
| .interp Section (Segment 1 Data)      | <+--+  |  |
+---------------------------------------+     |  |  |
| .note.ABI-tag / .note.gnu.build-id    |     |  |  |
+---------------------------------------+     |  |  |
| .hash / .dynsym / .dynstr             |     |  |  |
+---------------------------------------+     |  |  |
| .rela.dyn / .rela.plt                 |     |  |  |
+---------------------------------------+     |  |  |
| .plt / .text (Machine Code)           | <---+--+  | [ THIS ENTIRE REGION   ]
| (This is "Segment 2" payload)         |     |     | [ IS SEGMENT 2 (LOAD)  ]
+---------------------------------------+     |     |
| .rodata (Constants)                   | <---+-----+
+---------------------------------------+           |
| .data (Initialized Globals)           | <---------+ [ THIS ENTIRE REGION   ]
| (This is "Segment 3" payload)         |             [ IS SEGMENT 3 (LOAD)  ]
+---------------------------------------+
|       ( Padding / Alignment )         |
+---------------------------------------+
| .symtab / .strtab (Static Symbols)    | --+
+---------------------------------------+   |
| .debug_info (DWARF Debugging)         |   |--- [ These areas are NOT ]
+---------------------------------------+   |    [ part of any Segment ]
|      Section Header Table (Shdr)      | <-------+ (Address: e_shoff)
|  [Entry 0, Entry 1, ...]              |
+---------------------------------------+
| .shstrtab (Section Names)             |
+---------------------------------------+
[ END OF FILE ]
```

### Holistic POV

| Item / Data | Section Header | Program Header | Purpose at Compile/Link Time | Purpose at Runtime |
| :--- | :--- | :--- | :--- | :--- |
| **Machine Code** | `.text` | `PT_LOAD` (RX) | Collected from `.o` files and merged. | Executed by the CPU. |
| **Jump Tables** | `.plt` | `PT_LOAD` (RX) | Created as "stubs" for external calls. | Bridges the call to the Loader. |
| **Address Tables** | `.got` | `PT_LOAD` (RW) | Reserved as space for future addresses. | Holds the actual RAM addresses. |
| **Relocation Info** | `.rela.plt` | `PT_LOAD` (R) | Generated to track "unresolved" symbols. | The "To-Do" list for the Loader. |
| **Interpreters** | `.interp` | `PT_INTERP` | Path to the loader is hardcoded here. | Tells Kernel which program to run for dynamic linking. |
| **Global Vars** | `.data` | `PT_LOAD` (RW) | Initial values are packed together. | Read/Written by the program. |
| **Dynamic Symbols** | `.dynsym` | `PT_LOAD` (R) | Minimal list of "exports" is curated. | Used to look up library functions. |
| **Static Symbols** | `.symtab` | *None* | Used to resolve internal static calls. | None (Ignored by Kernel/Loader). |
| **Symbol Names** | `.strtab` | *None* | Maps strings to the .symtab entries. | None (Used only by debuggers). |
| **Debug Data** | `.debug_*` | *None* | Source code line numbers are mapped. | None (Used only by gdb). |

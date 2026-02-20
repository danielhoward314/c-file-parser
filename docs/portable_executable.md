# Portable Executable (PE) Format

This format's parser emulates the behavior of the [dumpbin](https://learn.microsoft.com/en-us/cpp/build/reference/dumpbin-reference?view=msvc-170) tool.

## Resources

- [Microsoft documentation](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format)
- [Wikipedia](https://en.wikipedia.org/wiki/Portable_Executable)
- [PE-bear](https://github.com/hasherezade/pe-bear?tab=readme-ov-file) Linux and Windows GUI tool useful for validating parser output

## PE overview

Quoting Wikipedia:

> Portable Executable (PE) is a file format for native executable code on 32-bit and 64-bit Windows operating systems, as well as in UEFI environments. It is used for native executables (`.exe`, `.com`), dynamic link libraries (`.dll`, `.ocx`), system drivers (`.sys`, `.drv`) and many other types of files. The PE format supports storing the data required to load and start an operating system process – including references to dynamic link libraries, tables for importing and exporting application programming interface (API) functions, resource management data and thread-local storage (TLS) information. According to the Unified Extensible Firmware Interface (UEFI) specification, the PE format is also the accepted standard for executables in EFI environments

### DOS Header

The DOS Header begins with the magic `MZ`. The `ImageDOSHeader` struct shows the rest of this header's layout. The member `e_lfanew` is a logical file address, or an offset from the start of the file, to the start of PE Header.

### MS DOS Stub

Following the DOS header is the MS DOS stub, which includes a program that can be run on MS DOS 2.0. The default stub program prints out a warning that the program cannot be run in DOS mode.

### Rich Header

This is an undocumented header. Quoting [this Kaspersky writeup](https://securelist.com/the-devils-in-the-rich-header/84348/):

> The Rich header is an undocumented structure that appears in most of the PE files generated with the ‘LINK.EXE’ tool by Microsoft. Effectively, any binary built using the standard Microsoft Visual Studio toolset contains this header. There is no official documentation describing this structure, but there is enough public information that can be found on the internet, and there is also the LINK.EXE itself that can be reverse engineered. So, what is a Rich header? A Rich header is a structure that is written right after the MZ DOS header. It consists of pairs of 4-byte integers. It starts with the magic value, ‘DanS’ and ends with a ‘Rich’ followed by a checksum. And it is also encrypted using a simple XOR operation using the checksum as the key. The data between the magic values encodes the ‘bill of materials’ that were collected by the linker to produce the binary. The first value of each record is a tool identifier: the unique number of the tool (‘C++ compiler’, ‘C compiler’, ‘resource compiler’, ‘MASM’, etc.), a Visual Studio specific, and the lowest 16 bits of the build number of the tool. The second value is a little-endian integer that is a number of items that were produced by the tool. For example, if the application consists of three source C++ files, there will be a record with a tool id corresponding to the C++ compiler, and the item count will be exactly ‘3’.

Given this description, the memory layout looks like the following:

```
00  DanS         44 61 6E 53
04  00 00 00 00     padding
08  00 00 00 00
0C  00 00 00 00
10  prod_id=0103 build=30729 count=5     → e.g. 03 01 79 78 05 00 00 00   (little-endian)
18  next entry ...
... variable number of xor encrypted entries
??  Rich         52 69 63 68
??  xor_key      DD CC BB AA
```
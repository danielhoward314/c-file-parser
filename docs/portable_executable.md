# Portable Executable (PE) Format

This format's parser emulates the behavior of the [dumpbin](https://learn.microsoft.com/en-us/cpp/build/reference/dumpbin-reference?view=msvc-170) tool.

## Resources

- [Microsoft documentation](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format)
- [Wikipedia](https://en.wikipedia.org/wiki/Portable_Executable)

## PE overview

Quoting Wikipedia:

> Portable Executable (PE) is a file format for native executable code on 32-bit and 64-bit Windows operating systems, as well as in UEFI environments. It is used for native executables (`.exe`, `.com`), dynamic link libraries (`.dll`, `.ocx`), system drivers (`.sys`, `.drv`) and many other types of files. The PE format supports storing the data required to load and start an operating system process – including references to dynamic link libraries, tables for importing and exporting application programming interface (API) functions, resource management data and thread-local storage (TLS) information. According to the Unified Extensible Firmware Interface (UEFI) specification, the PE format is also the accepted standard for executables in EFI environments


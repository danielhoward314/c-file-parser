#include "platform/platform.h"

/* Core */
#include "core/binary/endian.c"
#include "core/binary/reader.c"

/* Platform */
#if PLATFORM_UNIX
  #include "platform/unix/fs_unix.c"
#elif PLATFORM_WINDOWS
  #include "platform/windows/fs_windows.c"
#endif

/* Output */
#include "output/stdout.c"

/* Formats */
#include "format/elf/elf64_format.c"
#include "format/elf/elf64_parse.c"
#include "format/pe/pe_format.c"
#include "format/pe/pe_parse.c"

/* Registry of Formats */
#include "format/registry.c"

/* Main */
#include "main.c"

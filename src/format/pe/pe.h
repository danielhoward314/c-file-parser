#ifndef PE_H
#define PE_H

#include <stddef.h>
#include <stdint.h>
#include "core/binary/reader.h"
#include "output/output.h"

#define PE_LABEL_WIDTH 48

#define DOS_HEADER_RES_WORDS_SZ 4
#define DOS_HEADER_RES2_WORDS_SZ 10
#define RICH_HDR_MAGIC 0x68636952
#define DANS_HDR_MAGIC 0x536E6144
#define RICH_HEADER_START_PADDING_SZ 3
#define PE_RH_PROD_ID(i)			((i) >> 16)
#define PE_RH_PROD_BUILD(i)			((i) & 0xffff)

#define RICH_PRODID_XLIST(X) \
    X(0x0000, UNKNOWN) \
    X(0x0001, IMPORT0) \
    X(0x0002, LINKER510) \
    X(0x0003, CVTOMF510) \
    X(0x0004, LINKER600) \
    X(0x0005, CVTOMF600) \
    X(0x0006, CVTRES500) \
    X(0x0007, UTC11_BASIC) \
    X(0x0008, UTC11_C) \
    X(0x0009, UTC12_BASIC) \
    X(0x000a, UTC12_C) \
    X(0x000b, UTC12_CPP) \
    X(0x000c, ALIASOBJ60) \
    X(0x000d, VISUALBASIC60) \
    X(0x000e, MASM613) \
    X(0x000f, MASM710) \
    X(0x0010, LINKER511) \
    X(0x0011, CVTOMF511) \
    X(0x0012, MASM614) \
    X(0x0013, LINKER512) \
    X(0x0014, CVTOMF512) \
    X(0x0015, UTC12_C_STD) \
    X(0x0016, UTC12_CPP_STD) \
    X(0x0017, UTC12_C_BOOK) \
    X(0x0018, UTC12_CPP_BOOK) \
    X(0x0019, IMPLIB700) \
    X(0x001a, CVTOMF700) \
    X(0x001b, UTC13_BASIC) \
    X(0x001c, UTC13_C) \
    X(0x001d, UTC13_CPP) \
    X(0x001e, LINKER610) \
    X(0x001f, CVTOMF610) \
    X(0x0020, LINKER601) \
    X(0x0021, CVTOMF601) \
    X(0x0022, UTC12_1_BASIC) \
    X(0x0023, UTC12_1_C) \
    X(0x0024, UTC12_1_CPP) \
    X(0x0025, LINKER620) \
    X(0x0026, CVTOMF620) \
    X(0x0027, ALIASOBJ70) \
    X(0x0028, LINKER621) \
    X(0x0029, CVTOMF621) \
    X(0x002a, MASM615) \
    X(0x002b, UTC13_LTCG_C) \
    X(0x002c, UTC13_LTCG_CPP) \
    X(0x002d, MASM620) \
    X(0x002e, ILASM100) \
    X(0x002f, UTC12_2_BASIC) \
    X(0x0030, UTC12_2_C) \
    X(0x0031, UTC12_2_CPP) \
    X(0x0032, UTC12_2_C_STD) \
    X(0x0033, UTC12_2_CPP_STD) \
    X(0x0034, UTC12_2_C_BOOK) \
    X(0x0035, UTC12_2_CPP_BOOK) \
    X(0x0036, IMPLIB622) \
    X(0x0037, CVTOMF622) \
    X(0x0038, CVTRES501) \
    X(0x0039, UTC13_C_STD) \
    X(0x003a, UTC13_CPP_STD) \
    X(0x003b, CVTPGD1300) \
    X(0x003c, LINKER622) \
    X(0x003d, LINKER700) \
    X(0x003e, EXPORT622) \
    X(0x003f, EXPORT700) \
    X(0x0040, MASM700) \
    X(0x0041, UTC13_POGO_I_C) \
    X(0x0042, UTC13_POGO_I_CPP) \
    X(0x0043, UTC13_POGO_O_C) \
    X(0x0044, UTC13_POGO_O_CPP) \
    X(0x0045, CVTRES700) \
    X(0x0046, CVTRES710P) \
    X(0x0047, LINKER710P) \
    X(0x0048, CVTOMF710P) \
    X(0x0049, EXPORT710P) \
    X(0x004a, IMPLIB710P) \
    X(0x004b, MASM710P) \
    X(0x004c, UTC1310P_C) \
    X(0x004d, UTC1310P_CPP) \
    X(0x004e, UTC1310P_C_STD) \
    X(0x004f, UTC1310P_CPP_STD) \
    X(0x0050, UTC1310P_LTCG_C) \
    X(0x0051, UTC1310P_LTCG_CPP) \
    X(0x0052, UTC1310P_POGO_I_C) \
    X(0x0053, UTC1310P_POGO_I_CPP) \
    X(0x0054, UTC1310P_POGO_O_C) \
    X(0x0055, UTC1310P_POGO_O_CPP) \
    X(0x0056, LINKER624) \
    X(0x0057, CVTOMF624) \
    X(0x0058, EXPORT624) \
    X(0x0059, IMPLIB624) \
    X(0x005a, LINKER710) \
    X(0x005b, CVTOMF710) \
    X(0x005c, EXPORT710) \
    X(0x005d, IMPLIB710) \
    X(0x005e, CVTRES710) \
    X(0x005f, UTC1310_C) \
    X(0x0060, UTC1310_CPP) \
    X(0x0061, UTC1310_C_STD) \
    X(0x0062, UTC1310_CPP_STD) \
    X(0x0063, UTC1310_LTCG_C) \
    X(0x0064, UTC1310_LTCG_CPP) \
    X(0x0065, UTC1310_POGO_I_C) \
    X(0x0066, UTC1310_POGO_I_CPP) \
    X(0x0067, UTC1310_POGO_O_C) \
    X(0x0068, UTC1310_POGO_O_CPP) \
    X(0x0069, ALIASOBJ710) \
    X(0x006a, ALIASOBJ710P) \
    X(0x006b, CVTPGD1310) \
    X(0x006c, CVTPGD1310P) \
    X(0x006d, UTC1400_C) \
    X(0x006e, UTC1400_CPP) \
    X(0x006f, UTC1400_C_STD) \
    X(0x0070, UTC1400_CPP_STD) \
    X(0x0071, UTC1400_LTCG_C) \
    X(0x0072, UTC1400_LTCG_CPP) \
    X(0x0073, UTC1400_POGO_I_C) \
    X(0x0074, UTC1400_POGO_I_CPP) \
    X(0x0075, UTC1400_POGO_O_C) \
    X(0x0076, UTC1400_POGO_O_CPP) \
    X(0x0077, CVTPGD1400) \
    X(0x0078, LINKER800) \
    X(0x0079, CVTOMF800) \
    X(0x007a, EXPORT800) \
    X(0x007b, IMPLIB800) \
    X(0x007c, CVTRES800) \
    X(0x007d, MASM800) \
    X(0x007e, ALIASOBJ800) \
    X(0x007f, PHOENIX_PRERELEASE) \
    X(0x0080, UTC1400_CVTCIL_C) \
    X(0x0081, UTC1400_CVTCIL_CPP) \
    X(0x0082, UTC1400_LTCG_MSIL) \
    X(0x0083, UTC1500_C) \
    X(0x0084, UTC1500_CPP) \
    X(0x0085, UTC1500_C_STD) \
    X(0x0086, UTC1500_CPP_STD) \
    X(0x0087, UTC1500_CVTCIL_C) \
    X(0x0088, UTC1500_CVTCIL_CPP) \
    X(0x0089, UTC1500_LTCG_C) \
    X(0x008a, UTC1500_LTCG_CPP) \
    X(0x008b, UTC1500_LTCG_MSIL) \
    X(0x008c, UTC1500_POGO_I_C) \
    X(0x008d, UTC1500_POGO_I_CPP) \
    X(0x008e, UTC1500_POGO_O_C) \
    X(0x008f, UTC1500_POGO_O_CPP) \
    X(0x0090, CVTPGD1500) \
    X(0x0091, LINKER900) \
    X(0x0092, EXPORT900) \
    X(0x0093, IMPLIB900) \
    X(0x0094, CVTRES900) \
    X(0x0095, MASM900) \
    X(0x0096, ALIASOBJ900) \
    X(0x0097, RESOURCE) \
    X(0x0098, ALIASOBJ1000) \
    X(0x0099, CVTPGD1600) \
    X(0x009a, CVTRES1000) \
    X(0x009b, EXPORT1000) \
    X(0x009c, IMPLIB1000) \
    X(0x009d, LINKER1000) \
    X(0x009e, MASM1000) \
    X(0x009f, PHX1600_C) \
    X(0x00a0, PHX1600_CPP) \
    X(0x00a1, PHX1600_CVTCIL_C) \
    X(0x00a2, PHX1600_CVTCIL_CPP) \
    X(0x00a3, PHX1600_LTCG_C) \
    X(0x00a4, PHX1600_LTCG_CPP) \
    X(0x00a5, PHX1600_LTCG_MSIL) \
    X(0x00a6, PHX1600_POGO_I_C) \
    X(0x00a7, PHX1600_POGO_I_CPP) \
    X(0x00a8, PHX1600_POGO_O_C) \
    X(0x00a9, PHX1600_POGO_O_CPP) \
    X(0x00aa, UTC1600_C) \
    X(0x00ab, UTC1600_CPP) \
    X(0x00ac, UTC1600_CVTCIL_C) \
    X(0x00ad, UTC1600_CVTCIL_CPP) \
    X(0x00ae, UTC1600_LTCG_C) \
    X(0x00af, UTC1600_LTCG_CPP) \
    X(0x00b0, UTC1600_LTCG_MSIL) \
    X(0x00b1, UTC1600_POGO_I_C) \
    X(0x00b2, UTC1600_POGO_I_CPP) \
    X(0x00b3, UTC1600_POGO_O_C) \
    X(0x00b4, UTC1600_POGO_O_CPP) \
    X(0x00b5, ALIASOBJ1010) \
    X(0x00b6, CVTPGD1610) \
    X(0x00b7, CVTRES1010) \
    X(0x00b8, EXPORT1010) \
    X(0x00b9, IMPLIB1010) \
    X(0x00ba, LINKER1010) \
    X(0x00bb, MASM1010) \
    X(0x00bc, UTC1610_C) \
    X(0x00bd, UTC1610_CPP) \
    X(0x00be, UTC1610_CVTCIL_C) \
    X(0x00bf, UTC1610_CVTCIL_CPP) \
    X(0x00c0, UTC1610_LTCG_C) \
    X(0x00c1, UTC1610_LTCG_CPP) \
    X(0x00c2, UTC1610_LTCG_MSIL) \
    X(0x00c3, UTC1610_POGO_I_C) \
    X(0x00c4, UTC1610_POGO_I_CPP) \
    X(0x00c5, UTC1610_POGO_O_C) \
    X(0x00c6, UTC1610_POGO_O_CPP) \
    X(0x00c7, ALIASOBJ1100) \
    X(0x00c8, CVTPGD1700) \
    X(0x00c9, CVTRES1100) \
    X(0x00ca, EXPORT1100) \
    X(0x00cb, IMPLIB1100) \
    X(0x00cc, LINKER1100) \
    X(0x00cd, MASM1100) \
    X(0x00ce, UTC1700_C) \
    X(0x00cf, UTC1700_CPP) \
    X(0x00d0, UTC1700_CVTCIL_C) \
    X(0x00d1, UTC1700_CVTCIL_CPP) \
    X(0x00d2, UTC1700_LTCG_C) \
    X(0x00d3, UTC1700_LTCG_CPP) \
    X(0x00d4, UTC1700_LTCG_MSIL) \
    X(0x00d5, UTC1700_POGO_I_C) \
    X(0x00d6, UTC1700_POGO_I_CPP) \
    X(0x00d7, UTC1700_POGO_O_C) \
    X(0x00d8, UTC1700_POGO_O_CPP) \
    X(0x00d9, ALIASOBJ1200) \
    X(0x00da, CVTPGD1800) \
    X(0x00db, CVTRES1200) \
    X(0x00dc, EXPORT1200) \
    X(0x00dd, IMPLIB1200) \
    X(0x00de, LINKER1200) \
    X(0x00df, MASM1200) \
    X(0x00e0, UTC1800_C) \
    X(0x00e1, UTC1800_CPP) \
    X(0x00e2, UTC1800_CVTCIL_C) \
    X(0x00e3, UTC1800_CVTCIL_CPP) \
    X(0x00e4, UTC1800_LTCG_C) \
    X(0x00e5, UTC1800_LTCG_CPP) \
    X(0x00e6, UTC1800_LTCG_MSIL) \
    X(0x00e7, UTC1800_POGO_I_C) \
    X(0x00e8, UTC1800_POGO_I_CPP) \
    X(0x00e9, UTC1800_POGO_O_C) \
    X(0x00ea, UTC1800_POGO_O_CPP) \
    X(0x00eb, ALIASOBJ1210) \
    X(0x00ec, CVTPGD1810) \
    X(0x00ed, CVTRES1210) \
    X(0x00ee, EXPORT1210) \
    X(0x00ef, IMPLIB1210) \
    X(0x00f0, LINKER1210) \
    X(0x00f1, MASM1210) \
    X(0x00f2, UTC1810_C) \
    X(0x00f3, UTC1810_CPP) \
    X(0x00f4, UTC1810_CVTCIL_C) \
    X(0x00f5, UTC1810_CVTCIL_CPP) \
    X(0x00f6, UTC1810_LTCG_C) \
    X(0x00f7, UTC1810_LTCG_CPP) \
    X(0x00f8, UTC1810_LTCG_MSIL) \
    X(0x00f9, UTC1810_POGO_I_C) \
    X(0x00fa, UTC1810_POGO_I_CPP) \
    X(0x00fb, UTC1810_POGO_O_C) \
    X(0x00fc, UTC1810_POGO_O_CPP) \
    X(0x00fd, ALIASOBJ1400) \
    X(0x00fe, CVTPGD1900) \
    X(0x00ff, CVTRES1400) \
    X(0x0100, EXPORT1400) \
    X(0x0101, IMPLIB1400) \
    X(0x0102, LINKER1400) \
    X(0x0103, MASM1400) \
    X(0x0104, UTC1900_C) \
    X(0x0105, UTC1900_CPP) \
    X(0x0106, UTC1900_CVTCIL_C) \
    X(0x0107, UTC1900_CVTCIL_CPP) \
    X(0x0108, UTC1900_LTCG_C) \
    X(0x0109, UTC1900_LTCG_CPP) \
    X(0x010a, UTC1900_LTCG_MSIL) \
    X(0x010b, UTC1900_POGO_I_C) \
    X(0x010c, UTC1900_POGO_I_CPP) \
    X(0x010d, UTC1900_POGO_O_C) \
    X(0x010e, UTC1900_POGO_O_CPP)

#define PRODID_DEFINE(hex, name)    PRODID_ ## name = (hex),
enum {
    RICH_PRODID_XLIST(PRODID_DEFINE)
};
#undef PRODID_DEFINE

static inline const char *ProdIdToName(uint16_t prod_id) {
    switch (prod_id) {
#define PRODID_CASE(hex, name)  \
        case PRODID_ ## name: return "prodid" #name;

    RICH_PRODID_XLIST(PRODID_CASE)
#undef PRODID_CASE

        default: return "<unknown>";
    }
}

static inline const char *ProdIdToFullString(uint16_t prod_id) {
    switch (prod_id) {
#define PRODID_FULL(hex, name)  \
        case PRODID_ ## name: return "0x" #hex " - prodid" #name;

    RICH_PRODID_XLIST(PRODID_FULL)
#undef PRODID_FULL

        default: return "<unknown>";
    }
}

#define PRODID_VS_VERSION(p, name_out, ver_out) do { \
    /* Visual Studio 2017 — note: PE-bear uses 14.01+, but prodids overlap with VS2015 */ \
    if ((p) >= 0x0106 && (p) <= 0x010a) { \
        (name_out) = "Visual Studio 2017"; \
        (ver_out)  = "14.01+"; \
    } \
    /* Visual Studio 2015 */ \
    else if ((p) >= 0x00fd && (p) < 0x0106) { \
        (name_out) = "Visual Studio 2015"; \
        (ver_out)  = "14.00"; \
    } \
    /* Visual Studio 2013 Update 2–5 */ \
    else if ((p) >= 0x00eb && (p) < 0x00fd) { \
        (name_out) = "Visual Studio 2013"; \
        (ver_out)  = "12.10"; \
    } \
    /* Visual Studio 2013 RTM–Update 1 */ \
    else if ((p) >= 0x00d9 && (p) < 0x00eb) { \
        (name_out) = "Visual Studio 2013"; \
        (ver_out)  = "12.00"; \
    } \
    /* Visual Studio 2012 */ \
    else if ((p) >= 0x00c7 && (p) < 0x00d9) { \
        (name_out) = "Visual Studio 2012"; \
        (ver_out)  = "11.00"; \
    } \
    /* Visual Studio 2010 SP1 */ \
    else if ((p) >= 0x00b5 && (p) < 0x00c7) { \
        (name_out) = "Visual Studio 2010"; \
        (ver_out)  = "10.10"; \
    } \
    /* Visual Studio 2010 RTM (incl. Phoenix) */ \
    else if ((p) >= 0x0098 && (p) < 0x00b5) { \
        (name_out) = "Visual Studio 2010"; \
        (ver_out)  = "10.00"; \
    } \
    /* Visual Studio 2008 */ \
    else if ((p) >= 0x0083 && (p) < 0x0098) { \
        (name_out) = "Visual Studio 2008"; \
        (ver_out)  = "09.00"; \
    } \
    /* Visual Studio 2005 */ \
    else if ((p) >= 0x006d && (p) < 0x0083) { \
        (name_out) = "Visual Studio 2005"; \
        (ver_out)  = "08.00"; \
    } \
    /* Visual Studio .NET 2003 */ \
    else if ((p) >= 0x005a && (p) < 0x006d) { \
        (name_out) = "Visual Studio .NET 2003"; \
        (ver_out)  = "07.10"; \
    } \
    /* Visual Studio .NET 2002 (and early 2003 tools) */ \
    else if ((p) >= 0x0019 && (p) <= 0x0045) { \
        (name_out) = "Visual Studio .NET 2002"; \
        (ver_out)  = "07.00"; \
    } \
    /* Visual C++ 6.0 — specific prodids listed in PE-bear */ \
    else if ((p) == 0x000a || (p) == 0x000b || (p) == 0x000d || \
             (p) == 0x0015 || (p) == 0x0016) { \
        (name_out) = "Visual Studio 6.0"; \
        (ver_out)  = "06.00"; \
    } \
    /* Visual Studio 97 / VC++ 5.0 era */ \
    else if ((p) == 0x0002 || (p) == 0x0006 || (p) == 0x000c || (p) == 0x000e) { \
        (name_out) = "Visual Studio 97"; \
        (ver_out)  = "05.00"; \
    } \
    /* Imported symbols / pseudo-entry */ \
    else if ((p) == 0x0001) { \
        (name_out) = "Imported symbols (pseudo-entry)"; \
        (ver_out)  = "n/a"; \
    } \
    /* Fallback */ \
    else { \
        (name_out) = "<unknown>"; \
        (ver_out)  = "???"; \
    } \
} while (0)

#define PE_HDR_MACHINE_TYPES \
    X(IMAGE_FILE_MACHINE_UNKNOWN, 0x0, "The content of this field is assumed to be applicable to any machine type") \
    X(IMAGE_FILE_MACHINE_ALPHA, 0x184, "Alpha AXP, 32-bit address space") \
    X(IMAGE_FILE_MACHINE_ALPHA64, 0x284, "Alpha 64, 64-bit address space") \
    X(IMAGE_FILE_MACHINE_AM33, 0x1d3, "Matsushita AM33") \
    X(IMAGE_FILE_MACHINE_AMD64, 0x8664, "x64") \
    X(IMAGE_FILE_MACHINE_ARM, 0x1c0, "ARM little endian") \
    X(IMAGE_FILE_MACHINE_ARM64, 0xaa64, "ARM64 little endian") \
    X(IMAGE_FILE_MACHINE_ARM64EC, 0xA641, "ABI that enables interoperability between native ARM64 and emulated x64 code.") \
    X(IMAGE_FILE_MACHINE_ARM64X, 0xA64E, "Binary format that allows both native ARM64 and ARM64EC code to coexist in the same file.") \
    X(IMAGE_FILE_MACHINE_ARMNT, 0x1c4, "ARM Thumb-2 little endian") \
    X(IMAGE_FILE_MACHINE_EBC, 0xebc, "EFI byte code") \
    X(IMAGE_FILE_MACHINE_I386, 0x14c, "Intel 386 or later processors and compatible processors") \
    X(IMAGE_FILE_MACHINE_IA64, 0x200, "Intel Itanium processor family") \
    X(IMAGE_FILE_MACHINE_LOONGARCH32, 0x6232, "LoongArch 32-bit processor family") \
    X(IMAGE_FILE_MACHINE_LOONGARCH64, 0x6264, "LoongArch 64-bit processor family") \
    X(IMAGE_FILE_MACHINE_M32R, 0x9041, "Mitsubishi M32R little endian") \
    X(IMAGE_FILE_MACHINE_MIPS16, 0x266, "MIPS16") \
    X(IMAGE_FILE_MACHINE_MIPSFPU, 0x366, "MIPS with FPU") \
    X(IMAGE_FILE_MACHINE_MIPSFPU16, 0x466, "MIPS16 with FPU") \
    X(IMAGE_FILE_MACHINE_POWERPC, 0x1f0, "Power PC little endian") \
    X(IMAGE_FILE_MACHINE_POWERPCFP, 0x1f1, "Power PC with floating point support") \
    X(IMAGE_FILE_MACHINE_R3000BE, 0x160, "MIPS I compatible 32-bit big endian") \
    X(IMAGE_FILE_MACHINE_R3000, 0x162, "MIPS I compatible 32-bit little endian") \
    X(IMAGE_FILE_MACHINE_R4000, 0x166, "MIPS III compatible 64-bit little endian") \
    X(IMAGE_FILE_MACHINE_R10000, 0x168, "MIPS IV compatible 64-bit little endian") \
    X(IMAGE_FILE_MACHINE_RISCV32, 0x5032, "RISC-V 32-bit address space") \
    X(IMAGE_FILE_MACHINE_RISCV64, 0x5064, "RISC-V 64-bit address space") \
    X(IMAGE_FILE_MACHINE_RISCV128, 0x5128, "RISC-V 128-bit address space") \
    X(IMAGE_FILE_MACHINE_SH3, 0x1a2, "Hitachi SH3") \
    X(IMAGE_FILE_MACHINE_SH3DSP, 0x1a3, "Hitachi SH3 DSP") \
    X(IMAGE_FILE_MACHINE_SH4, 0x1a6, "Hitachi SH4") \
    X(IMAGE_FILE_MACHINE_SH5, 0x1a8, "Hitachi SH5") \
    X(IMAGE_FILE_MACHINE_THUMB, 0x1c2, "Thumb") \
    X(IMAGE_FILE_MACHINE_WCEMIPSV2, 0x169, "MIPS little-endian WCE v2")

enum {
#define X(kind, val, str) kind = val,
    PE_HDR_MACHINE_TYPES
#undef X
};

#define WINDOWS_LOADER_SECTION_NUM_LIMIT 96

#define IMAGE_FILE_CHARACTERISTICS \
    X(IMAGE_FILE_RELOCS_STRIPPED, 0x0001, "Relocation information was stripped from the file. The file must be loaded at its preferred base address. If the base address is not available, the loader reports an error.") \
    X(IMAGE_FILE_EXECUTABLE_IMAGE, 0x0002, "The file is executable (there are no unresolved external references).") \
    X(IMAGE_FILE_LINE_NUMS_STRIPPED, 0x0004, "COFF line numbers were stripped from the file.") \
    X(IMAGE_FILE_LOCAL_SYMS_STRIPPED, 0x0008, "COFF symbol table entries were stripped from file.") \
    X(IMAGE_FILE_AGGRESIVE_WS_TRIM, 0x0010, "Aggressively trim the working set. This value is obsolete.") \
    X(IMAGE_FILE_LARGE_ADDRESS_AWARE, 0x0020, "The application can handle addresses larger than 2 GB.") \
    X(IMAGE_FILE_BYTES_REVERSED_LO, 0x0080, "The bytes of the word are reversed. This flag is obsolete.") \
    X(IMAGE_FILE_32BIT_MACHINE, 0x0100, "The computer supports 32-bit words.") \
    X(IMAGE_FILE_DEBUG_STRIPPED, 0x0200, "Debugging information was removed and stored separately in another file.") \
    X(IMAGE_FILE_REMOVABLE_RUN_FROM_SWAP, 0x0400, "If the image is on removable media, copy it to and run it from the swap file.") \
    X(IMAGE_FILE_NET_RUN_FROM_SWAP, 0x0800, "If the image is on the network, copy it to and run it from the swap file.") \
    X(IMAGE_FILE_SYSTEM, 0x1000, "The image is a system file.") \
    X(IMAGE_FILE_DLL, 0x2000, "The image is a DLL file. While it is an executable file, it cannot be run directly.") \
    X(IMAGE_FILE_UP_SYSTEM_ONLY, 0x4000, "The file should be run only on a uniprocessor computer.") \
    X(IMAGE_FILE_BYTES_REVERSED_HI, 0x8000, "The bytes of the word are reversed. This flag is obsolete.")

enum {
#define X(kind, val, str) kind = val,
    IMAGE_FILE_CHARACTERISTICS
#undef X
};

#define SUBSYSTEMS \
    X(IMAGE_SUBSYSTEM_UNKNOWN, 0, "Unknown subsystem") \
    X(IMAGE_SUBSYSTEM_NATIVE, 1, "No subsystem required (device drivers and native system processes)") \
    X(IMAGE_SUBSYSTEM_WINDOWS_GUI, 2, "Windows graphical user interface (GUI) subsystem") \
    X(IMAGE_SUBSYSTEM_WINDOWS_CUI, 3, "Windows character-mode user interface (CUI) subsystem") \
    X(IMAGE_SUBSYSTEM_OS2_CUI, 5, "OS/2 CUI subsystem") \
    X(IMAGE_SUBSYSTEM_POSIX_CUI, 7, "POSIX CUI subsystem") \
    X(IMAGE_SUBSYSTEM_WINDOWS_CE_GUI, 9, "Windows CE system") \
    X(IMAGE_SUBSYSTEM_EFI_APPLICATION, 10, "Extensible Firmware Interface (EFI) application") \
    X(IMAGE_SUBSYSTEM_EFI_BOOT_SERVICE_DRIVER, 11, "EFI driver with boot services") \
    X(IMAGE_SUBSYSTEM_EFI_RUNTIME_DRIVER, 12, "EFI driver with run-time services") \
    X(IMAGE_SUBSYSTEM_EFI_ROM, 13, "EFI ROM image") \
    X(IMAGE_SUBSYSTEM_XBOX, 14, "Xbox system") \
    X(IMAGE_SUBSYSTEM_WINDOWS_BOOT_APPLICATION, 16, "Boot application")

enum {
#define X(kind, val, str) kind = val,
    SUBSYSTEMS
#undef X
};

#define DLL_CHARACTERISTICS \
    X(IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA,       0x0020, "Image can handle high-entropy 64-bit virtual address space (ASLR enhanced)") \
    X(IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE,          0x0040, "DLL can be relocated at load time (ASLR supported)") \
    X(IMAGE_DLLCHARACTERISTICS_FORCE_INTEGRITY,       0x0080, "Code Integrity checks are enforced") \
    X(IMAGE_DLLCHARACTERISTICS_NX_COMPAT,             0x0100, "Image is NX compatible (DEP / Data Execution Prevention supported)") \
    X(IMAGE_DLLCHARACTERISTICS_NO_ISOLATION,          0x0200, "Isolation aware, but do not isolate the process") \
    X(IMAGE_DLLCHARACTERISTICS_NO_SEH,                0x0400, "Does not use structured exception handling (SEH) — no handler chain") \
    X(IMAGE_DLLCHARACTERISTICS_NO_BIND,               0x0800, "Do not bind the image (skip binding optimization)") \
    X(IMAGE_DLLCHARACTERISTICS_APPCONTAINER,          0x1000, "Image should execute in an AppContainer") \
    X(IMAGE_DLLCHARACTERISTICS_WDM_DRIVER,            0x2000, "Driver uses the WDM model") \
    X(IMAGE_DLLCHARACTERISTICS_GUARD_CF,              0x4000, "Image supports Control Flow Guard (CFG)") \
    X(IMAGE_DLLCHARACTERISTICS_TERMINAL_SERVER_AWARE, 0x8000, "Image is terminal server / Remote Desktop aware")

enum {
#define X(kind, val, str) kind = val,
    DLL_CHARACTERISTICS
#undef X
};

#pragma pack(push, 1)
typedef struct {
    uint16_t e_magic;
    uint16_t e_cblp;
    uint16_t e_cp;
    uint16_t e_crlc;
    uint16_t e_cparhdr;
    uint16_t e_minalloc;
    uint16_t e_maxalloc;
    uint16_t e_ss;
    uint16_t e_sp;
    uint16_t e_csum;
    uint16_t e_ip;
    uint16_t e_cs;
    uint16_t e_lfarlc;
    uint16_t e_ovno;
    uint16_t e_res[DOS_HEADER_RES_WORDS_SZ];
    uint16_t e_oemid;
    uint16_t e_oeminfo;
    uint16_t e_res2[DOS_HEADER_RES2_WORDS_SZ];
    int32_t  e_lfanew;
} ImageDOSHeader;
#pragma pack(pop)

#pragma pack(push, 1)
typedef struct {
    uint16_t prod_id;      // Lower 16 bits: Product/Tool ID (e.g. compiler, linker, MASM, etc.)
    uint16_t build;        // Upper 16 bits of first uint32_t: Build number/version of the tool
    uint32_t count;        // Number of times this tool was used (e.g. number of object files)
} RichProdItem;
#pragma pack(pop)

#pragma pack(push, 1)
typedef struct {
    uint32_t magic;                                     // Always 0x536E6144 ("DanS")
    uint32_t padding[RICH_HEADER_START_PADDING_SZ];     // Always zero (alignment/padding)
    RichProdItem *entries;                              // Flexible array: zero or more tool entries
} RichStartBlock;                                       // or RichHeaderStart, DanSHeader, RichBillOfMaterials
#pragma pack(pop)

#pragma pack(push, 1)
typedef struct {
    uint32_t magic;        // Always 0x68636952 ("Rich")
    uint32_t xor_key;      // Checksum / XOR decryption key for the preceding data
} RichEndMarker;
#pragma pack(pop)

#pragma pack(push, 1)
typedef struct {
    RichStartBlock start;  // DanS + padding + entries[]
    RichEndMarker  end;    // Rich + XOR key
} RichHeader;
#pragma pack(pop)

#pragma pack(push, 1)
typedef struct {
  uint16_t  machine;
  uint16_t  num_sections;
  uint32_t  datetime;
  uint32_t  symbol_table_ptr;
  uint32_t  num_symbols;
  uint16_t  optional_header_sz;
  uint16_t  characteristics;
} ImageFileHeader;
#pragma pack(pop)

#pragma pack(push, 1)
typedef struct {
    uint32_t virtual_addr;
    uint32_t size;
} ImageDataDirectory;
#pragma pack(pop)

#define IMAGE_NUMBEROF_DIRECTORY_ENTRIES 16

#pragma pack(push, 1)
typedef struct {
    uint16_t            magic;
    uint8_t             major_linker_version;
    uint8_t             minor_linker_version;
    uint32_t            code_sz;
    uint32_t            init_data_sz;
    uint32_t            unit_data_sz;
    uint32_t            addr_entrypoint;
    uint32_t            code_base;
    uint64_t            image_base;
    uint32_t            section_alignment;
    uint32_t            file_alignment;
    uint16_t            major_os_version;
    uint16_t            minor_os_version;
    uint16_t            major_image_version;
    uint16_t            minor_image_version;
    uint16_t            major_subsystem_version;
    uint16_t            minor_subsystem_version;
    uint32_t            win32_version_value;
    uint32_t            image_sz;
    uint32_t            headers_sz;
    uint32_t            checksum;
    uint16_t            subsystem;
    uint16_t            dll_characteristics;
    uint64_t            stack_reserve_sz;
    uint64_t            stack_commit_sz;
    uint64_t            heap_reserve_sz;
    uint64_t            heap_commit_sz;
    uint32_t            loader_flags;
    uint32_t            num_rva_and_sizes; /* Field name mirrors Microsoft's winnt.h; it is the number of data directories */
  ImageDataDirectory    data_directory[IMAGE_NUMBEROF_DIRECTORY_ENTRIES];
} ImageOptionalHeader;
#pragma pack(pop)

#pragma pack(push, 1)
typedef struct {
    uint32_t            signature;
    ImageFileHeader     file_header;
    ImageOptionalHeader optional_header;
} PEHeader;
#pragma pack(pop)

typedef struct {
    const uint8_t *data;
    size_t size;
    BinaryReader *br;

    ImageDOSHeader dos_header;
    RichHeader rich_header;
    size_t rh_prod_entries_sz;
    PEHeader pe_header;
} PEContext;

int pe_parse(const uint8_t *data, size_t size, Output *out);

int read_pe(PEContext *ctx, const uint8_t *data, size_t size);

int read_dos_header(PEContext *ctx);

int read_rich_header(PEContext *ctx);

int read_pe_header(PEContext *ctx);

void print_ms_dos_header(PEContext *ctx, Output *out);

void print_rich_header(const PEContext *ctx, Output *out);

void print_pe_header(const PEContext *ctx, Output *out);

const char* get_pe_hdr_machine_type(uint16_t machine_type);

const char* get_image_file_header_timestamp(uint32_t ts);

void print_image_file_characteristics(uint16_t characteristics, Output *out);

const char* get_subsystem_name(uint16_t subsystem);

void print_dll_characteristics(uint16_t dll_characteristics, Output *out);

const char* get_data_directory_name(uint32_t index);

#endif // PE_H
#ifndef ELF_H
#define ELF_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "core/binary/reader.h"
#include "output/output.h"

#define ELF_LABEL_WIDTH 34

#define CHECK_RANGE(off, len, size) \
    ((off) <= (size) && (len) <= (size) - (off))

#define ALIGN(boundary, input) (((input) + ((boundary) - 1)) & ~((boundary) - 1))
#define ALIGN4(n)  ALIGN((uint32_t)4,  n)

#define EI_NIDENT 16 /* size of e_ident array */
#define EI_VERSION 6 /* n-th byte of e_ident with version */
#define EI_PAD    9 /* n-th byte of e_ident where padding starts, goes until EI_NIDENT */

// EI_CLASS
#define ELFCLASSNONE 0
#define ELFCLASS32 1
#define ELFCLASS64 2

// EI_DATA
#define ELFDATANONE 0
#define ELFDATA2LSB 1
#define ELFDATA2MSB 2

// EI_VERSION
#define EV_NONE 0
#define EV_CURRENT 1

// EI_OSABI
#define EI_OSABI	7		/* OS ABI identification */
#define ELFOSABI_NONE		0	/* UNIX System V ABI */
#define ELFOSABI_SYSV		0	/* Alias.  */
#define ELFOSABI_HPUX		1	/* HP-UX */
#define ELFOSABI_NETBSD		2	/* NetBSD.  */
#define ELFOSABI_GNU		3	/* Object uses GNU ELF extensions.  */
#define ELFOSABI_LINUX		ELFOSABI_GNU /* Compatibility alias.  */
#define ELFOSABI_SOLARIS	6	/* Sun Solaris.  */
#define ELFOSABI_AIX		7	/* IBM AIX.  */
#define ELFOSABI_IRIX		8	/* SGI Irix.  */
#define ELFOSABI_FREEBSD	9	/* FreeBSD.  */
#define ELFOSABI_TRU64		10	/* Compaq TRU64 UNIX.  */
#define ELFOSABI_MODESTO	11	/* Novell Modesto.  */
#define ELFOSABI_OPENBSD	12	/* OpenBSD.  */
#define ELFOSABI_ARM_AEABI	64	/* ARM EABI */
#define ELFOSABI_ARM		97	/* ARM */
#define ELFOSABI_STANDALONE	255	/* Standalone (embedded) application */

// e_type
#define ET_NONE		0		/* No file type */
#define ET_REL		1		/* Relocatable file */
#define ET_EXEC		2		/* Executable file */
#define ET_DYN		3		/* Shared object file */
#define ET_CORE		4		/* Core file */

// e_machine
#define ELF_MACHINES \
    X(EM_NONE, 0, "No machine") \
    X(EM_M32, 1, "AT&T WE 32100") \
    X(EM_SPARC, 2, "SUN SPARC") \
    X(EM_386, 3, "Intel 80386") \
    X(EM_68K, 4, "Motorola m68k family") \
    X(EM_88K, 5, "Motorola m88k family") \
    X(EM_IAMCU, 6, "Intel MCU") \
    X(EM_860, 7, "Intel 80860") \
    X(EM_MIPS, 8, "MIPS R3000 big-endian") \
    X(EM_S370, 9, "IBM System/370") \
    X(EM_MIPS_RS3_LE, 10, "MIPS R3000 little-endian") \
    X(EM_PARISC, 15, "HPPA") \
    X(EM_VPP500, 17, "Fujitsu VPP500") \
    X(EM_SPARC32PLUS, 18, "Sun's v8plus") \
    X(EM_960, 19, "Intel 80960") \
    X(EM_PPC, 20, "PowerPC") \
    X(EM_PPC64, 21, "PowerPC 64-bit") \
    X(EM_S390, 22, "IBM S390") \
    X(EM_SPU, 23, "IBM SPU/SPC") \
    X(EM_V800, 36, "NEC V800 series") \
    X(EM_FR20, 37, "Fujitsu FR20") \
    X(EM_RH32, 38, "TRW RH-32") \
    X(EM_RCE, 39, "Motorola RCE") \
    X(EM_ARM, 40, "ARM") \
    X(EM_FAKE_ALPHA, 41, "Digital Alpha") \
    X(EM_SH, 42, "Hitachi SH") \
    X(EM_SPARCV9, 43, "SPARC v9 64-bit") \
    X(EM_TRICORE, 44, "Siemens Tricore") \
    X(EM_ARC, 45, "Argonaut RISC Core") \
    X(EM_H8_300, 46, "Hitachi H8/300") \
    X(EM_H8_300H, 47, "Hitachi H8/300H") \
    X(EM_H8S, 48, "Hitachi H8S") \
    X(EM_H8_500, 49, "Hitachi H8/500") \
    X(EM_IA_64, 50, "Intel Merced") \
    X(EM_MIPS_X, 51, "Stanford MIPS-X") \
    X(EM_COLDFIRE, 52, "Motorola Coldfire") \
    X(EM_68HC12, 53, "Motorola M68HC12") \
    X(EM_MMA, 54, "Fujitsu MMA Multimedia Accelerator") \
    X(EM_PCP, 55, "Siemens PCP") \
    X(EM_NCPU, 56, "Sony nCPU embeeded RISC") \
    X(EM_NDR1, 57, "Denso NDR1 microprocessor") \
    X(EM_STARCORE, 58, "Motorola Start*Core processor") \
    X(EM_ME16, 59, "Toyota ME16 processor") \
    X(EM_ST100, 60, "STMicroelectronic ST100 processor") \
    X(EM_TINYJ, 61, "Advanced Logic Corp. Tinyj emb.fam") \
    X(EM_X86_64, 62, "AMD x86-64 architecture") \
    X(EM_PDSP, 63, "Sony DSP Processor") \
    X(EM_PDP10, 64, "Digital PDP-10") \
    X(EM_PDP11, 65, "Digital PDP-11") \
    X(EM_FX66, 66, "Siemens FX66 microcontroller") \
    X(EM_ST9PLUS, 67, "STMicroelectronics ST9+ 8/16 mc") \
    X(EM_ST7, 68, "STmicroelectronics ST7 8 bit mc") \
    X(EM_68HC16, 69, "Motorola MC68HC16 microcontroller") \
    X(EM_68HC11, 70, "Motorola MC68HC11 microcontroller") \
    X(EM_68HC08, 71, "Motorola MC68HC08 microcontroller") \
    X(EM_68HC05, 72, "Motorola MC68HC05 microcontroller") \
    X(EM_SVX, 73, "Silicon Graphics SVx") \
    X(EM_ST19, 74, "STMicroelectronics ST19 8 bit mc") \
    X(EM_VAX, 75, "Digital VAX") \
    X(EM_CRIS, 76, "Axis Communications 32-bit emb.proc") \
    X(EM_JAVELIN, 77, "Infineon Technologies 32-bit emb.proc") \
    X(EM_FIREPATH, 78, "Element 14 64-bit DSP Processor") \
    X(EM_ZSP, 79, "LSI Logic 16-bit DSP Processor") \
    X(EM_MMIX, 80, "Donald Knuth's educational 64-bit proc") \
    X(EM_HUANY, 81, "Harvard University machine-independent object files") \
    X(EM_PRISM, 82, "SiTera Prism") \
    X(EM_AVR, 83, "Atmel AVR 8-bit microcontroller") \
    X(EM_FR30, 84, "Fujitsu FR30") \
    X(EM_D10V, 85, "Mitsubishi D10V") \
    X(EM_D30V, 86, "Mitsubishi D30V") \
    X(EM_V850, 87, "NEC v850") \
    X(EM_M32R, 88, "Mitsubishi M32R") \
    X(EM_MN10300, 89, "Matsushita MN10300") \
    X(EM_MN10200, 90, "Matsushita MN10200") \
    X(EM_PJ, 91, "picoJava") \
    X(EM_OPENRISC, 92, "OpenRISC 32-bit embedded processor") \
    X(EM_ARC_COMPACT, 93, "ARC International ARCompact") \
    X(EM_XTENSA, 94, "Tensilica Xtensa Architecture") \
    X(EM_VIDEOCORE, 95, "Alphamosaic VideoCore") \
    X(EM_TMM_GPP, 96, "Thompson Multimedia General Purpose Proc") \
    X(EM_NS32K, 97, "National Semi. 32000") \
    X(EM_TPC, 98, "Tenor Network TPC") \
    X(EM_SNP1K, 99, "Trebia SNP 1000") \
    X(EM_ST200, 100, "STMicroelectronics ST200") \
    X(EM_IP2K, 101, "Ubicom IP2xxx") \
    X(EM_MAX, 102, "MAX processor") \
    X(EM_CR, 103, "National Semi. CompactRISC") \
    X(EM_F2MC16, 104, "Fujitsu F2MC16") \
    X(EM_MSP430, 105, "Texas Instruments msp430") \
    X(EM_BLACKFIN, 106, "Analog Devices Blackfin DSP") \
    X(EM_SE_C33, 107, "Seiko Epson S1C33 family") \
    X(EM_SEP, 108, "Sharp embedded microprocessor") \
    X(EM_ARCA, 109, "Arca RISC") \
    X(EM_UNICORE, 110, "PKU-Unity & MPRC Peking Uni. mc series") \
    X(EM_EXCESS, 111, "eXcess configurable cpu") \
    X(EM_DXP, 112, "Icera Semi. Deep Execution Processor") \
    X(EM_ALTERA_NIOS2, 113, "Altera Nios II") \
    X(EM_CRX, 114, "National Semi. CompactRISC CRX") \
    X(EM_XGATE, 115, "Motorola XGATE") \
    X(EM_C166, 116, "Infineon C16x/XC16x") \
    X(EM_M16C, 117, "Renesas M16C") \
    X(EM_DSPIC30F, 118, "Microchip Technology dsPIC30F") \
    X(EM_CE, 119, "Freescale Communication Engine RISC") \
    X(EM_M32C, 120, "Renesas M32C") \
    X(EM_TSK3000, 131, "Altium TSK3000") \
    X(EM_RS08, 132, "Freescale RS08") \
    X(EM_SHARC, 133, "Analog Devices SHARC family") \
    X(EM_ECOG2, 134, "Cyan Technology eCOG2") \
    X(EM_SCORE7, 135, "Sunplus S+core7 RISC") \
    X(EM_DSP24, 136, "New Japan Radio (NJR) 24-bit DSP") \
    X(EM_VIDEOCORE3, 137, "Broadcom VideoCore III") \
    X(EM_LATTICEMICO32, 138, "RISC for Lattice FPGA") \
    X(EM_SE_C17, 139, "Seiko Epson C17") \
    X(EM_TI_C6000, 140, "Texas Instruments TMS320C6000 DSP") \
    X(EM_TI_C2000, 141, "Texas Instruments TMS320C2000 DSP") \
    X(EM_TI_C5500, 142, "Texas Instruments TMS320C55x DSP") \
    X(EM_TI_ARP32, 143, "Texas Instruments App. Specific RISC") \
    X(EM_TI_PRU, 144, "Texas Instruments Prog. Realtime Unit") \
    X(EM_MMDSP_PLUS, 160, "STMicroelectronics 64bit VLIW DSP") \
    X(EM_CYPRESS_M8C, 161, "Cypress M8C") \
    X(EM_R32C, 162, "Renesas R32C") \
    X(EM_TRIMEDIA, 163, "NXP Semi. TriMedia") \
    X(EM_QDSP6, 164, "QUALCOMM DSP6") \
    X(EM_8051, 165, "Intel 8051 and variants") \
    X(EM_STXP7X, 166, "STMicroelectronics STxP7x") \
    X(EM_NDS32, 167, "Andes Tech. compact code emb. RISC") \
    X(EM_ECOG1X, 168, "Cyan Technology eCOG1X") \
    X(EM_MAXQ30, 169, "Dallas Semi. MAXQ30 mc") \
    X(EM_XIMO16, 170, "New Japan Radio (NJR) 16-bit DSP") \
    X(EM_MANIK, 171, "M2000 Reconfigurable RISC") \
    X(EM_CRAYNV2, 172, "Cray NV2 vector architecture") \
    X(EM_RX, 173, "Renesas RX") \
    X(EM_METAG, 174, "Imagination Tech. META") \
    X(EM_MCST_ELBRUS, 175, "MCST Elbrus") \
    X(EM_ECOG16, 176, "Cyan Technology eCOG16") \
    X(EM_CR16, 177, "National Semi. CompactRISC CR16") \
    X(EM_ETPU, 178, "Freescale Extended Time Processing Unit") \
    X(EM_SLE9X, 179, "Infineon Tech. SLE9X") \
    X(EM_L10M, 180, "Intel L10M") \
    X(EM_K10M, 181, "Intel K10M") \
    X(EM_AARCH64, 183, "ARM AARCH64") \
    X(EM_AVR32, 185, "Amtel 32-bit microprocessor") \
    X(EM_STM8, 186, "STMicroelectronics STM8") \
    X(EM_TILE64, 187, "Tilera TILE64") \
    X(EM_TILEPRO, 188, "Tilera TILEPro") \
    X(EM_MICROBLAZE, 189, "Xilinx MicroBlaze") \
    X(EM_CUDA, 190, "NVIDIA CUDA") \
    X(EM_TILEGX, 191, "Tilera TILE-Gx") \
    X(EM_CLOUDSHIELD, 192, "CloudShield") \
    X(EM_COREA_1ST, 193, "KIPO-KAIST Core-A 1st gen.") \
    X(EM_COREA_2ND, 194, "KIPO-KAIST Core-A 2nd gen.") \
    X(EM_ARCV2, 195, "Synopsys ARCv2 ISA.") \
    X(EM_OPEN8, 196, "Open8 RISC") \
    X(EM_RL78, 197, "Renesas RL78") \
    X(EM_VIDEOCORE5, 198, "Broadcom VideoCore V") \
    X(EM_78KOR, 199, "Renesas 78KOR") \
    X(EM_56800EX, 200, "Freescale 56800EX DSC") \
    X(EM_BA1, 201, "Beyond BA1") \
    X(EM_BA2, 202, "Beyond BA2") \
    X(EM_XCORE, 203, "XMOS xCORE") \
    X(EM_MCHP_PIC, 204, "Microchip 8-bit PIC(r)") \
    X(EM_INTELGT, 205, "Intel Graphics Technology") \
    X(EM_KM32, 210, "KM211 KM32") \
    X(EM_KMX32, 211, "KM211 KMX32") \
    X(EM_EMX16, 212, "KM211 KMX16") \
    X(EM_EMX8, 213, "KM211 KMX8") \
    X(EM_KVARC, 214, "KM211 KVARC") \
    X(EM_CDP, 215, "Paneve CDP") \
    X(EM_COGE, 216, "Cognitive Smart Memory Processor") \
    X(EM_COOL, 217, "Bluechip CoolEngine") \
    X(EM_NORC, 218, "Nanoradio Optimized RISC") \
    X(EM_CSR_KALIMBA, 219, "CSR Kalimba") \
    X(EM_Z80, 220, "Zilog Z80") \
    X(EM_VISIUM, 221, "Controls and Data Services VISIUMcore") \
    X(EM_FT32, 222, "FTDI Chip FT32") \
    X(EM_MOXIE, 223, "Moxie processor") \
    X(EM_AMDGPU, 224, "AMD GPU") \
    X(EM_RISCV, 243, "RISC-V") \
    X(EM_BPF, 247, "Linux BPF -- in-kernel virtual machine") \
    X(EM_CSKY, 252, "C-SKY")

enum {
#define X(kind, val, str) kind = val,
    ELF_MACHINES
#undef X
};

#define PN_XNUM (0xffff)

#define	PT_NULL		0		/* Program header table entry unused */
#define PT_LOAD		1		/* Loadable program segment */
#define PT_DYNAMIC	2		/* Dynamic linking information */
#define PT_INTERP	3		/* Program interpreter */
#define PT_NOTE		4		/* Auxiliary information */
#define PT_SHLIB	5		/* Reserved */
#define PT_PHDR		6		/* Entry for header table itself */
#define PT_TLS		7		/* Thread-local storage segment */
#define	PT_NUM		8		/* Number of defined types */
#define PT_LOOS		0x60000000	/* Start of OS-specific */
#define PT_GNU_EH_FRAME	0x6474e550	/* GCC .eh_frame_hdr segment */
#define PT_GNU_STACK	0x6474e551	/* Indicates stack executability */
#define PT_GNU_RELRO	0x6474e552	/* Read-only after relocation */
#define PT_GNU_PROPERTY	0x6474e553	/* GNU property */
#define PT_LOSUNW	0x6ffffffa
#define PT_SUNWBSS	0x6ffffffa	/* Sun Specific segment */
#define PT_SUNWSTACK	0x6ffffffb	/* Stack segment */
#define PT_HISUNW	0x6fffffff
#define PT_HIOS		0x6fffffff	/* End of OS-specific */
#define PT_LOPROC	0x70000000	/* Start of processor-specific */
#define PT_HIPROC	0x7fffffff	/* End of processor-specific */

#define SHN_UNDEF	0		/* Undefined section */
#define SHN_LORESERVE	0xff00		/* Start of reserved indices */
#define SHN_LOPROC	0xff00		/* Start of processor-specific */
#define SHN_BEFORE	0xff00		/* Order section before all others
					   (Solaris).  */
#define SHN_AFTER	0xff01		/* Order section after all others
					   (Solaris).  */
#define SHN_HIPROC	0xff1f		/* End of processor-specific */
#define SHN_LOOS	0xff20		/* Start of OS-specific */
#define SHN_HIOS	0xff3f		/* End of OS-specific */
#define SHN_ABS		0xfff1		/* Associated symbol is absolute */
#define SHN_COMMON	0xfff2		/* Associated symbol is common */
#define SHN_XINDEX	0xffff		/* Index is in extra table.  */

/* Legal values for sh_flags (section flags).  */

#define SHF_WRITE	     (1 << 0)	/* Writable */
#define SHF_ALLOC	     (1 << 1)	/* Occupies memory during execution */
#define SHF_EXECINSTR	     (1 << 2)	/* Executable */
#define SHF_MERGE	     (1 << 4)	/* Might be merged */
#define SHF_STRINGS	     (1 << 5)	/* Contains nul-terminated strings */
#define SHF_INFO_LINK	     (1 << 6)	/* `sh_info' contains SHT index */
#define SHF_LINK_ORDER	     (1 << 7)	/* Preserve order after combining */
#define SHF_OS_NONCONFORMING (1 << 8)	/* Non-standard OS specific handling
					   required */
#define SHF_GROUP	     (1 << 9)	/* Section is member of a group.  */
#define SHF_TLS		     (1 << 10)	/* Section hold thread-local data.  */
#define SHF_COMPRESSED	     (1 << 11)	/* Section with compressed data. */
#define SHF_MASKOS	     0x0ff00000	/* OS-specific.  */
#define SHF_MASKPROC	     0xf0000000	/* Processor-specific */
#define SHF_GNU_RETAIN	     (1 << 21)  /* Not to be GCed by linker.  */
#define SHF_ORDERED	     (1 << 30)	/* Special ordering requirement
					   (Solaris).  */
#define SHF_EXCLUDE	     (1U << 31)	/* Section is excluded unless
					   referenced or allocated (Solaris).*/

/* Legal values for sh_type field of Elf32_Shdr.  */

// lower and upper bounds
#define SHT_LOUSER ((uint32_t)0x80000000)
#define SHT_HIUSER ((uint32_t)0x8fffffff)

#define SECTION_HEADER_TYPES \
    X(SHT_NULL, 0, "NULL") \
    X(SHT_PROGBITS, 1, "PROGBITS") \
    X(SHT_SYMTAB, 2, "SYMTAB") \
    X(SHT_STRTAB, 3, "STRTAB") \
    X(SHT_RELA, 4, "RELA") \
    X(SHT_HASH, 5, "HASH") \
    X(SHT_DYNAMIC, 6, "DYNAMIC") \
    X(SHT_NOTE, 7, "NOTE") \
    X(SHT_NOBITS, 8, "NOBITS") \
    X(SHT_REL, 9, "REL") \
    X(SHT_SHLIB, 10, "SHLIB") \
    X(SHT_DYNSYM, 11, "DYNSYM") \
    X(SHT_INIT_ARRAY, 14, "INIT_ARRAY") \
    X(SHT_FINI_ARRAY, 15, "FINI_ARRAY") \
    X(SHT_PREINIT_ARRAY, 16, "PREINIT_ARRAY") \
    X(SHT_GROUP, 17, "GROUP") \
    X(SHT_SYMTAB_SHNDX, 18, "SYMTAB_SHNDX") \
    X(SHT_NUM, 19, "NUM") \
    X(SHT_LOOS, 0x60000000, "LOOS") \
    X(SHT_GNU_ATTRIBUTES, 0x6ffffff5, "GNU_ATTRIBUTES") \
    X(SHT_GNU_HASH, 0x6ffffff6, "GNU_HASH") \
    X(SHT_GNU_LIBLIST, 0x6ffffff7, "GNU_LIBLIST") \
    X(SHT_CHECKSUM, 0x6ffffff8, "CHECKSUM") \
    X(SHT_LOSUNW, 0x6ffffffa, "LOSUNW") \
    X(SHT_SUNW_move, 0x6ffffff, "SUNW_move") \
    X(SHT_SUNW_COMDAT, 0x6ffffff, "SUNW_COMDAT") \
    X(SHT_SUNW_syminfo, 0x6ffffff, "SUNW_syminfo") \
    X(SHT_GNU_verdef, 0x6ffffffd, "GNU_verdef") \
    X(SHT_GNU_verneed, 0x6ffffffe, "GNU_verneed") \
    X(SHT_GNU_versym, 0x6fffffff, "GNU_versym") \
    X(SHT_HISUNW, 0x6fffffff, "HISUNW") \
    X(SHT_HIOS, 0x6fffffff, "HIOS") \
    X(SHT_LOPROC, 0x70000000, "LOPROC") \
    X(SHT_HIPROC, 0x7fffffff, "HIPROC")

enum {
#define X(kind, val, str) kind = val,
    SECTION_HEADER_TYPES
#undef X
};

/* Legal values for d_tag (dynamic entry type).  */

// edge cases
#define DT_MIPS_NUM	     0x37
#define	DT_PROCNUM	DT_MIPS_NUM	/* Most used by any processor */

#define DYNAMIC_ENTRY_TYPES \
    X(DT_NULL, 0, "NULL") \
    X(DT_NEEDED, 1, "NEEDED") \
    X(DT_PLTRELSZ, 2, "PLTRELSZ") \
    X(DT_PLTGOT, 3, "PLTGOT") \
    X(DT_HASH, 4, "HASH") \
    X(DT_STRTAB, 5, "STRTAB") \
    X(DT_SYMTAB, 6, "SYMTAB") \
    X(DT_RELA, 7, "RELA") \
    X(DT_RELASZ, 8, "RELASZ") \
    X(DT_RELAENT, 9, "RELAENT") \
    X(DT_STRSZ, 10, "STRSZ") \
    X(DT_SYMENT, 11, "SYMENT") \
    X(DT_INIT, 12, "INIT") \
    X(DT_FINI, 13, "FINI") \
    X(DT_SONAME, 14, "SONAME") \
    X(DT_RPATH, 15, "RPATH") \
    X(DT_SYMBOLIC, 16, "SYMBOLIC") \
    X(DT_REL, 17, "REL") \
    X(DT_RELSZ, 18, "RELSZ") \
    X(DT_RELENT, 19, "RELENT") \
    X(DT_PLTREL, 20, "PLTREL") \
    X(DT_DEBUG, 21, "DEBUG") \
    X(DT_TEXTREL, 22, "TEXTREL") \
    X(DT_JMPREL, 23, "JMPREL") \
    X(DT_BIND_NOW, 24, "BIND_NOW") \
    X(DT_INIT_ARRAY, 25, "INIT_ARRAY") \
    X(DT_FINI_ARRAY, 26, "FINI_ARRAY") \
    X(DT_INIT_ARRAYSZ, 27, "INIT_ARRAYSZ") \
    X(DT_FINI_ARRAYSZ, 28, "FINI_ARRAYSZ") \
    X(DT_RUNPATH, 29, "RUNPATH") \
    X(DT_FLAGS, 30, "FLAGS") \
    X(DT_ENCODING, 32, "ENCODING") \
    X(DT_PREINIT_ARRAY, 32, "PREINIT_ARRAY") \
    X(DT_PREINIT_ARRAYSZ, 33, "PREINIT_ARRAYSZ") \
    X(DT_SYMTAB_SHNDX, 34, "SYMTAB_SHNDX") \
    X(DT_NUM, 35, "NUM") \
    X(DT_LOOS, 0x6000000d, "LOOS") \
    X(DT_HIOS, 0x6ffff000, "HIOS") \
    X(DT_LOPROC, 0x70000000, "LOPROC") \
    X(DT_HIPROC, 0x7fffffff, "HIPROC") \
    X(DT_VALRNGLO, 0x6ffffd00, "VALRNGLO") \
    X(DT_GNU_PRELINKED, 0x6ffffdf5, "GNU_PRELINKED") \
    X(DT_GNU_CONFLICTSZ, 0x6ffffdf6, "GNU_CONFLICTSZ") \
    X(DT_GNU_LIBLISTSZ, 0x6ffffdf7, "GNU_LIBLISTSZ") \
    X(DT_CHECKSUM, 0x6ffffdf8, "CHECKSUM") \
    X(DT_PLTPADSZ, 0x6ffffdf9, "PLTPADSZ") \
    X(DT_MOVEENT, 0x6ffffdfa, "MOVEENT") \
    X(DT_MOVESZ, 0x6ffffdfb, "MOVESZ") \
    X(DT_FEATURE_1, 0x6ffffdfc, "FEATURE_1") \
    X(DT_POSFLAG_1, 0x6ffffdfd, "POSFLAG_1") \
    X(DT_SYMINSZ, 0x6ffffdfe, "SYMINSZ") \
    X(DT_SYMINENT, 0x6ffffdff, "SYMINENT") \
    X(DT_VALNUM, 12, "VALNUM") \
    X(DT_ADDRRNGLO, 0x6ffffe00, "ADDRRNGLO") \
    X(DT_GNU_HASH, 0x6ffffef5, "GNU_HASH") \
    X(DT_TLSDESC_PLT, 0x6ffffef6, "TLSDESC_PLT") \
    X(DT_TLSDESC_GOT, 0x6ffffef7, "TLSDESC_GOT") \
    X(DT_GNU_CONFLICT, 0x6ffffef8, "GNU_CONFLICT") \
    X(DT_GNU_LIBLIST, 0x6ffffef9, "GNU_LIBLIST") \
    X(DT_CONFIG, 0x6ffffefa, "CONFIG") \
    X(DT_DEPAUDIT, 0x6ffffefb, "DEPAUDIT") \
    X(DT_AUDIT, 0x6ffffefc, "AUDIT") \
    X(DT_PLTPAD, 0x6ffffefd, "PLTPAD") \
    X(DT_MOVETAB, 0x6ffffefe, "MOVETAB") \
    X(DT_SYMINFO, 0x6ffffeff, "SYMINFO") \
    X(DT_ADDRNUM, 11, "ADDRNUM") \
    X(DT_VERSYM, 0x6ffffff0, "VERSYM") \
    X(DT_RELACOUNT, 0x6ffffff9, "RELACOUNT") \
    X(DT_RELCOUNT, 0x6ffffffa, "RELCOUNT") \
    X(DT_FLAGS_1, 0x6ffffffb, "FLAGS_1") \
    X(DT_VERDEF, 0x6ffffffc, "VERDEF") \
    X(DT_VERDEFNUM, 0x6ffffffd, "VERDEFNUM") \
    X(DT_VERNEED, 0x6ffffffe, "VERNEED") \
    X(DT_VERSIONTAGNUM, 16, "VERSIONTAGNUM") \
    X(DT_AUXILIARY, 0x7ffffffd, "AUXILIARY") \
    X(DT_FILTER, 0x7fffffff, "FILTER") \
    X(DT_VERNEEDNUM, 0x6fffffff, "VERNEEDNUM") \
    X(DT_ADDRRNGHI, 0x6ffffeff, "ADDRRNGHI") \
    X(DT_VALRNGHI, 0x6ffffdff, "VALRNGHI") \
    X(DT_EXTRANUM, 3, "EXTRANUM")

enum {
#define X(kind, val, str) kind = val,
    DYNAMIC_ENTRY_TYPES
#undef X
};

/* Values of `d_un.d_val' in the DT_FLAGS entry.  */
#define DF_ORIGIN	0x00000001	/* Object may use DF_ORIGIN */
#define DF_SYMBOLIC	0x00000002	/* Symbol resolutions starts here */
#define DF_TEXTREL	0x00000004	/* Object contains text relocations */
#define DF_BIND_NOW	0x00000008	/* No lazy binding for this object */
#define DF_STATIC_TLS	0x00000010	/* Module uses the static TLS model */

/* State flags selectable in the `d_un.d_val' element of the DT_FLAGS_1
   entry in the dynamic section.  */
#define DF_1_NOW	0x00000001	/* Set RTLD_NOW for this object.  */
#define DF_1_GLOBAL	0x00000002	/* Set RTLD_GLOBAL for this object.  */
#define DF_1_GROUP	0x00000004	/* Set RTLD_GROUP for this object.  */
#define DF_1_NODELETE	0x00000008	/* Set RTLD_NODELETE for this object.*/
#define DF_1_LOADFLTR	0x00000010	/* Trigger filtee loading at runtime.*/
#define DF_1_INITFIRST	0x00000020	/* Set RTLD_INITFIRST for this object*/
#define DF_1_NOOPEN	0x00000040	/* Set RTLD_NOOPEN for this object.  */
#define DF_1_ORIGIN	0x00000080	/* $ORIGIN must be handled.  */
#define DF_1_DIRECT	0x00000100	/* Direct binding enabled.  */
#define DF_1_TRANS	0x00000200
#define DF_1_INTERPOSE	0x00000400	/* Object is used to interpose.  */
#define DF_1_NODEFLIB	0x00000800	/* Ignore default lib search path.  */
#define DF_1_NODUMP	0x00001000	/* Object can't be dldump'ed.  */
#define DF_1_CONFALT	0x00002000	/* Configuration alternative created.*/
#define DF_1_ENDFILTEE	0x00004000	/* Filtee terminates filters search. */
#define	DF_1_DISPRELDNE	0x00008000	/* Disp reloc applied at build time. */
#define	DF_1_DISPRELPND	0x00010000	/* Disp reloc applied at run-time.  */
#define	DF_1_NODIRECT	0x00020000	/* Object has no-direct binding. */
#define	DF_1_IGNMULDEF	0x00040000
#define	DF_1_NOKSYMS	0x00080000
#define	DF_1_NOHDR	0x00100000
#define	DF_1_EDITED	0x00200000	/* Object is modified after built.  */
#define	DF_1_NORELOC	0x00400000
#define	DF_1_SYMINTPOSE	0x00800000	/* Object has individual interposers.  */
#define	DF_1_GLOBAUDIT	0x01000000	/* Global auditing required.  */
#define	DF_1_SINGLETON	0x02000000	/* Singleton symbols are used.  */
#define	DF_1_STUB	0x04000000
#define	DF_1_PIE	0x08000000
#define	DF_1_KMOD       0x10000000
#define	DF_1_WEAKFILTER 0x20000000
#define	DF_1_NOCOMMON   0x40000000

/* Flags for the feature selection in DT_FEATURE_1.  */
#define DTF_1_PARINIT	0x00000001
#define DTF_1_CONFEXP	0x00000002

/* Flags in the DT_POSFLAG_1 entry effecting only the next DT_* entry.  */
#define DF_P1_LAZYLOAD	0x00000001	/* Lazyload following object.  */
#define DF_P1_GROUPPERM	0x00000002	/* Symbols from next object are not
					   generally available.  */

/* AMD x86-64 relocations.  */
#define R_X86_64_NONE		0	/* No reloc */
#define R_X86_64_64		1	/* Direct 64 bit  */
#define R_X86_64_PC32		2	/* PC relative 32 bit signed */
#define R_X86_64_GOT32		3	/* 32 bit GOT entry */
#define R_X86_64_PLT32		4	/* 32 bit PLT address */
#define R_X86_64_COPY		5	/* Copy symbol at runtime */
#define R_X86_64_GLOB_DAT	6	/* Create GOT entry */
#define R_X86_64_JUMP_SLOT	7	/* Create PLT entry */
#define R_X86_64_RELATIVE	8	/* Adjust by program base */
#define R_X86_64_GOTPCREL	9	/* 32 bit signed PC relative
					   offset to GOT */
#define R_X86_64_32		10	/* Direct 32 bit zero extended */
#define R_X86_64_32S		11	/* Direct 32 bit sign extended */
#define R_X86_64_16		12	/* Direct 16 bit zero extended */
#define R_X86_64_PC16		13	/* 16 bit sign extended pc relative */
#define R_X86_64_8		14	/* Direct 8 bit sign extended  */
#define R_X86_64_PC8		15	/* 8 bit sign extended pc relative */
#define R_X86_64_DTPMOD64	16	/* ID of module containing symbol */
#define R_X86_64_DTPOFF64	17	/* Offset in module's TLS block */
#define R_X86_64_TPOFF64	18	/* Offset in initial TLS block */
#define R_X86_64_TLSGD		19	/* 32 bit signed PC relative offset
					   to two GOT entries for GD symbol */
#define R_X86_64_TLSLD		20	/* 32 bit signed PC relative offset
					   to two GOT entries for LD symbol */
#define R_X86_64_DTPOFF32	21	/* Offset in TLS block */
#define R_X86_64_GOTTPOFF	22	/* 32 bit signed PC relative offset
					   to GOT entry for IE symbol */
#define R_X86_64_TPOFF32	23	/* Offset in initial TLS block */
#define R_X86_64_PC64		24	/* PC relative 64 bit */
#define R_X86_64_GOTOFF64	25	/* 64 bit offset to GOT */
#define R_X86_64_GOTPC32	26	/* 32 bit signed pc relative
					   offset to GOT */
#define R_X86_64_GOT64		27	/* 64-bit GOT entry offset */
#define R_X86_64_GOTPCREL64	28	/* 64-bit PC relative offset
					   to GOT entry */
#define R_X86_64_GOTPC64	29	/* 64-bit PC relative offset to GOT */
#define R_X86_64_GOTPLT64	30 	/* like GOT64, says PLT entry needed */
#define R_X86_64_PLTOFF64	31	/* 64-bit GOT relative offset
					   to PLT entry */
#define R_X86_64_SIZE32		32	/* Size of symbol plus 32-bit addend */
#define R_X86_64_SIZE64		33	/* Size of symbol plus 64-bit addend */
#define R_X86_64_GOTPC32_TLSDESC 34	/* GOT offset for TLS descriptor.  */
#define R_X86_64_TLSDESC_CALL   35	/* Marker for call through TLS
					   descriptor.  */
#define R_X86_64_TLSDESC        36	/* TLS descriptor.  */
#define R_X86_64_IRELATIVE	37	/* Adjust indirectly by program base */
#define R_X86_64_RELATIVE64	38	/* 64-bit adjust by program base */
					/* 39 Reserved was R_X86_64_PC32_BND */
					/* 40 Reserved was R_X86_64_PLT32_BND */
#define R_X86_64_GOTPCRELX	41	/* Load from 32 bit signed pc relative
					   offset to GOT entry without REX
					   prefix, relaxable.  */
#define R_X86_64_REX_GOTPCRELX	42	/* Load from 32 bit signed pc relative
					   offset to GOT entry with REX prefix,
					   relaxable.  */
#define R_X86_64_NUM		43

#define ELF64_R_SYM(i)			((i) >> 32)
#define ELF64_R_TYPE(i)			((i) & 0xffffffff)
#define ELF64_R_INFO(sym,type)		((((Elf64_Xword) (sym)) << 32) + (type))

/* Legal values for ST_TYPE subfield of st_info (symbol type).  */

#define STT_NOTYPE	0		/* Symbol type is unspecified */
#define STT_OBJECT	1		/* Symbol is a data object */
#define STT_FUNC	2		/* Symbol is a code object */
#define STT_SECTION	3		/* Symbol associated with a section */
#define STT_FILE	4		/* Symbol's name is file name */
#define STT_COMMON	5		/* Symbol is a common data object */
#define STT_TLS		6		/* Symbol is thread-local data object*/
#define	STT_NUM		7		/* Number of defined types.  */
#define STT_LOOS	10		/* Start of OS-specific */
#define STT_GNU_IFUNC	10		/* Symbol is indirect code object */
#define STT_HIOS	12		/* End of OS-specific */
#define STT_LOPROC	13		/* Start of processor-specific */
#define STT_HIPROC	15		/* End of processor-specific */

/* How to extract and insert information held in the st_info field.  */

#define ELF32_ST_BIND(val)		(((unsigned char) (val)) >> 4)
#define ELF32_ST_TYPE(val)		((val) & 0xf)
#define ELF32_ST_INFO(bind, type)	(((bind) << 4) + ((type) & 0xf))

/* Both Elf32_Sym and Elf64_Sym use the same one-byte st_info field.  */
#define ELF64_ST_BIND(val)		ELF32_ST_BIND (val)
#define ELF64_ST_TYPE(val)		ELF32_ST_TYPE (val)
#define ELF64_ST_INFO(bind, type)	ELF32_ST_INFO ((bind), (type))

/* Legal values for ST_BIND subfield of st_info (symbol binding).  */

#define STB_LOCAL	0		/* Local symbol */
#define STB_GLOBAL	1		/* Global symbol */
#define STB_WEAK	2		/* Weak symbol */
#define	STB_NUM		3		/* Number of defined types.  */
#define STB_LOOS	10		/* Start of OS-specific */
#define STB_GNU_UNIQUE	10		/* Unique symbol.  */
#define STB_HIOS	12		/* End of OS-specific */
#define STB_LOPROC	13		/* Start of processor-specific */
#define STB_HIPROC	15		/* End of processor-specific */

/* Legal values for ST_TYPE subfield of st_info (symbol type).  */

#define STT_NOTYPE	0		/* Symbol type is unspecified */
#define STT_OBJECT	1		/* Symbol is a data object */
#define STT_FUNC	2		/* Symbol is a code object */
#define STT_SECTION	3		/* Symbol associated with a section */
#define STT_FILE	4		/* Symbol's name is file name */
#define STT_COMMON	5		/* Symbol is a common data object */
#define STT_TLS		6		/* Symbol is thread-local data object*/
#define	STT_NUM		7		/* Number of defined types.  */
#define STT_LOOS	10		/* Start of OS-specific */
#define STT_GNU_IFUNC	10		/* Symbol is indirect code object */
#define STT_HIOS	12		/* End of OS-specific */
#define STT_LOPROC	13		/* Start of processor-specific */
#define STT_HIPROC	15		/* End of processor-specific */

/* How to extract and insert information held in the st_other field.  */
#define ELF32_ST_VISIBILITY(o)	((o) & 0x03)

/* For ELF64 the definitions are the same.  */
#define ELF64_ST_VISIBILITY(o)	ELF32_ST_VISIBILITY (o)

/* Symbol visibility specification encoded in the st_other field.  */
#define STV_DEFAULT	0		/* Default symbol visibility rules */
#define STV_INTERNAL	1		/* Processor specific hidden class */
#define STV_HIDDEN	2		/* Sym unavailable in other modules */
#define STV_PROTECTED	3		/* Not preemptible, not exported */

/* Defined note types for GNU systems.  */

/* ABI information.  The descriptor consists of words:
   word 0: OS descriptor
   word 1: major version of the ABI
   word 2: minor version of the ABI
   word 3: subminor version of the ABI
*/
#define NT_GNU_ABI_TAG	1
#define ELF_NOTE_ABI	NT_GNU_ABI_TAG /* Old name.  */

/* Known OSes.  These values can appear in word 0 of an
   NT_GNU_ABI_TAG note section entry.  */
#define ELF_NOTE_OS_LINUX	0
#define ELF_NOTE_OS_GNU		1
#define ELF_NOTE_OS_SOLARIS2	2
#define ELF_NOTE_OS_FREEBSD	3

/* Synthetic hwcap information.  The descriptor begins with two words:
   word 0: number of entries
   word 1: bitmask of enabled entries
   Then follow variable-length entries, one byte followed by a
   '\0'-terminated hwcap name string.  The byte gives the bit
   number to test if enabled, (1U << bit) & bitmask.  */
#define NT_GNU_HWCAP	2

/* Build ID bits as generated by ld --build-id.
   The descriptor consists of any nonzero number of bytes.  */
#define NT_GNU_BUILD_ID	3

/* Version note generated by GNU gold containing a version string.  */
#define NT_GNU_GOLD_VERSION	4

/* Program property.  */
#define NT_GNU_PROPERTY_TYPE_0 5

/* Packaging metadata as defined on
   https://systemd.io/COREDUMP_PACKAGE_METADATA/ */
#define NT_FDO_PACKAGING_METADATA 0xcafe1a7e

/* Values used in GNU .note.gnu.property notes (NT_GNU_PROPERTY_TYPE_0).  */

/* Stack size.  */
#define GNU_PROPERTY_STACK_SIZE			1
/* No copy relocation on protected data symbol.  */
#define GNU_PROPERTY_NO_COPY_ON_PROTECTED	2

/* A 4-byte unsigned integer property: A bit is set if it is set in all
   relocatable inputs.  */
#define GNU_PROPERTY_UINT32_AND_LO	0xb0000000
#define GNU_PROPERTY_UINT32_AND_HI	0xb0007fff

/* A 4-byte unsigned integer property: A bit is set if it is set in any
   relocatable inputs.  */
#define GNU_PROPERTY_UINT32_OR_LO	0xb0008000
#define GNU_PROPERTY_UINT32_OR_HI	0xb000ffff

/* The needed properties by the object file.  */
#define GNU_PROPERTY_1_NEEDED		GNU_PROPERTY_UINT32_OR_LO

/* Set if the object file requires canonical function pointers and
   cannot be used with copy relocation.  */
#define GNU_PROPERTY_1_NEEDED_INDIRECT_EXTERN_ACCESS (1U << 0)

/* Processor-specific semantics, lo */
#define GNU_PROPERTY_LOPROC			0xc0000000
/* Processor-specific semantics, hi */
#define GNU_PROPERTY_HIPROC			0xdfffffff
/* Application-specific semantics, lo */
#define GNU_PROPERTY_LOUSER			0xe0000000
/* Application-specific semantics, hi */
#define GNU_PROPERTY_HIUSER			0xffffffff

/* AArch64 specific GNU properties.  */
#define GNU_PROPERTY_AARCH64_FEATURE_1_AND	0xc0000000

#define GNU_PROPERTY_AARCH64_FEATURE_1_BTI	(1U << 0)
#define GNU_PROPERTY_AARCH64_FEATURE_1_PAC	(1U << 1)

/* The x86 instruction sets indicated by the corresponding bits are
   used in program.  Their support in the hardware is optional.  */
#define GNU_PROPERTY_X86_ISA_1_USED		0xc0010002
/* The x86 instruction sets indicated by the corresponding bits are
   used in program and they must be supported by the hardware.   */
#define GNU_PROPERTY_X86_ISA_1_NEEDED		0xc0008002
/* X86 processor-specific features used in program.  */
#define GNU_PROPERTY_X86_FEATURE_1_AND		0xc0000002

/* GNU_PROPERTY_X86_ISA_1_BASELINE: CMOV, CX8 (cmpxchg8b), FPU (fld),
   MMX, OSFXSR (fxsave), SCE (syscall), SSE and SSE2.  */
#define GNU_PROPERTY_X86_ISA_1_BASELINE		(1U << 0)
/* GNU_PROPERTY_X86_ISA_1_V2: GNU_PROPERTY_X86_ISA_1_BASELINE,
   CMPXCHG16B (cmpxchg16b), LAHF-SAHF (lahf), POPCNT (popcnt), SSE3,
   SSSE3, SSE4.1 and SSE4.2.  */
#define GNU_PROPERTY_X86_ISA_1_V2		(1U << 1)
/* GNU_PROPERTY_X86_ISA_1_V3: GNU_PROPERTY_X86_ISA_1_V2, AVX, AVX2, BMI1,
   BMI2, F16C, FMA, LZCNT, MOVBE, XSAVE.  */
#define GNU_PROPERTY_X86_ISA_1_V3		(1U << 2)
/* GNU_PROPERTY_X86_ISA_1_V4: GNU_PROPERTY_X86_ISA_1_V3, AVX512F,
   AVX512BW, AVX512CD, AVX512DQ and AVX512VL.  */
#define GNU_PROPERTY_X86_ISA_1_V4		(1U << 3)

/* This indicates that all executable sections are compatible with
   IBT.  */
#define GNU_PROPERTY_X86_FEATURE_1_IBT		(1U << 0)
/* This indicates that all executable sections are compatible with
   SHSTK.  */
#define GNU_PROPERTY_X86_FEATURE_1_SHSTK	(1U << 1)

/* Types for signed and unsigned 32-bit quantities.  */
typedef uint32_t Elf32_Word;
typedef	int32_t  Elf32_Sword;
typedef uint32_t Elf64_Word;
typedef	int32_t  Elf64_Sword;

/* Type for a 16-bit quantity.  */
typedef uint16_t Elf64_Half;

/* Types for signed and unsigned 32-bit quantities.  */
typedef uint32_t Elf64_Word;
typedef	int32_t  Elf64_Sword;

/* Types for signed and unsigned 64-bit quantities.  */
typedef uint64_t Elf64_Xword;
typedef	int64_t  Elf64_Sxword;

/* Type of addresses.  */
typedef uint64_t Elf64_Addr;

/* Type of file offsets.  */
typedef uint64_t Elf64_Off;

/* Type for section indices, which are 16-bit quantities.  */
typedef uint16_t Elf64_Section;

/* Type for version symbol information.  */
typedef Elf64_Half Elf64_Versym;

typedef struct {
    uint64_t value;
    const char *name;
    char full_name[256];
} SymbolInfo;

#pragma pack(push, 1)
typedef struct {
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
#pragma pack(pop)

#pragma pack(push, 1)
typedef struct {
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
#pragma pack(pop)

#pragma pack(push, 1)
typedef struct
{
  Elf64_Word	p_type;			/* Segment type */
  Elf64_Word	p_flags;		/* Segment flags */
  Elf64_Off	    p_offset;		/* Segment file offset */
  Elf64_Addr	p_vaddr;		/* Segment virtual address */
  Elf64_Addr	p_paddr;		/* Segment physical address */
  Elf64_Xword	p_filesz;		/* Segment size in file */
  Elf64_Xword	p_memsz;		/* Segment size in memory */
  Elf64_Xword	p_align;		/* Segment alignment */
} Elf64_Phdr;
#pragma pack(pop)

#pragma pack(push, 1)
typedef struct
{
  Elf64_Word	sh_name;		/* Section name (string tbl index) */
  Elf64_Word	sh_type;		/* Section type */
  Elf64_Xword	sh_flags;		/* Section flags (RWX permission bits) */
  Elf64_Addr	sh_addr;		/* Section virtual addr at execution */
  Elf64_Off	    sh_offset;		/* Section file offset */
  Elf64_Xword	sh_size;		/* Section size in bytes */
  Elf64_Word	sh_link;		/* Link to another section */
  Elf64_Word	sh_info;		/* Additional section information */
  Elf64_Xword	sh_addralign;	/* Section alignment */
  Elf64_Xword	sh_entsize;		/* Entry size if section holds table */
} Elf64_Shdr;
#pragma pack(pop)

#pragma pack(push, 1)
typedef struct {
    uint32_t      st_name;
    unsigned char st_info;
    unsigned char st_other;
    uint16_t      st_shndx;
    Elf64_Addr    st_value;
    uint64_t      st_size;
} Elf64_Sym;
#pragma pack(pop)

#pragma pack(push, 1)
typedef struct
{
  Elf64_Sxword	d_tag;			/* Dynamic entry type */
  union
    {
      Elf64_Xword d_val;		/* Integer value */
      Elf64_Addr d_ptr;			/* Address value */
    } d_un;
} Elf64_Dyn;
#pragma pack(pop)

// Relocation structures that do not need an addend:

#pragma pack(push, 1)
typedef struct {
    Elf64_Addr r_offset;
    uint64_t   r_info;
} Elf64_Rel;
#pragma pack(pop)

// Relocation structures that need an addend:

#pragma pack(push, 1)
typedef struct {
    Elf64_Addr r_offset;
    uint64_t   r_info;
    int64_t    r_addend;
} Elf64_Rela;
#pragma pack(pop)

#pragma pack(push, 1)
typedef struct
{
  Elf64_Half	vn_version;		/* Version of structure */
  Elf64_Half	vn_cnt;			/* Number of associated aux entries */
  Elf64_Word	vn_file;		/* Offset of filename for this
					   dependency */
  Elf64_Word	vn_aux;			/* Offset in bytes to vernaux array */
  Elf64_Word	vn_next;		/* Offset in bytes to next verneed
					   entry */
} Elf64_Verneed;
#pragma pack(pop)

#pragma pack(push, 1)
typedef struct
{
  Elf64_Word	vna_hash;		/* Hash value of dependency name */
  Elf64_Half	vna_flags;		/* Dependency specific information */
  Elf64_Half	vna_other;		/* Unused */
  Elf64_Word	vna_name;		/* Dependency name string offset */
  Elf64_Word	vna_next;		/* Offset in bytes to next vernaux
					   entry */
} Elf64_Vernaux;
#pragma pack(pop)

#pragma pack(push, 1)
typedef struct {
    Elf64_Word n_namesz;
    Elf64_Word n_descsz;
    Elf64_Word n_type;
} Elf64_Nhdr;
#pragma pack(pop)

typedef struct {
    const uint8_t *data;
    size_t size;
    BinaryReader *br;

    Elf64_Ehdr eh;
    Elf64_Phdr *p_hdrs;
    uint32_t phnum;
    Elf64_Shdr *s_hdrs;
    uint32_t shnum;

    // Dynamic Section (for the table view)
    Elf64_Dyn *dyn_entries;
    uint32_t dyn_count;

    // Unified String Tables (Name + Size)
    const char *shstrtab;   uint64_t shstrtab_sz; // Section header string table
    const char *dynstr;     uint64_t dynstr_sz;   // Dynamic symbol string table
    const char *strtab;     uint64_t strtab_sz;   // Static symbol string table

    // Cached Section Headers
    Elf64_Shdr *dynsym_sh;
    Elf64_Shdr *symtab_sh;
    Elf64_Shdr *hash_sh;
    Elf64_Shdr *versym_sh;
    Elf64_Shdr *verneed_sh;
    Elf64_Shdr *note_gnu_property_sh;
    Elf64_Shdr *note_gnu_build_id_sh;
    Elf64_Shdr *note_abi_tag_sh;

    // Versioning
    const uint16_t *versym;  uint64_t versym_sz;  
    const uint8_t  *verneed; uint64_t verneed_sz;

    bool has_pt_interp;
} ElfContext;

int elf_parse(const uint8_t *data, size_t size, Output *out);

int read_elf(ElfContext *ctx, const uint8_t *data, size_t size);

int read_ehdr(ElfContext *ctx);

bool is_valid_elf(const Elf64_Ehdr *eh);

int resolve_real_counts(ElfContext *ctx);

int resolve_pt_interp(ElfContext *ctx);

int read_phdrs(ElfContext *ctx);

int read_shdrs(ElfContext *ctx);

int read_special_sections(ElfContext *ctx);

int resolve_dynstr(ElfContext *ctx);

int resolve_strtab(ElfContext *ctx);

int read_dynamic_info(ElfContext *ctx);

size_t vaddr_to_offset(uint64_t vaddr, Elf64_Phdr *phdrs, uint32_t phnum);

void print_elf_header(ElfContext *ctx, Output *out);

const char* get_elf_class_str(unsigned char ei_class);

const char* get_elf_data_str(unsigned char ei_data);

const char* get_elf_e_ident_version_str(unsigned char ei_version);

const char* get_elf_osabi_str(unsigned char ei_osbi);

const char* get_elf_e_type_str(uint16_t e_type, bool has_pt_interp);

const char* get_elf_machine_str(uint16_t e_machine);

const char* get_elf_version_str(uint32_t e_version);

void print_section_headers(const ElfContext *ctx, Output *out);

void sh_flags_to_string(uint64_t flags, char *out, size_t outsz);

const char* get_section_name(const ElfContext *ctx, uint32_t name_offset);

const char* get_sh_type_str(uint32_t sh_type);

void print_program_headers(const ElfContext *ctx, Output *out);

const char* get_p_type_str(uint32_t p_type);

const char* get_p_flags_str(uint32_t flags);

const char* get_interpreter_path(const ElfContext *ctx, const Elf64_Phdr *ph);

void print_section_to_segment_mapping(const ElfContext *ctx, Output *out);

bool is_section_in_segment(const Elf64_Shdr *sh, const Elf64_Phdr *ph);

void print_dynamic_section(const ElfContext *ctx, Output *out);

const char* get_dynamic_type_str(const Elf64_Dyn *dyn);

const char* get_dynamic_string(const ElfContext *ctx, uint64_t offset);

const char *format_dynamic_value(const Elf64_Dyn *dyn,
                     const char *dynstr,
                     size_t dynstr_size,
                     char *buf,
                     size_t buflen);

void print_relocations(const ElfContext *ctx, Output *out);

const char *get_rela_type_str(uint32_t type);

void resolve_dynamic_symbol_info(const ElfContext *ctx, uint32_t sym_idx, SymbolInfo *info);

const char *get_gnu_version_string(const ElfContext *ctx, uint32_t sym_idx, bool print_special_versions);

void print_dynamic_symbols(const ElfContext *ctx, Output *out);

const char *get_sym_type_str(uint8_t info);

const char *get_sym_bind_str(uint8_t info);

const char *get_sym_vis_str(uint8_t other);

void get_sym_ndx_str(uint16_t shndx, char *buf, size_t buf_sz);

void print_symbols(const ElfContext *ctx, Output *out);

void resolve_symbol_info(const ElfContext *ctx, uint32_t sym_idx, SymbolInfo *info);

void print_gnu_hash_histogram(const ElfContext *ctx, Output *out);

void print_gnu_version_symbols_section(ElfContext *ctx, Output *out);

void print_gnu_version_needed_symbols_section(ElfContext *ctx, Output *out);

void print_note_section(const ElfContext *ctx, Output *out, const Elf64_Shdr *sh);

const char *get_note_type_string(uint32_t type);

void print_gnu_properties(Output *out, const uint8_t *data, uint32_t size);

void elf_context_free(ElfContext *ctx);

#endif

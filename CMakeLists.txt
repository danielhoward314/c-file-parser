cmake_minimum_required(VERSION 3.16)
project(fileinspect C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)

# Export compile_commands.json for VSCode IntelliSense
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

add_executable(fileinspect
    src/unity.c
)

target_include_directories(fileinspect PRIVATE src)

if (WIN32)
    target_compile_definitions(fileinspect PRIVATE PLATFORM_WINDOWS=1)
elseif (APPLE OR UNIX)
    target_compile_definitions(fileinspect PRIVATE PLATFORM_UNIX=1)
endif()

# ─── Compiler warning flags ───────────────────────────────────────────────────

if (MSVC)
    target_compile_options(fileinspect PRIVATE
        $<$<CONFIG:Debug>:
            /W4             # Highest standard warning level
            /WX             # Treat warnings as errors
            /wd4100         # Suppress: unreferenced formal parameter (like -Wno-unused-parameter)
            /wd4200         # Suppress: zero-sized array in struct (common in C)
            /permissive-    # Strict conformance mode
            /analyze        # Static analysis (MSVC's built-in analyser)
        >
        $<$<CONFIG:Release>:
            /O2
            /WX
        >
    )
else()
    # Flags shared by both GCC and Clang
    set(WARN_FLAGS
        -Wall
        -Wextra
        -Wpedantic
        -Werror                     # Treat warnings as errors

        # Shadow / scope
        -Wshadow

        # Implicit / type safety
        -Wstrict-prototypes
        -Wmissing-prototypes
        -Wold-style-definition
        -Wimplicit-function-declaration
        -Wimplicit-int
        -Wfloat-conversion
        -Wdouble-promotion
        -Wsign-conversion
        -Wsign-compare
        -Wconversion

        # Pointers
        -Wpointer-arith
        -Wnull-dereference
        -Warray-bounds

        # Format string safety
        -Wformat=2
        -Wformat-overflow=2
        -Wformat-truncation=2

        # Uninitialized / control flow
        -Wuninitialized
        -Wjump-misses-init

        # Dead code / mistakes
        -Wunused
        -Wunused-result
        -Wswitch-enum               # Warn when a switch on an enum misses cases
    )

    # GCC-only flags (Clang either doesn't have them or uses different names)
    set(WARN_FLAGS_GCC
        -Wmaybe-uninitialized
        -Wduplicated-cond
        -Wduplicated-branches
        -Wlogical-op
        -Wstringop-overflow=4
    )

    # Clang-only flags
    set(WARN_FLAGS_CLANG
        -Wunreachable-code
        -Wconditional-uninitialized # Clang's equivalent of -Wmaybe-uninitialized
    )

    target_compile_options(fileinspect PRIVATE
        $<$<CONFIG:Debug>:
            -g3
            -O0
            ${WARN_FLAGS}
            $<$<C_COMPILER_ID:GNU>:${WARN_FLAGS_GCC}>
            $<$<C_COMPILER_ID:Clang,AppleClang>:${WARN_FLAGS_CLANG}>

            # Stack protection
            -fstack-protector-strong
            -fno-omit-frame-pointer
        >
        $<$<CONFIG:Release>:
            -O2
        >
    )
endif()

# ─── Platform link libraries ──────────────────────────────────────────────────

# Windows needs this for mmap replacement APIs
if (WIN32)
    target_link_libraries(fileinspect PRIVATE kernel32)
endif()
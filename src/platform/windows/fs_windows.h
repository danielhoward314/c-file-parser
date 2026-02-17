#ifndef PLATFORM_WINDOWS_FS_WINDOWS_H
#define PLATFORM_WINDOWS_FS_WINDOWS_H

#ifdef _WIN32
    #define WIN32_LEAN_AND_MEAN
    #define NOMINMAX
    #define VC_EXTRA_LEAN
    #include <windows.h>
#endif

#endif // PLATFORM_WINDOWS_FS_WINDOWS_H

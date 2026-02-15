#ifndef PLATFORM_UNIX_FS_UNIX_H
#define PLATFORM_UNIX_FS_UNIX_H

#ifdef __unix__
    #include <sys/mman.h>
    #include <sys/stat.h>
    #include <fcntl.h>
    #include <unistd.h>
#endif

#endif // PLATFORM_UNIX_FS_UNIX_H
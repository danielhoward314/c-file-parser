#ifndef PLATFORM_FS_H
#define PLATFORM_FS_H

#include <stddef.h>

typedef struct FileMapping {
    void   *data;
    size_t  size;
} FileMapping;

int fs_map_file(const char *path, FileMapping *out);
void fs_unmap_file(FileMapping *mapping);

#endif // PLATFORM_FS_H

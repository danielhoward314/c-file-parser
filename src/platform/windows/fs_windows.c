#include "platform/windows/fs_windows.h"
#include "platform/fs.h"

int fs_map_file(const char *path, FileMapping *out) {
    HANDLE file = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ,
                              NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE) return -1;

    LARGE_INTEGER size;
    GetFileSizeEx(file, &size);

    HANDLE mapping = CreateFileMapping(file, NULL, PAGE_READONLY, 0, 0, NULL);
    if (!mapping) {
        CloseHandle(file);
        return -1;
    }

    void *data = MapViewOfFile(mapping, FILE_MAP_READ, 0, 0, 0);
    CloseHandle(mapping);
    CloseHandle(file);

    if (!data) return -1;

    out->data = data;
    out->size = (size_t)size.QuadPart;
    return 0;
}

void fs_unmap_file(FileMapping *m) {
    UnmapViewOfFile(m->data);
}

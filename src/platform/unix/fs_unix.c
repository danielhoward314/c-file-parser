#include <platform/fs.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>

int fs_map_file(const char *path, FileMapping *out) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) return -1;

    struct stat st;
    if (fstat(fd, &st) < 0) {
        close(fd);
        return -1;
    }

    if (st.st_size < 0) {
        close(fd);
        return -1;
    }
    void *data = mmap(NULL, (size_t)st.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
    close(fd);

    if (data == MAP_FAILED) return -1;

    out->data = data;
    out->size = (size_t)st.st_size;
    return 0;
}

void fs_unmap_file(FileMapping *m) {
    munmap(m->data, m->size);
}

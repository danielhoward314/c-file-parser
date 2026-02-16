#include <stdio.h>
#include "format/format.h"
#include "output/output.h"
#include "platform/fs.h"

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "usage: %s <file>\n", argv[0]);
        return 1;
    }

    FileMapping fm;
    if (fs_map_file(argv[1], &fm) != 0) {
        perror("fs_map_file");
        return 1;
    }

    Output out = stdout_output();
    FileFormat *fmt = detect_format(fm.data, fm.size);

    if (!fmt) {
        fprintf(stderr, "Unknown file format\n");
        return 1;
    }

    if (fmt->parse(fm.data, fm.size, &out) != 0) {
        return 1;
    }
    fs_unmap_file(&fm);
    return 0;
}

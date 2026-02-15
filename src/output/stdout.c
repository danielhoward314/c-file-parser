#include <stdio.h>
#include "output/output.h"

static void stdout_write(Output *out, const char *s) {
    (void)out;
    fputs(s, stdout);
}

Output stdout_output(void) {
    return (Output){ .write = stdout_write };
}

void output_printf(Output *out, const char *fmt, ...) {
    char buf[1024];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    out->write(out, buf);
}

#ifndef OUTPUT_H
#define OUTPUT_H

#include <stdarg.h>

typedef struct Output {
    void (*write)(struct Output *, const char *s);
} Output;

void output_printf(Output *out, const char *fmt, ...);
Output stdout_output(void);

#endif // OUTPUT_H
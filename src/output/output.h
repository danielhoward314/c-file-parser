#ifndef OUTPUT_H
#define OUTPUT_H

#include <stdarg.h>

#if defined(__GNUC__) || defined(__clang__)
    #define PRINTF_LIKE(fmt_index, first_arg) \
        __attribute__((format(printf, fmt_index, first_arg)))
#else
    #define PRINTF_LIKE(fmt_index, first_arg)
#endif


typedef struct Output {
    void (*write)(struct Output *, const char *s);
} Output;

void output_printf(Output *out, const char *fmt, ...)
    PRINTF_LIKE(2, 3);
Output stdout_output(void);

#endif // OUTPUT_H

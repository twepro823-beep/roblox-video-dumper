#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdarg.h>
#include <sys/prctl.h>

typedef int (*prctl_fn)(int, unsigned long, unsigned long, unsigned long, unsigned long);

/* Intercept prctl(PR_SET_DUMPABLE, 0) so Main stays dumpable by uid 1000. */
int prctl(int option, ...) {
    va_list ap;
    va_start(ap, option);
    unsigned long arg2 = va_arg(ap, unsigned long);
    unsigned long arg3 = va_arg(ap, unsigned long);
    unsigned long arg4 = va_arg(ap, unsigned long);
    unsigned long arg5 = va_arg(ap, unsigned long);
    va_end(ap);

    if (option == PR_SET_DUMPABLE && arg2 == 0) {
        return 0;
    }

    prctl_fn real_prctl = (prctl_fn)dlsym(RTLD_NEXT, "prctl");
    if (!real_prctl) {
        return -1;
    }
    return real_prctl(option, arg2, arg3, arg4, arg5);
}

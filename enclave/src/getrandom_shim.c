/*
 * Copyright (c) Privasys. All rights reserved.
 * Licensed under the GNU Affero General Public License v3.0.
 *
 * getrandom_shim.c — The getrandom system call inside SGX, for the getrandom
 * crate's Linux backend and for AWS-LC (rand_extra/urandom.c).
 *
 * Both call syscall(SYS_getrandom) and keep a /dev/urandom fallback that does
 * not work inside an SGX enclave.
 *
 *   - syscall(): with SYS_getrandom (318), fills the buffer from the SGX
 *     SDK's sgx_read_rand() (RDRAND with retries), the enclave's only
 *     trustable entropy source. A zero-length request answers 0, as the
 *     kernel does. A failure aborts the enclave: it never answers ENOSYS,
 *     which both callers would read as "no getrandom" and fall back.
 *   - open, read, poll: only on those /dev/urandom fallbacks, which the
 *     rule above makes unreachable, so reaching one aborts.
 *
 * Keep the probe behaviour: the getrandom crate probes with a zero-length
 * request once and caches the answer; anything but ENOSYS or EPERM keeps it
 * on this syscall (tests/shims/probe_test.c pins it).
 */

#include <stddef.h>
#include <stdarg.h>
#include <stdint.h>
#include <sgx_trts.h>    /* sgx_read_rand() — trusted RDRAND from the SGX SDK */

extern void abort(void) __attribute__((noreturn));

/* x86-64 syscall numbers */
#define SYS_getrandom 318

/* errno values */
#define ENOSYS 38
#define EINVAL 22

/* Thread-local errno (getrandom reads this via libc::*__errno_location) */
static __thread int shim_errno;

int *__errno_location(void) {
    return &shim_errno;
}

/*
 * Minimal syscall() — only SYS_getrandom is implemented.
 * Signature: long syscall(long number, ...)
 *
 * For SYS_getrandom the kernel prototype is:
 *   ssize_t getrandom(void *buf, size_t buflen, unsigned int flags);
 *
 * Delegates to sgx_read_rand(), the SGX SDK's audited entropy function
 * that wraps RDRAND with proper retry logic inside the trusted runtime.
 */
long syscall(long number, ...) {
    if (number == SYS_getrandom) {
        va_list ap;
        va_start(ap, number);
        void  *buf  = va_arg(ap, void *);
        size_t len  = va_arg(ap, size_t);
        /* unsigned int flags = */ va_arg(ap, unsigned int);
        va_end(ap);

        /* The kernel answers a zero-length request with 0. */
        if (len == 0) {
            return 0;
        }
        if (!buf) {
            abort();
        }

        /* A failure aborts. Returning ENOSYS would read as "no getrandom"
         * and send AWS-LC (rand_extra/urandom.c init_try_getrandom_once) and
         * the getrandom crate to their /dev/urandom fallback. */
        if (sgx_read_rand((unsigned char *)buf, len) != 0 /*SGX_SUCCESS*/) {
            abort();
        }

        return (long)len;
    }

    /* All other syscalls: not supported inside SGX */
    shim_errno = ENOSYS;
    return -1;
}

/* ---- Dead-code stubs required by the linker but never called ---- */

/* open/read/poll are only on the /dev/urandom fallback paths, which the
 * syscall above makes unreachable: reaching them aborts (B3 condition c). */
int open(const char *path, int flags, ...) {
    (void)path; (void)flags;
    abort();
}

long read(int fd, void *buf, size_t count) {
    (void)fd; (void)buf; (void)count;
    abort();
}

int close(int fd) {
    (void)fd;
    return 0;
}

int poll(void *fds, unsigned long nfds, int timeout) {
    (void)fds; (void)nfds; (void)timeout;
    abort();
}

/* pthread_mutex_lock/unlock: real locks now, in awslc_libc_shim.c. The no-op
 * versions that were here raced under several TCS threads (AWS-LC's
 * g_destructors_lock, the getrandom crate's file fallback). */

int __xpg_strerror_r(int errnum, char *buf, size_t buflen) {
    (void)errnum;
    if (buf && buflen > 0) {
        buf[0] = '\0';
    }
    return 0;
}

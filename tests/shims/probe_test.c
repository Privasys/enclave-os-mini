/*
 * Copyright (c) Privasys. All rights reserved.
 * Licensed under the GNU Affero General Public License v3.0.
 *
 * Host test for enclave/src/getrandom_shim.c, run by tests/shims/run.sh.
 * The shim is compiled for the host against a fake sgx_read_rand.
 *
 * What it pins (plan B3, Security's conditions):
 *   - the getrandom crate's one-time probe (a zero-length request) never gets
 *     ENOSYS or EPERM, so the crate stays on the syscall and never selects its
 *     /dev/urandom fallback;
 *   - a request is filled from sgx_read_rand;
 *   - a failed sgx_read_rand aborts instead of answering ENOSYS;
 *   - the /dev/urandom fallback stubs (open, read, poll) abort.
 */

#include <signal.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#define SYS_GETRANDOM 318
#define SHIM_ENOSYS 38
#define SHIM_EPERM 1

extern long syscall(long number, ...);
extern int *__errno_location(void);
extern int open(const char *path, int flags, ...);
extern long read(int fd, void *buf, size_t count);
extern int poll(void *fds, unsigned long nfds, int timeout);

static int fake_fails;

/* The SDK's sgx_read_rand, faked: fills with a pattern, or fails. */
int sgx_read_rand(unsigned char *buf, size_t len) {
    if (fake_fails) {
        return 1;
    }
    memset(buf, 0xA5, len);
    return 0;
}

static int failures;

static void check(int ok, const char *what) {
    printf("%s %s\n", ok ? "ok  " : "FAIL", what);
    if (!ok) {
        failures++;
    }
}

/* Runs fn in a child and reports whether it died of SIGABRT. */
static int aborts(void (*fn)(void)) {
    pid_t pid = fork();
    if (pid == 0) {
        fn();
        _exit(0);
    }
    int status = 0;
    waitpid(pid, &status, 0);
    return WIFSIGNALED(status) && WTERMSIG(status) == SIGABRT;
}

static void failing_read_rand(void) {
    unsigned char b[8];
    fake_fails = 1;
    syscall(SYS_GETRANDOM, b, sizeof b, 0);
}
static void call_open(void) { open("/dev/urandom", 0); }
static void call_read(void) { char b[4]; if (read(3, b, sizeof b)) {} }
static void call_poll(void) { poll(NULL, 0, 0); }

int main(void) {
    /* The getrandom crate's probe: getrandom_syscall(&mut []), GRND_NONBLOCK. */
    *__errno_location() = 0;
    long r = syscall(SYS_GETRANDOM, NULL, (size_t)0, 1u);
    int e = *__errno_location();
    check(r == 0, "zero-length probe answers 0");
    check(!(r < 0 && (e == SHIM_ENOSYS || e == SHIM_EPERM)),
          "probe never reads as ENOSYS or EPERM (the crate keeps the syscall)");

    unsigned char b[32];
    memset(b, 0, sizeof b);
    r = syscall(SYS_GETRANDOM, b, sizeof b, 0u);
    check(r == (long)sizeof b && b[0] == 0xA5 && b[31] == 0xA5,
          "a request is filled from sgx_read_rand");

    *__errno_location() = 0;
    r = syscall(39 /* getpid */);
    check(r == -1 && *__errno_location() == SHIM_ENOSYS, "other syscalls answer ENOSYS");

    check(aborts(failing_read_rand), "a failed sgx_read_rand aborts");
    check(aborts(call_open), "open aborts");
    check(aborts(call_read), "read aborts");
    check(aborts(call_poll), "poll aborts");

    if (failures) {
        printf("%d check(s) failed\n", failures);
        return 1;
    }
    printf("all checks passed\n");
    return 0;
}

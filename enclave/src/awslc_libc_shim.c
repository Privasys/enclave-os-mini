/*
 * Copyright (c) Privasys. All rights reserved.
 * Licensed under the GNU Affero General Public License v3.0.
 *
 * awslc_libc_shim.c: the C library symbols AWS-LC (aws-lc-sys 0.47.0) links
 * against and the enclave does not have. No cryptographic code.
 *
 * AWS-LC is compiled against glibc headers, so every type here is glibc's
 * layout on x86_64, never the enclave tlibc one:
 *   pthread_once_t = int (PTHREAD_ONCE_INIT 0), pthread_key_t = unsigned int,
 *   pthread_rwlock_t = 56 bytes, zero-initialised by PTHREAD_RWLOCK_INITIALIZER.
 * AWS-LC keeps its locks in a padded union and asserts the size (thread.h,
 * thread_pthread.c), so a 4-byte state word at the start is enough.
 *
 * Rule (Security, B3 condition c): a stub on or near an entropy path aborts.
 * Only sysconf and stat return an error, because AWS-LC then treats fork and
 * VM-snapshot detection as unsupported and re-randomizes every DRBG state that
 * is not freshly seeded (crypto/fipsmodule/rand/rand.c,
 * rand_check_ctr_drbg_uniqueness). Snapshot detection being unsupported is
 * correct here: SGX enclave memory cannot be snapshotted and resumed.
 */

#include <stddef.h>
#include <stdint.h>

extern void abort(void) __attribute__((noreturn));
extern int *__errno_location(void);

#define SHIM_EAGAIN 11
#define SHIM_ENOENT 2

static inline void cpu_relax(void) { __builtin_ia32_pause(); }

/* Concurrency: the enclave serves everything on one thread (ecall_run's event
 * loop; ecall_shutdown only drops the ingress server under the state mutex).
 * These locks were stress-tested on SGX hardware on that design (plan B3).
 * Raising TCSNum, adding an ecall that does TLS or crypto, or spawning a
 * thread needs the multi-TCS AWS-LC stress first (plan B3). */

/* ---- pthread_once: glibc int, 0 = not run, 1 = running, 2 = done ---- */
int pthread_once(int *once, void (*fn)(void)) {
    int expected = 0;
    if (__atomic_compare_exchange_n(once, &expected, 1, 0,
                                    __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
        fn();
        __atomic_store_n(once, 2, __ATOMIC_RELEASE);
        return 0;
    }
    while (__atomic_load_n(once, __ATOMIC_ACQUIRE) != 2) {
        cpu_relax();
    }
    return 0;
}

/* ---- pthread_mutex: one state word in glibc's 40-byte pthread_mutex_t,
 * zero-initialised by PTHREAD_MUTEX_INITIALIZER. Users: AWS-LC's
 * g_destructors_lock (thread_pthread.c) and the getrandom crate's file
 * fallback (unreachable here). ---- */
typedef struct { int32_t state; } shim_mutex;
_Static_assert(sizeof(shim_mutex) <= 40, "fits glibc pthread_mutex_t");

int pthread_mutex_lock(void *m) {
    shim_mutex *x = (shim_mutex *)m;
    for (;;) {
        int32_t s = 0;
        if (__atomic_compare_exchange_n(&x->state, &s, 1, 0,
                                        __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) {
            return 0;
        }
        cpu_relax();
    }
}

int pthread_mutex_unlock(void *m) {
    shim_mutex *x = (shim_mutex *)m;
    if (__atomic_load_n(&x->state, __ATOMIC_RELAXED) != 1) {
        abort(); /* unlock of a mutex nobody holds */
    }
    __atomic_store_n(&x->state, 0, __ATOMIC_RELEASE);
    return 0;
}

/* ---- pthread_rwlock: one state word, -1 = writer, n >= 0 = readers ---- */
typedef struct { int32_t state; } shim_rwlock;
_Static_assert(sizeof(shim_rwlock) <= 56, "fits glibc pthread_rwlock_t");

int pthread_rwlock_init(void *l, const void *attr) {
    (void)attr;
    __atomic_store_n(&((shim_rwlock *)l)->state, 0, __ATOMIC_RELEASE);
    return 0;
}

int pthread_rwlock_destroy(void *l) {
    (void)l;
    return 0;
}

int pthread_rwlock_rdlock(void *l) {
    shim_rwlock *r = (shim_rwlock *)l;
    for (;;) {
        int32_t s = __atomic_load_n(&r->state, __ATOMIC_ACQUIRE);
        if (s >= 0 && __atomic_compare_exchange_n(&r->state, &s, s + 1, 0,
                                                  __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) {
            return 0;
        }
        cpu_relax();
    }
}

int pthread_rwlock_wrlock(void *l) {
    shim_rwlock *r = (shim_rwlock *)l;
    for (;;) {
        int32_t s = 0;
        if (__atomic_compare_exchange_n(&r->state, &s, -1, 0,
                                        __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) {
            return 0;
        }
        cpu_relax();
    }
}

int pthread_rwlock_unlock(void *l) {
    shim_rwlock *r = (shim_rwlock *)l;
    int32_t s = __atomic_load_n(&r->state, __ATOMIC_RELAXED);
    if (s == -1) {
        __atomic_store_n(&r->state, 0, __ATOMIC_RELEASE);
    } else if (s > 0) {
        __atomic_fetch_sub(&r->state, 1, __ATOMIC_RELEASE);
    } else {
        abort(); /* unlock of a lock nobody holds */
    }
    return 0;
}

/* ---- thread-specific data: glibc unsigned int keys ----
 * Destructors are not run: enclave threads (TCS) are reused and never exit
 * while the enclave lives, so AWS-LC's per-thread state lives as long as the
 * enclave does. */
#define SHIM_MAX_KEYS 16
static unsigned int shim_next_key;
static __thread void *shim_tls[SHIM_MAX_KEYS];

int pthread_key_create(unsigned int *key, void (*destructor)(void *)) {
    (void)destructor;
    unsigned int k = __atomic_fetch_add(&shim_next_key, 1, __ATOMIC_ACQ_REL);
    if (k >= SHIM_MAX_KEYS) {
        return SHIM_EAGAIN;
    }
    *key = k;
    return 0;
}

void *pthread_getspecific(unsigned int key) {
    if (key >= SHIM_MAX_KEYS) {
        abort();
    }
    return shim_tls[key];
}

int pthread_setspecific(unsigned int key, const void *value) {
    if (key >= SHIM_MAX_KEYS) {
        abort();
    }
    shim_tls[key] = (void *)value;
    return 0;
}

/* ---- error paths: AWS-LC calls these only on its way to abort() ---- */
void *stderr = 0;

void __assert_fail(const char *a, const char *f, unsigned int l, const char *fn) {
    (void)a; (void)f; (void)l; (void)fn;
    abort();
}

void perror(const char *s) {
    (void)s;
    abort();
}

int __fprintf_chk(void *f, int flag, const char *fmt, ...) {
    (void)f; (void)flag; (void)fmt;
    abort();
}

/* ---- CPU feature override: OPENSSL_ia32cap is never set in the enclave ----
 * cpu_intel.c OPENSSL_cpuid_setup: getenv NULL -> features from CPUID alone. */
char *getenv(const char *name) {
    (void)name;
    return NULL;
}

/* glibc 2.38+ headers (the build image is ubuntu:24.04) name sscanf and
 * strtol __isoc23_*. With older headers AWS-LC would ask for the plain names
 * and the link would fail, never pass silently. */
int __isoc23_sscanf(const char *s, const char *fmt, ...) {
    (void)s; (void)fmt;
    abort();
}

long __isoc23_strtol(const char *s, char **e, int b) {
    (void)s; (void)e; (void)b;
    abort();
}

/* ---- /dev/urandom fallback and its backoff: unreachable, because the
 * getrandom shim either fills the buffer or aborts (rand_extra/urandom.c). */
int fcntl(int fd, int cmd, ...) {
    (void)fd; (void)cmd;
    abort();
}

int ioctl(int fd, unsigned long req, ...) {
    (void)fd; (void)req;
    abort();
}

int nanosleep(const void *req, void *rem) {
    (void)req; (void)rem;
    abort();
}

unsigned long getauxval(unsigned long type) {
    (void)type;
    abort();
}

/* ---- fork and VM-snapshot detection: report unsupported ----
 * ube/fork_ube_detect.c init_fork_detect: page_size <= 0 -> unsupported.
 * ube/vm_ube_detect.c do_sysgenid_init: stat() != 0 -> unsupported. */
long sysconf(int name) {
    (void)name;
    return -1;
}

int stat(const char *path, void *buf) {
    (void)path; (void)buf;
    *__errno_location() = SHIM_ENOENT;
    return -1;
}

void *mmap(void *a, size_t l, int p, int f, int fd, long o) {
    (void)a; (void)l; (void)p; (void)f; (void)fd; (void)o;
    abort();
}

int munmap(void *a, size_t l) {
    (void)a; (void)l;
    abort();
}

int madvise(void *a, size_t l, int adv) {
    (void)a; (void)l; (void)adv;
    abort();
}

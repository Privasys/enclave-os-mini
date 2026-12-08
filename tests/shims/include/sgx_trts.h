/* Host stand-in for the SGX SDK header, used only by tests/shims. */
#ifndef SHIM_TEST_SGX_TRTS_H
#define SHIM_TEST_SGX_TRTS_H
#include <stddef.h>
int sgx_read_rand(unsigned char *buf, size_t len);
#endif

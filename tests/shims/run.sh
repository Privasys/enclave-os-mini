#!/usr/bin/env bash
# Host test of the enclave's getrandom shim (plan B3). Linux, any C compiler.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT
${CC:-cc} -O1 -Wall -Wno-builtin-declaration-mismatch \
    -I "$here/include" \
    "$root/enclave/src/getrandom_shim.c" "$here/probe_test.c" \
    -o "$out/probe_test"
"$out/probe_test"

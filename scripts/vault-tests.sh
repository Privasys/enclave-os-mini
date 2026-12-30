#!/usr/bin/env bash
# Copyright (c) Privasys. All rights reserved.
# Licensed under the GNU Affero General Public License v3.0. See LICENSE file for details.
#
# Runs the vault crate's tests on a plain Linux machine, without SGX.
#
#   scripts/vault-tests.sh [cargo test arguments]
#
# The vault depends on enclave-os-egress, which takes sgx_types from the
# enclave's sysroot. A host has no such sysroot, so the tests run on a copy of
# the tree in which egress names sgx_types as a dependency, at the commit
# enclave/Cargo.lock pins. The tree itself is not changed. The other
# dependencies start from the enclave's lockfile too.
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
lock="$root/enclave/Cargo.lock"

source_line=$(tr -d '\r' < "$lock" | grep -A3 '^name = "sgx_types"$' | sed -n 's/^source = "git+\(.*\)"$/\1/p')
sdk_url=${source_line%%[?#]*}
sdk_rev=${source_line##*#}
if ! [[ "$sdk_url" == https://* && "$sdk_rev" =~ ^[0-9a-f]{40}$ ]]; then
    echo "no pinned sgx_types source in $lock (found: '$source_line')" >&2
    exit 1
fi

copy=$(mktemp -d)
trap 'rm -rf "$copy"' EXIT
tar -C "$root" --exclude=./.git --exclude=target --exclude='./build*' -cf - . | tar -C "$copy" -xf -

egress="$copy/crates/enclave-os-egress/Cargo.toml"
if [ "$(grep -c '^\[dependencies\]' "$egress")" != 1 ]; then
    echo "expected one [dependencies] section in the egress crate's Cargo.toml" >&2
    exit 1
fi
sed -i "s|^\[dependencies\]|&\nsgx_types = { git = \"$sdk_url\", rev = \"$sdk_rev\" }|" "$egress"

cp "$lock" "$copy/crates/enclave-os-vault/Cargo.lock"

echo "sgx_types: $sdk_url at $sdk_rev"
cd "$copy/crates/enclave-os-vault"
cargo test --features mock "$@"

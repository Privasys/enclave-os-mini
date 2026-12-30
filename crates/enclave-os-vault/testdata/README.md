# Test vectors

The vault's own code writes these files, and its tests check that the code still produces them. Other repositories keep copies and test their own code against them.

**If you change a file here, update every copy and the pinned commit in that repository's CI, in one change per repository.** The CI there fails when a copy differs from the file at the pinned commit. It cannot notice that this directory has moved on.

| File | Copies |
|---|---|
| `v2_vectors.json` | enclave-vaults-client `go/vault/testdata/v2_vectors.json`; identity-platform `idp/internal/vaultbinding/testdata/binding_vectors.json` |
| `app_approval_vectors.json` | enclave-vaults-client `go/vault/testdata/app_approval_vectors.json`; identity-platform `idp/internal/vaultbinding/testdata/app_approval_vectors.json` and `wallet/src/__tests__/fixtures/app-approval-vectors.json` |
| `credential_vectors.json` | enclave-vaults-client `go/vault/testdata/credential_vectors.json` |
| `holder_vectors.json` | identity-platform `wallet/src/__tests__/fixtures/vault-holder-vectors.json` |

The pins (`VAULT_COMMIT`) are in enclave-vaults-client `.github/workflows/test.yml`, and in identity-platform `.github/workflows/build-idp.yaml` and `.github/workflows/build-wallet.yaml`, which move together.

`crates/enclave-os-wasm/src/vaultkey.rs` also repeats the `billing_id_implicit_v0` values of `v2_vectors.json`.

To write the files again: `cargo test --features mock -- --ignored write_` in a tree prepared as `scripts/vault-tests.sh` does.

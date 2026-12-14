// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE file for details.

//! Host-side tests of the vault's narrowed carry (crates/enclave-os-vault
//! narrow.rs), of the servers that confirm a TEE principal (tee_servers.rs)
//! and of who may change which policy field (mutability.rs).
//! The vault crate itself builds only for SGX, so this crate
//! compiles its policy types and the narrowing rules on the host, unchanged.

#[allow(dead_code)]
#[path = "../../../crates/enclave-os-vault/src/types.rs"]
pub mod types;

#[path = "../../../crates/enclave-os-vault/src/narrow.rs"]
pub mod narrow;

#[path = "../../../crates/enclave-os-vault/src/tee_servers.rs"]
pub mod tee_servers;

#[path = "../../../crates/enclave-os-vault/src/mutability.rs"]
pub mod mutability;

#[path = "../../../crates/enclave-os-vault/src/anchor_state.rs"]
pub mod anchor_state;

#[path = "../../../crates/enclave-os-vault/src/carry_freeze.rs"]
pub mod carry_freeze;

/// Binding v2 ops minted by privasys.id for other verifiers (for example
/// `av_genesis`, verified by an attribute verifier group) bind no vault
/// operation. The vault rebuilds the binding text from the op of the request
/// it is serving, `OpBindingV2::op`, a `&'static str` set only by the vault's
/// own code, so a token's op can match only an op the vault names itself.
/// These checks keep that so: the type stays static, the check rebuilds from
/// it, and no vault code (tests aside) names another verifier's op.
#[cfg(test)]
mod binding_ops {
    use std::path::Path;

    const OTHER_VERIFIER_OPS: [&str; 1] = ["av_genesis"];

    fn vault_src() -> std::path::PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../crates/enclave-os-vault/src")
    }

    /// The file up to its tests.
    fn code(text: &str) -> &str {
        text.split("#[cfg(test)]").next().unwrap_or("")
    }

    #[test]
    fn the_op_of_a_binding_is_static_and_the_check_rebuilds_from_it() {
        let policy = std::fs::read_to_string(vault_src().join("policy.rs")).unwrap();
        let policy = code(&policy);
        assert!(policy.contains("pub op: &'static str,"), "OpBindingV2::op must stay a &'static str");
        let check = policy
            .split("fn check_binding_v2(")
            .nth(1)
            .expect("check_binding_v2 is in policy.rs");
        let check = check.split("\nfn ").next().unwrap();
        let text_call = check.split("binding_v2_text(").nth(1).expect("the check rebuilds the text");
        let args: Vec<&str> = text_call.split(',').map(str::trim).collect();
        assert_eq!(args[1], "v2.op", "the text is rebuilt from the request's op");
        assert!(check.contains("vault_op_v2(&text) != vault_op"), "and compared with the token's vault_op");
    }

    #[test]
    fn no_vault_code_names_another_verifiers_op() {
        for entry in std::fs::read_dir(vault_src()).unwrap() {
            let path = entry.unwrap().path();
            let name = path.file_name().unwrap().to_string_lossy().to_string();
            if !name.ends_with(".rs") || name.ends_with("_tests.rs") || name.ends_with("_vectors.rs") {
                continue;
            }
            let text = std::fs::read_to_string(&path).unwrap();
            for op in OTHER_VERIFIER_OPS {
                assert!(!code(&text).contains(op), "{name} names {op}");
            }
        }
    }
}

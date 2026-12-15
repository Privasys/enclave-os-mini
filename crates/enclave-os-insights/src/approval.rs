// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE file for details.

//! Whether an app's insights block is approved by its owner (plan section 11,
//! item 1b). A precompiled component keeps no custom sections, so the block
//! comes with the load and is attested at the per-app OID 4.4 (always present:
//! the block's digest, or the "off" digest). The owner approves it by promoting
//! a key profile that requires that 4.4 next to the code digest at 4.2.
//!
//! Insights is on only when the app's own key policy (the vault's attested
//! answer) requires 4.4 equal to this block's digest. The off value never
//! needs the owner; the on value always does.

use aws_lc_rs::digest;

/// The per-app OID carrying the insights digest.
pub const INSIGHTS_OID: &str = "1.3.6.1.4.1.65230.4.4";
/// The per-app OID carrying the code digest (SHA-256 of the cwasm).
pub const CODE_OID: &str = "1.3.6.1.4.1.65230.4.2";
/// Hashed to make the digest stamped when insights is off.
pub const OFF_MARKER: &[u8] = b"privasys-insights-off/v1";
/// Prefixed to a block's bytes before hashing, so no block can digest to the
/// off value.
pub const BLOCK_PREFIX: &[u8] = b"privasys-insights-block/v1\n";

/// SHA-256(`privasys-insights-block/v1\n` || raw block bytes), or
/// SHA-256(`privasys-insights-off/v1`) when there is no block (absent or empty).
pub fn digest_of(block: Option<&[u8]>) -> [u8; 32] {
    let d = match block.filter(|b| !b.is_empty()) {
        Some(b) => {
            let mut c = digest::Context::new(&digest::SHA256);
            c.update(BLOCK_PREFIX);
            c.update(b);
            c.finish()
        }
        None => digest::digest(&digest::SHA256, OFF_MARKER),
    };
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    out
}

/// One TEE profile of the app's key policy, as the vault returned it: its
/// required OIDs, values as lower-case hex.
#[derive(Clone, Debug, Default)]
pub struct Profile {
    pub required_oids: Vec<(String, String)>,
}

impl Profile {
    fn oid(&self, oid: &str) -> Option<&str> {
        self.required_oids.iter().find(|(o, _)| o == oid).map(|(_, v)| v.as_str())
    }
}

/// What the load does.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Decision {
    /// Insights on: stamp this block's digest.
    On([u8; 32]),
    /// Insights off: stamp the off digest. The reason is logged.
    Off(&'static str),
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Decide from the key policy's TEE profiles (`None`: the app has no vault
/// key, so no owner-approved profile), the cwasm's digest and the block sent
/// with the load. `Err` refuses the load, naming the cause.
pub fn decide(profiles: Option<&[Profile]>, code_digest: &[u8; 32], block: Option<&[u8]>) -> Result<Decision, String> {
    let block = block.filter(|b| !b.is_empty());
    let Some(profiles) = profiles else {
        return Ok(Decision::Off("the app has no vault key, so no owner-approved profile"));
    };
    let code = hex(code_digest);
    let mine: Vec<&Profile> = profiles.iter().filter(|p| p.oid(CODE_OID).is_some_and(|v| v.eq_ignore_ascii_case(&code))).collect();
    let mut wanted: Vec<String> = mine.iter().filter_map(|p| p.oid(INSIGHTS_OID)).map(|v| v.to_ascii_lowercase()).collect();
    wanted.sort();
    wanted.dedup();
    let on = hex(&digest_of(block));
    let off = hex(&digest_of(None));
    match wanted.as_slice() {
        [] => Ok(Decision::Off(if block.is_some() {
            "an insights block came with the load but the owner's profile does not approve one"
        } else {
            "no insights block"
        })),
        [w] if *w == on && block.is_some() => Ok(Decision::On(digest_of(block))),
        [w] if *w == off && block.is_none() => Ok(Decision::Off("the owner's profile approves insights off")),
        [_] => Err("insights: the owner's profile approves another insights block than the one loaded; the load is refused".into()),
        _ => Err("insights: the key policy approves this code with more than one insights block; the load is refused".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CODE: [u8; 32] = [0xab; 32];

    fn profile(code: &[u8; 32], insights: Option<[u8; 32]>) -> Profile {
        let mut req = vec![(CODE_OID.to_string(), hex(code)), ("1.3.6.1.4.1.65230.4.1".to_string(), "00".repeat(16))];
        if let Some(i) = insights {
            req.push((INSIGHTS_OID.to_string(), hex(&i)));
        }
        Profile { required_oids: req }
    }

    #[test]
    fn digests_are_of_the_raw_bytes_or_the_off_marker() {
        assert_eq!(digest_of(None), digest_of(Some(b"")));
        assert_ne!(digest_of(None), digest_of(Some(b"{}")));
        assert_eq!(hex(&digest_of(None)).len(), 64);
        // A block made of the off label itself does not digest to off.
        assert_ne!(digest_of(Some(OFF_MARKER)), digest_of(None));
        // Fixed vectors, for the builder and the control plane.
        assert_eq!(hex(&digest_of(None)), hex(digest::digest(&digest::SHA256, b"privasys-insights-off/v1").as_ref()));
        assert_eq!(hex(&digest_of(Some(b"{}"))), hex(digest::digest(&digest::SHA256, b"privasys-insights-block/v1\n{}").as_ref()));
    }

    #[test]
    fn a_block_without_the_owners_approval_runs_off() {
        let p = [profile(&CODE, None)];
        assert!(matches!(decide(Some(&p), &CODE, Some(b"{\"vocabulary\":1}")), Ok(Decision::Off(_))));
        assert!(matches!(decide(Some(&p), &CODE, None), Ok(Decision::Off(_))));
    }

    #[test]
    fn the_approved_block_runs_on() {
        let b = b"{\"vocabulary\":1}";
        let p = [profile(&CODE, Some(digest_of(Some(b))))];
        assert_eq!(decide(Some(&p), &CODE, Some(b)), Ok(Decision::On(digest_of(Some(b)))));
    }

    #[test]
    fn another_block_or_a_mismatched_off_refuses() {
        let p = [profile(&CODE, Some(digest_of(Some(b"{\"vocabulary\":2}"))))];
        assert!(decide(Some(&p), &CODE, Some(b"{\"vocabulary\":1}")).is_err(), "another block");
        assert!(decide(Some(&p), &CODE, None).is_err(), "approved on, loaded without a block");
        let off = [profile(&CODE, Some(digest_of(None)))];
        assert!(decide(Some(&off), &CODE, Some(b"{\"vocabulary\":1}")).is_err(), "approved off, loaded with a block");
        assert!(matches!(decide(Some(&off), &CODE, None), Ok(Decision::Off(_))));
    }

    #[test]
    fn two_approvals_of_this_code_with_different_blocks_refuse() {
        let p = [profile(&CODE, Some(digest_of(Some(b"a")))), profile(&CODE, Some(digest_of(Some(b"b"))))];
        assert!(decide(Some(&p), &CODE, Some(b"a")).is_err());
        // The same block approved twice is not ambiguous.
        let same = [profile(&CODE, Some(digest_of(Some(b"a")))), profile(&CODE, Some(digest_of(Some(b"a"))))];
        assert!(matches!(decide(Some(&same), &CODE, Some(b"a")), Ok(Decision::On(_))));
    }

    #[test]
    fn profiles_of_other_code_do_not_count_and_no_key_means_off() {
        let other = [profile(&[0xcd; 32], Some(digest_of(Some(b"a"))))];
        assert!(matches!(decide(Some(&other), &CODE, Some(b"a")), Ok(Decision::Off(_))));
        assert!(matches!(decide(None, &CODE, Some(b"a")), Ok(Decision::Off(_))));
    }
}

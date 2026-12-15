// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE file for details.

//! The closed vocabulary an app declares (plan section 3): every label a count
//! can carry is an index into one of these lists, so a count can never hold a
//! person, an email or a record id.

use std::collections::BTreeMap;

use serde::Deserialize;

/// Most routes (functions or tools) a block may list; others count as `other`.
pub const MAX_ROUTES: usize = 128;
/// Most dimensions a block may declare.
pub const MAX_DIMENSIONS: usize = 4;
/// Most values per dimension, and per event list.
pub const MAX_VALUES: usize = 32;
/// Rows per slot when the block does not say.
pub const DEFAULT_ROWS_PER_SLOT: u32 = 1_000;
/// Most rows per slot.
pub const MAX_ROWS_PER_SLOT: u32 = 20_000;

/// The `insights` block as it is written in the app's manifest or frozen
/// configuration. Unknown fields are refused.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Block {
    vocabulary: u32,
    #[serde(default)]
    routes: Vec<String>,
    #[serde(default)]
    dimensions: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    events: Option<Events>,
    /// Page beacons: accepted in the block for the shared shape, never used on
    /// Mini (plan section 11.6).
    #[serde(default)]
    beacon: bool,
    #[serde(default)]
    rows_per_slot: Option<u32>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct Events {
    #[serde(default)]
    kinds: Vec<String>,
    #[serde(default)]
    actions: Vec<String>,
    #[serde(default)]
    outcomes: Vec<String>,
}

/// A checked vocabulary. Indexes into its lists are what rows store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Vocabulary {
    /// The app's version number for these lists; counts of different
    /// vocabularies are never merged.
    pub version: u32,
    pub routes: Vec<String>,
    /// Dimension names in declaration order, each with its values.
    pub dimensions: Vec<(String, Vec<String>)>,
    pub kinds: Vec<String>,
    pub actions: Vec<String>,
    pub outcomes: Vec<String>,
    pub rows_per_slot: u32,
}

/// `^[a-z][a-z0-9-]{0,39}$`
pub fn is_word(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 40
        && b[0].is_ascii_lowercase()
        && b.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
}

fn check_list(what: &str, list: &[String], max: usize) -> Result<(), String> {
    if list.len() > max {
        return Err(format!("insights: {what} lists {} values, at most {max}", list.len()));
    }
    for (i, v) in list.iter().enumerate() {
        if !is_word(v) {
            return Err(format!("insights: {what}[{i}] is not a word (^[a-z][a-z0-9-]{{0,39}}$)"));
        }
        if list[..i].contains(v) {
            return Err(format!("insights: {what} names {v:?} twice"));
        }
    }
    Ok(())
}

impl Vocabulary {
    /// Parse and check an `insights` block (JSON). Every value must follow the
    /// word rule and every list stay within its limit; anything else refuses
    /// the whole block, so insights stays off rather than count loosely.
    pub fn parse(json: &[u8]) -> Result<Vocabulary, String> {
        let b: Block = serde_json::from_slice(json).map_err(|e| format!("insights: {e}"))?;
        // Mini serves no browser pages: a block asking for beacons is still
        // accepted (the shape is shared with TDX), and beacons stay off.
        let _ = b.beacon;
        check_list("routes", &b.routes, MAX_ROUTES)?;
        if b.dimensions.len() > MAX_DIMENSIONS {
            return Err(format!("insights: {} dimensions, at most {MAX_DIMENSIONS}", b.dimensions.len()));
        }
        let mut dimensions = Vec::with_capacity(b.dimensions.len());
        for (name, values) in b.dimensions {
            if !is_word(&name) {
                return Err(format!("insights: dimension name {name:?} is not a word"));
            }
            check_list(&format!("dimensions.{name}"), &values, MAX_VALUES)?;
            dimensions.push((name, values));
        }
        let e = b.events.unwrap_or_default();
        check_list("events.kinds", &e.kinds, MAX_VALUES)?;
        check_list("events.actions", &e.actions, MAX_VALUES)?;
        check_list("events.outcomes", &e.outcomes, MAX_VALUES)?;
        let rows_per_slot = b.rows_per_slot.unwrap_or(DEFAULT_ROWS_PER_SLOT);
        if rows_per_slot == 0 || rows_per_slot > MAX_ROWS_PER_SLOT {
            return Err(format!("insights: rows_per_slot {rows_per_slot}, must be 1 to {MAX_ROWS_PER_SLOT}"));
        }
        Ok(Vocabulary {
            version: b.vocabulary,
            routes: b.routes,
            dimensions,
            kinds: e.kinds,
            actions: e.actions,
            outcomes: e.outcomes,
            rows_per_slot,
        })
    }

    /// The index of a route, or [`crate::row::OTHER`] for a name not listed.
    pub fn route(&self, name: &str) -> u8 {
        index(&self.routes, name).unwrap_or(crate::row::OTHER)
    }

    /// The index of a dimension's value, or `None` when the dimension or the
    /// value is not declared (the caller refuses or counts it as `other`).
    pub fn dimension_value(&self, dimension: &str, value: &str) -> Option<(usize, u8)> {
        let d = self.dimensions.iter().position(|(n, _)| n == dimension)?;
        let v = index(&self.dimensions[d].1, value)?;
        Some((d, v))
    }

    pub fn kind(&self, v: &str) -> Option<u8> {
        index(&self.kinds, v)
    }
    pub fn action(&self, v: &str) -> Option<u8> {
        index(&self.actions, v)
    }
    pub fn outcome(&self, v: &str) -> Option<u8> {
        index(&self.outcomes, v)
    }
}

/// What an app's `privasys:insights` section says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Section {
    /// The lists are in the section itself.
    Lists(Vocabulary),
    /// The lists come from the app's frozen configuration (its top-level
    /// `insights` key), read once the configuration is complete.
    FromConfiguration,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FromConfig {
    lists: String,
}

/// Parse a section's raw bytes. Anything that is neither a valid block nor
/// exactly `{"lists":"configuration"}` is refused, and the load with it.
pub fn parse_section(raw: &[u8]) -> Result<Section, String> {
    if let Ok(f) = serde_json::from_slice::<FromConfig>(raw) {
        return if f.lists == "configuration" {
            Ok(Section::FromConfiguration)
        } else {
            Err(format!("insights: lists must be \"configuration\", not {:?}", f.lists))
        };
    }
    Vocabulary::parse(raw).map(Section::Lists)
}

/// List positions are stored as `1 + index`, so 0 means "none".
fn index(list: &[String], name: &str) -> Option<u8> {
    list.iter().position(|x| x == name).map(|i| (i + 1) as u8)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = r#"{
      "vocabulary": 3,
      "routes": ["search", "fetch-page"],
      "dimensions": {"role": ["viewer", "editor"], "plan": ["free", "team"]},
      "events": {"kinds": ["export"], "actions": ["csv"], "outcomes": ["done", "failed"]},
      "rows_per_slot": 500
    }"#;

    #[test]
    fn a_block_parses_into_closed_lists() {
        let v = Vocabulary::parse(SAMPLE.as_bytes()).unwrap();
        assert_eq!(v.version, 3);
        assert_eq!(v.route("search"), 1);
        assert_eq!(v.route("fetch-page"), 2);
        assert_eq!(v.route("unlisted"), crate::row::OTHER);
        assert_eq!(v.dimension_value("role", "editor"), Some((1, 2)));
        assert_eq!(v.dimension_value("role", "admin"), None);
        assert_eq!(v.dimension_value("tier", "x"), None);
        assert_eq!(v.outcome("failed"), Some(2));
        assert_eq!(v.rows_per_slot, 500);
    }

    #[test]
    fn a_section_is_a_block_or_a_pointer_to_the_configuration() {
        assert_eq!(parse_section(br#"{"lists":"configuration"}"#), Ok(Section::FromConfiguration));
        assert!(matches!(parse_section(SAMPLE.as_bytes()), Ok(Section::Lists(_))));
        for bad in [&br#"{"lists":"image"}"#[..], br#"{"lists":"configuration","x":1}"#, b"not json", b"", br#"{}"#] {
            assert!(parse_section(bad).is_err(), "{:?}", std::str::from_utf8(bad));
        }
    }

    #[test]
    fn the_word_rule_is_strict() {
        for ok in ["a", "fetch-page", "x9", &"a".repeat(40)] {
            assert!(is_word(ok), "{ok}");
        }
        for bad in ["", "A", "9a", "-a", "a_b", "a.b", "a b", "é", &"a".repeat(41), "user@example"] {
            assert!(!is_word(bad), "{bad}");
        }
    }

    #[test]
    fn a_block_breaking_any_rule_is_refused_whole() {
        let bad = [
            r#"{"vocabulary":1,"routes":["Search"]}"#,
            r#"{"vocabulary":1,"routes":["a","a"]}"#,
            r#"{"vocabulary":1,"dimensions":{"a":[],"b":[],"c":[],"d":[],"e":[]}}"#,
            r#"{"vocabulary":1,"dimensions":{"Role":["x"]}}"#,
            r#"{"vocabulary":1,"rows_per_slot":0}"#,
            r#"{"vocabulary":1,"rows_per_slot":20001}"#,
            r#"{"vocabulary":1,"unknown":true}"#,
            r#"{"vocabulary":1,"events":{"kinds":["x"],"extra":[]}}"#,
            r#"{"routes":["a"]}"#,
        ];
        for b in bad {
            assert!(Vocabulary::parse(b.as_bytes()).is_err(), "{b}");
        }
        let many: Vec<String> = (0..129).map(|i| format!("\"r{i}\"")).collect();
        let j = format!(r#"{{"vocabulary":1,"routes":[{}]}}"#, many.join(","));
        assert!(Vocabulary::parse(j.as_bytes()).is_err());
    }
}

// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE file for details.

//! Usage insights for WASM apps (usage insights plan, section 11): counts of
//! how an app is used, never content and never anything that names a person.
//!
//! This crate is the pure half: the closed vocabulary ([`vocab`]), the 32-byte
//! rows ([`row`]), the fixed-size slots and the ring of 90 days then 92 weeks
//! ([`slot`]), distinct senders per day ([`senders`]) and the threshold applied
//! on reads ([`read`]). Storage (the runtime's `rt:<name>` table), time and
//! randomness are the caller's.

pub mod approval;
pub mod read;
pub mod recorder;
pub mod row;
pub mod senders;
pub mod slot;
pub mod vocab;

/// A figure resting on fewer distinct senders than this is held back on every
/// read, and never feeds a total (plan section 5, S1 and S2).
pub const THRESHOLD: u32 = 5;

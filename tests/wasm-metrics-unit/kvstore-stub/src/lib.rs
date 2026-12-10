// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE file for details.

//! No store: `kv_store()` answers None, as before the enclave initialises it.

use std::sync::Mutex;

pub struct SealedKvStore;

impl SealedKvStore {
    pub fn put(&self, _key: &[u8], _value: &[u8]) -> Result<(), String> {
        Err("no KV store in host tests".into())
    }
    pub fn get(&self, _key: &[u8]) -> Result<Option<Vec<u8>>, String> {
        Ok(None)
    }
}

pub fn kv_store() -> Option<&'static Mutex<SealedKvStore>> {
    None
}

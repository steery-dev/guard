//! Zeroizing Guard RAM secret handle store backing all 8 Guard Secret Entry Panel inputs
//! and server-response secret scrubbing.

use std::collections::HashMap;

use uuid::Uuid;
use zeroize::Zeroizing;

#[derive(Debug)]
struct StoredSecret {
    value: Zeroizing<String>,
    expires_at_unix: u64,
}

#[derive(Debug, Default)]
pub struct SecretHandleStore {
    entries: HashMap<Uuid, StoredSecret>,
}

impl SecretHandleStore {
    pub fn store(&mut self, secret: String, now_unix: u64, ttl_secs: u64) -> Uuid {
        let id = Uuid::now_v7();
        self.entries.insert(
            id,
            StoredSecret {
                value: Zeroizing::new(secret),
                expires_at_unix: now_unix.saturating_add(ttl_secs),
            },
        );
        id
    }

    pub fn take(&mut self, handle: Uuid, now_unix: u64) -> Option<Zeroizing<String>> {
        let entry = self.entries.remove(&handle)?;
        if now_unix > entry.expires_at_unix {
            return None;
        }
        Some(entry.value)
    }

    pub fn peek(&self, handle: Uuid, now_unix: u64) -> Option<Zeroizing<String>> {
        let entry = self.entries.get(&handle)?;
        if now_unix > entry.expires_at_unix {
            return None;
        }
        Some(entry.value.clone())
    }

    pub fn prune_expired(&mut self, now_unix: u64) {
        self.entries.retain(|_, v| now_unix <= v.expires_at_unix);
    }
}

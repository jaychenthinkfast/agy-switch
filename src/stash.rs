//! Multi-entry login stash (`agy-login-stash.json`) ported from cc-switch `agy_account/stash.rs`.
//!
//! When switching accounts or starting a login flow would overwrite an uncollected,
//! previously removed (`dismissed`), or unrecognized live login, the raw credential JSON
//! is preserved here keyed by account ID (or `unrecognized`) without re-importing it
//! into `agy_accounts.json`.
//!
//! If an existing stash file is unreadable or corrupt, mutations fail rather than
//! overwriting previously stashed logins.

use crate::fs_atomic::write_atomic_verified;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::Path;

pub const UNRECOGNIZED_KEY: &str = "unrecognized";
const STASH_VERSION: u32 = 1;

#[derive(Debug, Default, Serialize, Deserialize)]
struct LoginStash {
    #[serde(default)]
    version: u32,
    #[serde(default)]
    logins: BTreeMap<String, StashedLogin>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StashedLogin {
    raw: String,
    saved_at: i64,
}

/// Save or overwrite the stashed raw login under `key`, preserving all other keys.
pub fn put(path: &Path, key: &str, raw: &str) -> Result<(), String> {
    let mut stash = load(path)?;
    stash.logins.insert(
        key.to_string(),
        StashedLogin {
            raw: raw.to_string(),
            saved_at: Utc::now().timestamp_millis(),
        },
    );
    save(path, stash)
}

/// Remove the stash entry for `key` once the account is formally collected.
/// Does not create or rewrite the file if `key` is absent.
pub fn forget(path: &Path, key: &str) -> Result<(), String> {
    if !path.exists() {
        return Ok(());
    }
    let mut stash = load(path)?;
    if stash.logins.remove(key).is_none() {
        return Ok(());
    }
    save(path, stash)
}

#[cfg(test)]
pub fn raw_of(path: &Path, key: &str) -> Option<String> {
    load(path)
        .ok()?
        .logins
        .get(key)
        .map(|entry| entry.raw.clone())
}

fn load(path: &Path) -> Result<LoginStash, String> {
    let bytes = match std::fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(LoginStash::default());
        }
        Err(error) => return Err(unreadable(path, &error.to_string())),
    };
    let slice = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(&bytes);
    let value: Value =
        serde_json::from_slice(slice).map_err(|error| unreadable(path, &error.to_string()))?;

    if value.get("logins").is_some() {
        return serde_json::from_value(value)
            .map_err(|error| unreadable(path, &error.to_string()));
    }

    // Legacy single-entry format (`{ "raw": "...", "stashed_at": ... }` or `saved_at`).
    let Some(raw) = value.get("raw").and_then(Value::as_str) else {
        return Err(unreadable(path, "missing `logins` field"));
    };
    let saved_at = value
        .get("saved_at")
        .or_else(|| value.get("stashed_at"))
        .and_then(Value::as_i64)
        .unwrap_or(0);
    let mut stash = LoginStash::default();
    stash.logins.insert(
        UNRECOGNIZED_KEY.to_string(),
        StashedLogin {
            raw: raw.to_string(),
            saved_at,
        },
    );
    Ok(stash)
}

fn save(path: &Path, mut stash: LoginStash) -> Result<(), String> {
    stash.version = STASH_VERSION;
    let bytes = serde_json::to_vec_pretty(&stash)
        .map_err(|e| format!("Failed to serialize login stash: {e}"))?;
    write_atomic_verified(path, &bytes)
}

fn unreadable(path: &Path, error: &str) -> String {
    format!(
        "Login stash {} cannot be parsed ({error}). Refusing to overwrite existing stashed logins; repair or move this file away before retrying.",
        path.display()
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn puts_overwrites_by_key_forgets_and_migrates_legacy_format() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("agy-login-stash.json");

        // Legacy single-entry file migrates into UNRECOGNIZED_KEY without losing data.
        fs::write(&path, r#"{"stashed_at": 123, "raw": "legacy-raw"}"#).unwrap();
        put(&path, "email:alice@example.test", "alice-raw-1").unwrap();
        assert_eq!(raw_of(&path, UNRECOGNIZED_KEY).as_deref(), Some("legacy-raw"));
        assert_eq!(
            raw_of(&path, "email:alice@example.test").as_deref(),
            Some("alice-raw-1")
        );

        // Overwriting one key preserves other keys.
        put(&path, "email:alice@example.test", "alice-raw-2").unwrap();
        put(&path, "email:bob@example.test", "bob-raw").unwrap();
        assert_eq!(
            raw_of(&path, "email:alice@example.test").as_deref(),
            Some("alice-raw-2")
        );
        assert_eq!(
            raw_of(&path, "email:bob@example.test").as_deref(),
            Some("bob-raw")
        );

        // forget removes only the requested key.
        forget(&path, "email:alice@example.test").unwrap();
        assert!(raw_of(&path, "email:alice@example.test").is_none());
        assert_eq!(
            raw_of(&path, "email:bob@example.test").as_deref(),
            Some("bob-raw")
        );
    }

    #[test]
    fn refuses_to_overwrite_corrupt_stash() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("agy-login-stash.json");
        fs::write(&path, "{broken json").unwrap();

        let err = put(&path, "email:alice@example.test", "alice-raw").unwrap_err();
        assert!(err.contains("cannot be parsed"));
        assert_eq!(fs::read_to_string(&path).unwrap(), "{broken json");
    }
}

//! Zero-network Antigravity account manager ported from cc-switch `agy_account/mod.rs`.
//!
//! Guarantees:
//! - Zero network calls: never invokes Google OAuth or internal quota APIs.
//! - Preserves the exact native JSON object written by Antigravity (including `id_token_email`,
//!   `writer_id`, `token.expires_in`, etc.).
//! - Captures current live credentials before switching or starting login so an account is never lost.
//! - Deleting an account only removes this tool's local copy; never logs out the live client.
//! - Supports two-phase persisted `add-start` / `add-finish` / `add-cancel` for headless SSH /
//!   Cursor Remote workflows where reloading the window may interrupt an interactive terminal.

use crate::fs_atomic::{remove_if_exists, write_atomic_verified};
use crate::identity::{
    auth_method_of, decode_id_token, email_account_id, expiry_of, live_email, refresh_token_of,
    IdentityClaims,
};
use crate::live_store::{
    decode_credential_json, is_unified_credential, read_file_raw, FileLoginStore,
};
use crate::stash;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

const STORE_FILENAME: &str = "agy_accounts.json";
const PENDING_LOGIN_FILENAME: &str = "pending_login.json";
const STASH_FILENAME: &str = "agy-login-stash.json";
const STORE_VERSION: u32 = 1;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccountData {
    pub sub: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub picture: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    /// Original raw JSON object written by Antigravity, preserved verbatim.
    pub credential: Value,
    pub authenticated_at: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_switched_at: Option<i64>,
}

fn is_false(value: &bool) -> bool {
    !*value
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct StoreFile {
    #[serde(default)]
    pub version: u32,
    #[serde(default)]
    pub accounts: BTreeMap<String, AccountData>,
    /// Account IDs explicitly removed by the user while still active live;
    /// read-only commands will not auto-reabsorb them, while mutating switches stash them safely.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dismissed: Vec<String>,
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub dismissed_emails: HashMap<String, String>,
    /// Persisted before overwriting the live credential file; cleared only after scope cleanup completes.
    #[serde(default, skip_serializing_if = "is_false")]
    pub switch_incomplete: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingLoginFile {
    pub baseline_fingerprint: Option<String>,
    pub restore_raw: Option<String>,
    pub restore_account_id: Option<String>,
    pub started_at: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct AccountPublicView {
    pub id: String,
    pub email: Option<String>,
    pub name: Option<String>,
    pub label: Option<String>,
    pub auth_method: Option<String>,
    pub expiry: Option<String>,
    pub unified: bool,
    pub authenticated_at: i64,
    pub last_switched_at: Option<i64>,
    pub is_current: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct ListReport {
    pub data_dir: PathBuf,
    pub target_file: PathBuf,
    pub accounts: Vec<AccountPublicView>,
    pub current_account_id: Option<String>,
    pub live_untracked_email: Option<String>,
    pub live_unrecognized: bool,
    pub pending_login: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct CurrentReport {
    pub target_file: PathBuf,
    pub target_exists: bool,
    pub unified_session: bool,
    pub matched_account: Option<AccountPublicView>,
    pub live_email: Option<String>,
    pub auth_method: Option<String>,
    pub expiry: Option<String>,
    pub live_unrecognized: bool,
    pub scope_files_present: Vec<PathBuf>,
    pub pending_login: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct SwitchReport {
    pub switched_to: AccountPublicView,
    pub target_file: PathBuf,
    pub backup_file: Option<PathBuf>,
    pub cleared_scope_files: Vec<PathBuf>,
    pub reclaimed_previous_account_id: Option<String>,
    pub stashed_previous: bool,
    pub already_current: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct AddStartReport {
    pub target_file: PathBuf,
    pub cleared_previous_live: bool,
    pub saved_previous_account_id: Option<String>,
    pub stashed_previous: bool,
    pub cleared_scope_files: Vec<PathBuf>,
    pub pending_file: PathBuf,
}

#[derive(Debug, Clone, Serialize)]
pub struct AddFinishReport {
    pub account: AccountPublicView,
    pub target_file: PathBuf,
}

#[derive(Debug, Clone, Serialize)]
pub struct AddCancelReport {
    pub restored_previous_live: bool,
    pub target_file: PathBuf,
}

enum LiveLogin {
    None,
    Known {
        credential: Value,
        claims: IdentityClaims,
    },
    Unrecognized(String),
}

impl LiveLogin {
    fn fingerprint(&self) -> Option<String> {
        match self {
            Self::None => None,
            Self::Known { credential, .. } => refresh_token_of(credential)
                .map(str::to_string)
                .or_else(|| serde_json::to_string(credential).ok()),
            Self::Unrecognized(raw) => Some(raw.clone()),
        }
    }
}

pub fn resolve_data_dir() -> Result<PathBuf, String> {
    if let Ok(override_dir) = std::env::var("AGY_ACCOUNT_DATA_DIR") {
        let trimmed = override_dir.trim();
        if !trimmed.is_empty() {
            return Ok(PathBuf::from(trimmed));
        }
    }
    let home = dirs::home_dir().ok_or_else(|| "Failed to resolve home directory".to_string())?;
    Ok(home.join(".agy_account_cli"))
}

pub struct AccountManager {
    data_dir: PathBuf,
    live: FileLoginStore,
}

impl AccountManager {
    pub fn new(data_dir: PathBuf, live: FileLoginStore) -> Self {
        Self { data_dir, live }
    }

    fn store_path(&self) -> PathBuf {
        self.data_dir.join(STORE_FILENAME)
    }

    fn pending_path(&self) -> PathBuf {
        self.data_dir.join(PENDING_LOGIN_FILENAME)
    }

    fn stash_path(&self) -> PathBuf {
        self.data_dir.join(STASH_FILENAME)
    }

    fn load_store(&self) -> Result<StoreFile, String> {
        let path = self.store_path();
        match std::fs::read(&path) {
            Ok(bytes) => {
                let slice = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(&bytes);
                let mut store: StoreFile = serde_json::from_slice(slice)
                    .map_err(|e| format!("Failed to parse {:?}: {e}", path))?;
                if store.version == 0 {
                    store.version = STORE_VERSION;
                }
                Ok(store)
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(StoreFile {
                version: STORE_VERSION,
                ..Default::default()
            }),
            Err(error) => Err(format!("Failed to read {:?}: {error}", path)),
        }
    }

    fn save_store(&self, store: &StoreFile) -> Result<(), String> {
        let bytes = serde_json::to_vec_pretty(store)
            .map_err(|e| format!("Failed to serialize account store: {e}"))?;
        write_atomic_verified(&self.store_path(), &bytes)
    }

    fn load_pending(&self) -> Result<Option<PendingLoginFile>, String> {
        let path = self.pending_path();
        match std::fs::read(&path) {
            Ok(bytes) => serde_json::from_slice(&bytes)
                .map(Some)
                .map_err(|e| format!("Failed to parse {:?}: {e}", path)),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(format!("Failed to read {:?}: {error}", path)),
        }
    }

    fn save_pending(&self, pending: &PendingLoginFile) -> Result<(), String> {
        let bytes = serde_json::to_vec_pretty(pending)
            .map_err(|e| format!("Failed to serialize pending login state: {e}"))?;
        write_atomic_verified(&self.pending_path(), &bytes)
    }

    fn inspect_raw(
        &self,
        store: &StoreFile,
        raw: Option<String>,
        fallback_email: Option<&str>,
    ) -> LiveLogin {
        let Some(raw_text) = raw else {
            return LiveLogin::None;
        };
        let Ok(credential) = decode_credential_json(&raw_text) else {
            return LiveLogin::Unrecognized(raw_text);
        };
        // `agy 1.5+` `/logout` can leave behind metadata-only JSON (e.g. writer_id / auth_method)
        // without any tokens; treat it as logged out rather than unrecognized.
        if is_logged_out_metadata(&credential) {
            return LiveLogin::None;
        }
        if refresh_token_of(&credential).is_none() {
            return LiveLogin::Unrecognized(raw_text);
        }
        if let Some(claims) = identify(store, &credential, fallback_email) {
            LiveLogin::Known { credential, claims }
        } else {
            LiveLogin::Unrecognized(raw_text)
        }
    }

    fn read_live_with_raw(
        &self,
        store: &StoreFile,
        fallback_email: Option<&str>,
    ) -> Result<(Option<String>, LiveLogin), String> {
        let raw = self.live.read_raw()?;
        let live = self.inspect_raw(store, raw.clone(), fallback_email);
        if matches!(live, LiveLogin::None) {
            return Ok((None, LiveLogin::None));
        }
        Ok((raw, live))
    }

    /// Reclaim refreshed tokens for already-collected accounts; stash uncollected, dismissed,
    /// or unrecognized live logins into `agy-login-stash.json` without re-importing them into
    /// `agy_accounts.json`.
    fn refresh_or_stash(
        &self,
        store: &mut StoreFile,
        live: LiveLogin,
        raw: &str,
    ) -> Result<(Option<String>, bool, bool), String> {
        match live {
            LiveLogin::Known { credential, claims } => {
                let sub = claims.sub.clone().unwrap_or_default();
                if let Some(existing) = store.accounts.get_mut(&sub) {
                    let mut dirty = existing.credential != credential;
                    existing.credential = credential;
                    if let Some(email) = claims.email {
                        if existing.email.as_deref() != Some(email.as_str()) {
                            existing.email = Some(email);
                            dirty = true;
                        }
                    }
                    if fill_if_missing(&mut existing.name, claims.name) {
                        dirty = true;
                    }
                    if fill_if_missing(&mut existing.picture, claims.picture) {
                        dirty = true;
                    }
                    return Ok((Some(sub), dirty, false));
                }

                let stash_key = if sub.is_empty() {
                    stash::UNRECOGNIZED_KEY
                } else {
                    sub.as_str()
                };
                stash::put(&self.stash_path(), stash_key, raw)?;

                let mut changed = false;
                if store.dismissed.iter().any(|d| d == &sub) {
                    if let Some(email) = claims
                        .email
                        .or_else(|| live_email(&credential))
                        .filter(|e| !e.is_empty())
                    {
                        if store.dismissed_emails.get(&sub) != Some(&email) {
                            store.dismissed_emails.insert(sub, email);
                            changed = true;
                        }
                    }
                }
                Ok((None, changed, true))
            }
            LiveLogin::Unrecognized(raw_text) => {
                stash::put(&self.stash_path(), stash::UNRECOGNIZED_KEY, &raw_text)?;
                Ok((None, false, true))
            }
            LiveLogin::None => Ok((None, false, false)),
        }
    }

    /// Capture the current live file (or an explicit `--file`) directly into the local store.
    pub fn capture(
        &self,
        source_file: Option<&Path>,
        label: Option<String>,
        fallback_email: Option<&str>,
    ) -> Result<AccountPublicView, String> {
        let mut store = self.load_store()?;
        let active_path = self.live.active_token_file()?.to_path_buf();
        let raw = match source_file {
            Some(path) => Some(read_file_raw(path)?),
            None => self.live.read_raw()?,
        };
        if raw.is_none() {
            return Err(format!(
                "Credential file does not exist: {}",
                source_file.unwrap_or(&active_path).display()
            ));
        }

        let live = self.inspect_raw(&store, raw, fallback_email);
        match live {
            LiveLogin::Known { credential, claims } => {
                let (id, _) = upsert_into_store(&mut store, credential, claims, label, true)?;
                self.save_store(&store)?;
                let _ = stash::forget(&self.stash_path(), &id);
                let (_, current_live) = self.read_live_with_raw(&store, None)?;
                let current_id = current_matched_id(&store, &current_live);
                let data = store.accounts.get(&id).expect("just inserted");
                Ok(to_public_view(data, current_id.as_deref()))
            }
            LiveLogin::Unrecognized(_) => Err(
                "Could not identify account from credential JSON (missing id_token / id_token_email, or missing token.refresh_token). Pass --email <EMAIL> if this file lacks identity metadata."
                    .into(),
            ),
            LiveLogin::None => Err(
                "Credential file contains logged-out metadata without tokens (not signed in)."
                    .into(),
            ),
        }
    }

    pub fn list(&self) -> Result<ListReport, String> {
        let store = self.load_store()?;
        let active_path = self.live.active_token_file()?.to_path_buf();
        let (_, live) = self.read_live_with_raw(&store, None)?;
        let current_id = current_matched_id(&store, &live);
        let (live_untracked_email, live_unrecognized) = match &live {
            LiveLogin::Known { claims, .. } if current_id.is_none() => {
                (claims.email.clone(), false)
            }
            LiveLogin::Unrecognized(_) => (None, true),
            _ => (None, false),
        };
        let mut accounts: Vec<&AccountData> = store.accounts.values().collect();
        accounts.sort_by_key(|a| a.authenticated_at);
        let views = accounts
            .into_iter()
            .map(|a| to_public_view(a, current_id.as_deref()))
            .collect();

        Ok(ListReport {
            data_dir: self.data_dir.clone(),
            target_file: active_path,
            accounts: views,
            current_account_id: current_id,
            live_untracked_email,
            live_unrecognized,
            pending_login: self.load_pending()?.is_some(),
        })
    }

    pub fn current(&self) -> Result<CurrentReport, String> {
        let store = self.load_store()?;
        let unified_session = self.live.has_unified_flag()?;
        let active_path = self.live.active_token_file()?.to_path_buf();
        let target_exists = active_path.is_file();
        let (_, live) = self.read_live_with_raw(&store, None)?;
        let matched_id = current_matched_id(&store, &live);
        let matched_account = matched_id
            .as_deref()
            .and_then(|id| store.accounts.get(id))
            .map(|a| to_public_view(a, matched_id.as_deref()));

        let (email, auth_method, expiry, unrecognized) = match &live {
            LiveLogin::Known { credential, claims } => (
                claims.email.clone().or_else(|| live_email(credential)),
                auth_method_of(credential).map(str::to_string),
                expiry_of(credential).map(str::to_string),
                false,
            ),
            LiveLogin::Unrecognized(_) => (None, None, None, true),
            LiveLogin::None => (None, None, None, false),
        };

        Ok(CurrentReport {
            target_file: active_path,
            target_exists,
            unified_session,
            matched_account,
            live_email: email,
            auth_method,
            expiry,
            live_unrecognized: unrecognized,
            scope_files_present: self.live.existing_scope_files(),
            pending_login: self.load_pending()?.is_some(),
        })
    }

    /// Zero-network switch: reclaim/stash current live credentials, write target's verbatim JSON
    /// to its slot (legacy or unified), and clear desktop/standalone user-scope cache.
    pub fn switch(&self, selector: &str, create_backup: bool) -> Result<SwitchReport, String> {
        if self.load_pending()?.is_some() {
            return Err(
                "An add-account flow is currently in progress. Run `add-finish` or `add-cancel` before switching."
                    .into(),
            );
        }

        let mut store = self.load_store()?;
        let target_id = select_account_id(&store, selector)?;
        let (raw, live) = self.read_live_with_raw(&store, None)?;

        let (reclaimed_id, store_changed, stashed_previous) = match raw {
            Some(ref raw_text) => self.refresh_or_stash(&mut store, live, raw_text)?,
            None => (None, false, false),
        };
        if store_changed {
            self.save_store(&store)?;
        }

        let already_current = reclaimed_id.as_deref() == Some(target_id.as_str());
        if already_current && !store.switch_incomplete {
            let active_path = self.live.active_token_file()?.to_path_buf();
            let switched_view = to_public_view(
                store.accounts.get(&target_id).expect("selected ID exists"),
                Some(&target_id),
            );
            return Ok(SwitchReport {
                switched_to: switched_view,
                target_file: active_path,
                backup_file: None,
                cleared_scope_files: Vec::new(),
                reclaimed_previous_account_id: reclaimed_id,
                stashed_previous,
                already_current: true,
            });
        }

        let backup_file = if already_current {
            // Live file already contains the latest credential for target; only finish scope cleanup.
            None
        } else {
            let target_credential = store
                .accounts
                .get(&target_id)
                .expect("selected ID exists")
                .credential
                .clone();
            store.switch_incomplete = true;
            self.save_store(&store)?;
            self.live.write_credential(&target_credential, create_backup)?
        };

        let cleared_scope_files = self.live.clear_user_scope_files()?;

        let now = Utc::now().timestamp();
        store.switch_incomplete = false;
        if let Some(entry) = store.accounts.get_mut(&target_id) {
            entry.last_switched_at = Some(now);
        }
        self.save_store(&store)?;

        let active_path = self.live.active_token_file()?.to_path_buf();
        let switched_view = to_public_view(
            store.accounts.get(&target_id).expect("selected ID exists"),
            Some(&target_id),
        );

        Ok(SwitchReport {
            switched_to: switched_view,
            target_file: active_path,
            backup_file,
            cleared_scope_files,
            reclaimed_previous_account_id: reclaimed_id,
            stashed_previous,
            already_current: false,
        })
    }

    /// Phase 1 of two-phase native login: save/stash current credentials, record rollback snapshot,
    /// then remove the active live token file (preserving unified flag) and scope cache.
    pub fn add_start(&self) -> Result<AddStartReport, String> {
        if self.load_pending()?.is_some() {
            return Err(
                "An add-account flow is already in progress. Complete it with `add-finish` or revert with `add-cancel`."
                    .into(),
            );
        }

        let mut store = self.load_store()?;
        let active_path = self.live.active_token_file()?.to_path_buf();
        let (raw, live) = self.read_live_with_raw(&store, None)?;
        let baseline_fingerprint = live.fingerprint();

        let (saved_previous_id, store_changed, stashed_previous) = match raw {
            Some(ref raw_text) => self.refresh_or_stash(&mut store, live, raw_text)?,
            None => (None, false, false),
        };
        if store_changed {
            self.save_store(&store)?;
        }

        let pending = PendingLoginFile {
            baseline_fingerprint,
            restore_raw: raw.clone(),
            restore_account_id: saved_previous_id.clone(),
            started_at: Utc::now().timestamp(),
        };
        self.save_pending(&pending)?;

        let cleared_previous_live = self.live.delete_token_file()?;
        let cleared_scope_files = self.live.clear_user_scope_files()?;

        Ok(AddStartReport {
            target_file: active_path,
            cleared_previous_live,
            saved_previous_account_id: saved_previous_id,
            stashed_previous,
            cleared_scope_files,
            pending_file: self.pending_path(),
        })
    }

    /// Phase 2 of two-phase native login: capture the newly written live file and clear pending state.
    pub fn add_finish(
        &self,
        label: Option<String>,
        fallback_email: Option<&str>,
    ) -> Result<AddFinishReport, String> {
        let pending = self.load_pending()?.ok_or_else(|| {
            "No add-account flow is in progress. Run `add-start` first (or use `capture` to import the current file directly).".to_string()
        })?;

        let mut store = self.load_store()?;
        let active_path = self.live.active_token_file()?.to_path_buf();
        let (_, live) = self.read_live_with_raw(&store, fallback_email)?;
        let current_fp = live.fingerprint();

        match live {
            LiveLogin::None => Err(format!(
                "No new login detected yet ({} does not exist or has no tokens). Complete native sign-in first, or run `add-cancel` to restore the previous account.",
                active_path.display()
            )),
            LiveLogin::Unrecognized(_) => Err(
                "A new credential file appeared, but it lacks id_token / id_token_email or token.refresh_token. Pass --email <EMAIL> to capture it, or run `add-cancel`."
                    .into(),
            ),
            LiveLogin::Known { credential, claims } => {
                if pending.baseline_fingerprint.is_some()
                    && current_fp == pending.baseline_fingerprint
                {
                    return Err(
                        "Live credential file still matches the previous account. Complete native sign-in with the target account first, or run `add-cancel`."
                            .into(),
                    );
                }
                let (id, _) = upsert_into_store(&mut store, credential, claims, label, true)?;
                store.switch_incomplete = false;
                self.save_store(&store)?;
                let _ = stash::forget(&self.stash_path(), &id);
                remove_if_exists(&self.pending_path())?;
                let data = store.accounts.get(&id).expect("just inserted");
                Ok(AddFinishReport {
                    account: to_public_view(data, Some(&id)),
                    target_file: active_path,
                })
            }
        }
    }

    /// Abort an in-progress `add-start` and restore the previous live file if the target is still empty
    /// or only contains logged-out metadata without tokens.
    pub fn add_cancel(&self) -> Result<AddCancelReport, String> {
        let pending = self
            .load_pending()?
            .ok_or_else(|| "No add-account flow is in progress.".to_string())?;

        let live_is_empty = match self.live.read_raw()? {
            None => true,
            Some(raw) => decode_credential_json(&raw)
                .is_ok_and(|credential| is_logged_out_metadata(&credential)),
        };

        let mut restored = false;
        if live_is_empty {
            if let Some(ref raw) = pending.restore_raw {
                self.live.write_raw(raw, false)?;
                restored = true;
            }
        }
        remove_if_exists(&self.pending_path())?;
        let active_path = self.live.active_token_file()?.to_path_buf();

        Ok(AddCancelReport {
            restored_previous_live: restored,
            target_file: active_path,
        })
    }

    /// Convenience single-command watch wrapper around `add_start` + poll + `add_finish`
    /// (auto-restores on timeout). Suitable for an external SSH terminal that survives window reload.
    pub fn add_watch(
        &self,
        timeout_secs: u64,
        label: Option<String>,
        fallback_email: Option<&str>,
    ) -> Result<AddFinishReport, String> {
        let started = self.add_start()?;
        eprintln!(
            "Cleared live credentials at {}.",
            started.target_file.display()
        );
        eprintln!(
            "Sign in via official Antigravity / agy now (waiting up to {}s; Ctrl+C leaves pending state recoverable via `add-cancel`)...",
            timeout_secs
        );

        let deadline = Instant::now() + Duration::from_secs(timeout_secs);
        loop {
            match self.add_finish(label.clone(), fallback_email) {
                Ok(report) => return Ok(report),
                Err(_) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_secs(1));
                }
                Err(last_err) => {
                    let _ = self.add_cancel();
                    return Err(format!(
                        "Timed out after {timeout_secs}s and restored previous credentials. Last state: {last_err}"
                    ));
                }
            }
        }
    }

    /// Set, overwrite, or clear the label of a saved account without touching the live file.
    pub fn set_label(
        &self,
        selector: &str,
        label: Option<&str>,
    ) -> Result<AccountPublicView, String> {
        let mut store = self.load_store()?;
        let id = select_account_id(&store, selector)?;
        let normalized = match label {
            Some(raw) => Some(normalize_label(raw)?),
            None => None,
        };
        if let Some(ref candidate) = normalized {
            ensure_label_unique(&store, &id, candidate)?;
        }

        let changed = {
            let entry = store
                .accounts
                .get_mut(&id)
                .ok_or_else(|| format!("Account not found: {id}"))?;
            if entry.label != normalized {
                entry.label = normalized;
                true
            } else {
                false
            }
        };

        if changed {
            self.save_store(&store)?;
        }

        let (_, live) = self.read_live_with_raw(&store, None)?;
        let current_id = current_matched_id(&store, &live);
        let data = store.accounts.get(&id).expect("selected ID exists");
        Ok(to_public_view(data, current_id.as_deref()))
    }

    /// Delete an account from this tool's local store only; never touches the live credential file.
    pub fn remove(&self, selector: &str) -> Result<AccountPublicView, String> {
        let mut store = self.load_store()?;
        let id = select_account_id(&store, selector)?;
        let removed = store
            .accounts
            .remove(&id)
            .ok_or_else(|| format!("Account not found: {id}"))?;

        if !store.dismissed.iter().any(|d| d == &id) {
            store.dismissed.push(id.clone());
        }
        if let Some(email) = removed.email.clone() {
            store.dismissed_emails.insert(id.clone(), email);
        }
        self.save_store(&store)?;
        Ok(to_public_view(&removed, None))
    }
}

fn fill_if_missing(slot: &mut Option<String>, candidate: Option<String>) -> bool {
    if slot.is_none() {
        if let Some(val) = candidate.filter(|v| !v.trim().is_empty()) {
            *slot = Some(val);
            return true;
        }
    }
    false
}

/// `agy 1.5+` `/logout` can leave behind metadata-only JSON (e.g. `writer_id`, `auth_method`)
/// without any tokens. Any non-empty `refresh_token` / `access_token` or unexpected `token`
/// shape is NOT treated as logged-out metadata.
fn is_logged_out_metadata(credential: &Value) -> bool {
    if !credential.is_object() {
        return false;
    }
    if refresh_token_of(credential).is_some()
        || credential
            .pointer("/token/access_token")
            .and_then(Value::as_str)
            .is_some_and(|token| !token.is_empty())
    {
        return false;
    }
    match credential.get("token") {
        None | Some(Value::Null) => true,
        Some(Value::Object(map)) => map.is_empty(),
        _ => false,
    }
}

fn match_stored(store: &StoreFile, credential: &Value) -> Option<IdentityClaims> {
    let rt = refresh_token_of(credential)?;
    let email = live_email(credential);

    if let Some(account) = store
        .accounts
        .values()
        .find(|a| refresh_token_of(&a.credential) == Some(rt))
        .or_else(|| {
            let email = email.as_deref()?;
            store.accounts.values().find(|a| {
                a.email
                    .as_deref()
                    .is_some_and(|stored| stored.eq_ignore_ascii_case(email))
            })
        })
    {
        return Some(IdentityClaims {
            sub: Some(account.sub.clone()),
            email: email.or_else(|| account.email.clone()),
            name: None,
            picture: None,
        });
    }

    let email = email?;
    let (sub, stored_email) = store
        .dismissed_emails
        .iter()
        .find(|(_, stored)| stored.eq_ignore_ascii_case(&email))?;
    Some(IdentityClaims {
        sub: Some(sub.clone()),
        email: Some(stored_email.clone()),
        name: None,
        picture: None,
    })
}

fn identify(
    store: &StoreFile,
    credential: &Value,
    fallback_email: Option<&str>,
) -> Option<IdentityClaims> {
    let token_claims = credential
        .get("id_token")
        .and_then(Value::as_str)
        .and_then(decode_id_token);

    if let Some(claims) = token_claims.as_ref() {
        if let Some(sub) = claims.sub.as_deref() {
            if store.accounts.contains_key(sub) || store.dismissed.iter().any(|d| d == sub) {
                return Some(claims.clone());
            }
        }
    }

    match (match_stored(store, credential), token_claims) {
        (Some(stored), Some(mut claims)) => {
            claims.sub = stored.sub;
            claims.email = claims.email.or(stored.email);
            Some(claims)
        }
        (Some(stored), None) => Some(stored),
        (None, Some(claims)) => Some(claims),
        (None, None) => live_email(credential)
            .or_else(|| {
                fallback_email
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
            })
            .map(|email| IdentityClaims {
                sub: Some(email_account_id(&email)),
                email: Some(email),
                name: None,
                picture: None,
            }),
    }
}

fn current_matched_id(store: &StoreFile, live: &LiveLogin) -> Option<String> {
    let LiveLogin::Known { claims, .. } = live else {
        return None;
    };
    let sub = claims.sub.as_deref()?;
    store.accounts.contains_key(sub).then(|| sub.to_string())
}

fn normalize_label(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("Label cannot be empty. Pass --clear to remove an existing label.".into());
    }
    Ok(trimmed.to_string())
}

fn ensure_label_unique(
    store: &StoreFile,
    target_sub: &str,
    candidate: &str,
) -> Result<(), String> {
    let lower = candidate.to_ascii_lowercase();
    if let Some(conflict) = store.accounts.values().find(|a| {
        a.sub != target_sub
            && a.label
                .as_deref()
                .is_some_and(|existing| existing.trim().to_ascii_lowercase() == lower)
    }) {
        let conflict_desc = conflict.email.as_deref().unwrap_or(conflict.sub.as_str());
        return Err(format!(
            "Label '{candidate}' is already in use by {conflict_desc} ({}).",
            conflict.sub
        ));
    }
    Ok(())
}

fn upsert_into_store(
    store: &mut StoreFile,
    credential: Value,
    claims: IdentityClaims,
    label: Option<String>,
    reclaim_dismissed: bool,
) -> Result<(String, bool), String> {
    let sub = claims
        .sub
        .ok_or_else(|| "Resolved identity claims lack a stable account ID".to_string())?;

    if !reclaim_dismissed && store.dismissed.iter().any(|d| d == &sub) {
        return Ok((sub, false));
    }

    let clean_label = label
        .as_deref()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(str::to_string);
    if let Some(ref candidate) = clean_label {
        ensure_label_unique(store, &sub, candidate)?;
    }

    store.dismissed.retain(|d| d != &sub);
    store.dismissed_emails.remove(&sub);

    let now = Utc::now().timestamp();
    let changed = match store.accounts.get_mut(&sub) {
        Some(existing) => {
            let mut dirty = existing.credential != credential;
            existing.credential = credential;
            if let Some(email) = claims.email {
                if existing.email.as_deref() != Some(email.as_str()) {
                    existing.email = Some(email);
                    dirty = true;
                }
            }
            if fill_if_missing(&mut existing.name, claims.name) {
                dirty = true;
            }
            if fill_if_missing(&mut existing.picture, claims.picture) {
                dirty = true;
            }
            if let Some(new_label) = clean_label {
                if existing.label.as_deref() != Some(new_label.as_str()) {
                    existing.label = Some(new_label);
                    dirty = true;
                }
            }
            dirty
        }
        None => {
            store.accounts.insert(
                sub.clone(),
                AccountData {
                    sub: sub.clone(),
                    email: claims.email,
                    name: claims.name,
                    picture: claims.picture,
                    label: clean_label,
                    credential,
                    authenticated_at: now,
                    last_switched_at: None,
                },
            );
            true
        }
    };

    Ok((sub, changed))
}

fn select_account_id(store: &StoreFile, selector: &str) -> Result<String, String> {
    let needle = selector.trim();
    if needle.is_empty() {
        return Err("Account selector cannot be empty".into());
    }

    if store.accounts.contains_key(needle) {
        return Ok(needle.to_string());
    }

    let lower = needle.to_ascii_lowercase();
    let email_matches: Vec<&str> = store
        .accounts
        .values()
        .filter(|a| {
            a.email
                .as_deref()
                .is_some_and(|e| e.to_ascii_lowercase() == lower)
        })
        .map(|a| a.sub.as_str())
        .collect();
    if email_matches.len() == 1 {
        return Ok(email_matches[0].to_string());
    }
    if email_matches.len() > 1 {
        return Err(format!(
            "Multiple accounts share email '{needle}'; specify exact account ID."
        ));
    }

    let label_matches: Vec<&str> = store
        .accounts
        .values()
        .filter(|a| {
            a.label
                .as_deref()
                .is_some_and(|l| l.to_ascii_lowercase() == lower)
        })
        .map(|a| a.sub.as_str())
        .collect();
    match label_matches.as_slice() {
        [single] => Ok((*single).to_string()),
        [] => Err(format!("No account matched selector '{needle}'")),
        _ => Err(format!(
            "Multiple accounts share label '{needle}'; specify exact account ID or email."
        )),
    }
}

fn to_public_view(data: &AccountData, current_id: Option<&str>) -> AccountPublicView {
    AccountPublicView {
        id: data.sub.clone(),
        email: data.email.clone(),
        name: data.name.clone(),
        label: data.label.clone(),
        auth_method: auth_method_of(&data.credential).map(str::to_string),
        expiry: expiry_of(&data.credential).map(str::to_string),
        unified: is_unified_credential(&data.credential),
        authenticated_at: data.authenticated_at,
        last_switched_at: data.last_switched_at,
        is_current: current_id == Some(data.sub.as_str()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::live_store::{
        DESKTOP_CREDENTIAL_SCOPE_FILENAME, STANDALONE_UNIFIED_TOKEN_FILENAME,
        UNIFIED_SESSION_FLAG_FILENAME,
    };
    use serde_json::json;
    use std::fs;

    fn agy15_cred(email: &str, access: &str, refresh: &str, writer: &str) -> Value {
        json!({
            "auth_method": "consumer",
            "id_token_email": email,
            "writer_id": writer,
            "token": {
                "access_token": access,
                "expires_in": 3599,
                "expiry": "2026-11-30T03:00:00.000000Z",
                "refresh_token": refresh,
                "token_type": "Bearer"
            }
        })
    }

    fn unified_cred(email: &str, access: &str, refresh: &str) -> Value {
        json!({
            "auth_method": "consumer",
            "unified": true,
            "id_token_email": email,
            "token": {
                "access_token": access,
                "expires_in": 3599,
                "expiry": "2026-12-30T03:00:00.000000Z",
                "refresh_token": refresh,
                "token_type": "Bearer"
            }
        })
    }

    fn setup() -> (tempfile::TempDir, AccountManager, PathBuf, PathBuf) {
        let temp = tempfile::tempdir().unwrap();
        let data_dir = temp.path().join("data");
        let token_file = temp.path().join("jetski-standalone-oauth-token");
        let scope_dir = temp.path().join("antigravity");
        fs::create_dir_all(&scope_dir).unwrap();
        let live = FileLoginStore::new(token_file.clone(), vec![scope_dir.clone()]);
        let mgr = AccountManager::new(data_dir, live);
        (temp, mgr, token_file, scope_dir)
    }

    #[test]
    fn capture_switch_reclaims_updated_access_token_and_clears_scope() {
        let (_tmp, mgr, token_file, scope_dir) = setup();
        let alice_v1 = agy15_cred("alice@example.test", "acc-a1", "ref-a", "w-a");
        let bob = agy15_cred("bob@example.test", "acc-b1", "ref-b", "w-b");

        fs::write(&token_file, serde_json::to_vec(&alice_v1).unwrap()).unwrap();
        let cap_a = mgr.capture(None, Some("main".into()), None).unwrap();
        assert_eq!(cap_a.id, "email:alice@example.test");
        assert!(cap_a.is_current);

        // Two-phase add for Bob.
        let scope_file = scope_dir.join(DESKTOP_CREDENTIAL_SCOPE_FILENAME);
        fs::write(&scope_file, "scope-alice").unwrap();
        let started = mgr.add_start().unwrap();
        assert!(started.cleared_previous_live);
        assert!(!token_file.exists());
        assert!(!scope_file.exists());

        // Simulate official client completing first-party sign-in as Bob.
        fs::write(&token_file, serde_json::to_vec(&bob).unwrap()).unwrap();
        let finished = mgr.add_finish(Some("second".into()), None).unwrap();
        assert_eq!(finished.account.email.as_deref(), Some("bob@example.test"));

        // Simulate official client refreshing Bob's access_token in place before switching back to Alice.
        let bob_refreshed = agy15_cred("bob@example.test", "acc-b2-refreshed", "ref-b", "w-b");
        fs::write(&token_file, serde_json::to_vec(&bob_refreshed).unwrap()).unwrap();
        fs::write(&scope_file, "scope-bob").unwrap();

        let sw = mgr.switch("main", true).unwrap();
        assert_eq!(sw.switched_to.email.as_deref(), Some("alice@example.test"));
        assert!(sw.backup_file.is_some());
        assert_eq!(sw.cleared_scope_files.len(), 1);
        assert!(!scope_file.exists());

        // Verify Bob's refreshed access_token was reclaimed before overwriting.
        let store = mgr.load_store().unwrap();
        assert_eq!(
            store.accounts["email:bob@example.test"].credential["token"]["access_token"],
            "acc-b2-refreshed"
        );
        // Verify Alice's verbatim fields (`writer_id`, `id_token_email`, `expires_in`) survived intact.
        let live_json: Value = serde_json::from_str(&fs::read_to_string(&token_file).unwrap()).unwrap();
        assert_eq!(live_json, alice_v1);
    }

    #[test]
    fn add_cancel_restores_previous_credentials() {
        let (_tmp, mgr, token_file, _) = setup();
        let alice = agy15_cred("alice@example.test", "acc-a1", "ref-a", "w-a");
        let raw = serde_json::to_string(&alice).unwrap();
        fs::write(&token_file, &raw).unwrap();

        mgr.add_start().unwrap();
        assert!(!token_file.exists());
        assert!(mgr.switch("alice@example.test", false).is_err());

        let canceled = mgr.add_cancel().unwrap();
        assert!(canceled.restored_previous_live);
        assert_eq!(fs::read_to_string(&token_file).unwrap(), raw);

        // Logged-out metadata written during an aborted login should still allow restore.
        mgr.add_start().unwrap();
        let metadata_only = json!({
            "auth_method": "consumer",
            "writer_id": "w-1",
            "token": {}
        });
        fs::write(&token_file, serde_json::to_vec(&metadata_only).unwrap()).unwrap();
        let canceled_after_logout = mgr.add_cancel().unwrap();
        assert!(canceled_after_logout.restored_previous_live);
        assert_eq!(fs::read_to_string(&token_file).unwrap(), raw);
    }

    #[test]
    fn remove_never_touches_live_file() {
        let (_tmp, mgr, token_file, _) = setup();
        let alice = agy15_cred("alice@example.test", "acc-a1", "ref-a", "w-a");
        fs::write(&token_file, serde_json::to_vec(&alice).unwrap()).unwrap();
        mgr.capture(None, None, None).unwrap();

        mgr.remove("alice@example.test").unwrap();
        assert!(token_file.is_file());
        let list = mgr.list().unwrap();
        assert!(list.accounts.is_empty());
        assert_eq!(list.live_untracked_email.as_deref(), Some("alice@example.test"));
    }

    #[test]
    fn set_label_updates_overwrites_clears_and_preserves_live_file() {
        let (_tmp, mgr, token_file, _) = setup();
        let alice = agy15_cred("alice@example.test", "acc-a1", "ref-a", "w-a");
        let bob = agy15_cred("bob@example.test", "acc-b1", "ref-b", "w-b");
        let alice_raw = serde_json::to_string(&alice).unwrap();

        fs::write(&token_file, serde_json::to_vec(&bob).unwrap()).unwrap();
        mgr.capture(None, None, None).unwrap();
        fs::write(&token_file, &alice_raw).unwrap();
        mgr.capture(None, Some("main".into()), None).unwrap();

        // Set label on non-current unlabeled account (with trimming).
        let updated = mgr.set_label("bob@example.test", Some("  backup  ")).unwrap();
        assert_eq!(updated.label.as_deref(), Some("backup"));
        assert!(!updated.is_current);

        // Overwrite label by selecting via existing label.
        let renamed = mgr.set_label("backup", Some("secondary")).unwrap();
        assert_eq!(renamed.email.as_deref(), Some("bob@example.test"));
        assert_eq!(renamed.label.as_deref(), Some("secondary"));

        // Case-only change on the same account is allowed.
        let recased = mgr.set_label("secondary", Some("Secondary")).unwrap();
        assert_eq!(recased.label.as_deref(), Some("Secondary"));

        // Setting the exact same label is idempotent.
        let same = mgr.set_label("Secondary", Some("Secondary")).unwrap();
        assert_eq!(same.label.as_deref(), Some("Secondary"));

        // Reject whitespace-only label.
        let empty_err = mgr.set_label("Secondary", Some("   ")).unwrap_err();
        assert!(empty_err.contains("cannot be empty"));

        // Clear label.
        let cleared = mgr.set_label("Secondary", None).unwrap();
        assert!(cleared.label.is_none());

        // Live credential file remained untouched.
        assert_eq!(fs::read_to_string(&token_file).unwrap(), alice_raw);
    }

    #[test]
    fn duplicate_labels_are_rejected_across_set_label_capture_and_add_finish() {
        let (_tmp, mgr, token_file, _) = setup();
        let alice = agy15_cred("alice@example.test", "acc-a1", "ref-a", "w-a");
        let bob = agy15_cred("bob@example.test", "acc-b1", "ref-b", "w-b");
        let carol = agy15_cred("carol@example.test", "acc-c1", "ref-c", "w-c");

        fs::write(&token_file, serde_json::to_vec(&alice).unwrap()).unwrap();
        mgr.capture(None, Some("main".into()), None).unwrap();

        // Duplicate label via capture (case-insensitive) fails and does not insert Bob.
        fs::write(&token_file, serde_json::to_vec(&bob).unwrap()).unwrap();
        let cap_err = mgr.capture(None, Some("MAIN".into()), None).unwrap_err();
        assert!(cap_err.contains("already in use"));
        assert!(!mgr.load_store().unwrap().accounts.contains_key("email:bob@example.test"));

        // Capture Bob without label, then reject duplicate via set_label.
        mgr.capture(None, None, None).unwrap();
        let set_err = mgr.set_label("bob@example.test", Some("Main")).unwrap_err();
        assert!(set_err.contains("already in use"));
        assert!(mgr.load_store().unwrap().accounts["email:bob@example.test"]
            .label
            .is_none());

        // Duplicate label via add_finish fails and preserves pending state so user can retry.
        mgr.add_start().unwrap();
        fs::write(&token_file, serde_json::to_vec(&carol).unwrap()).unwrap();
        let finish_err = mgr.add_finish(Some("MAIN".into()), None).unwrap_err();
        assert!(finish_err.contains("already in use"));
        assert!(!mgr.load_store().unwrap().accounts.contains_key("email:carol@example.test"));

        // Retry add_finish with a unique label succeeds.
        let finished = mgr.add_finish(Some("third".into()), None).unwrap();
        assert_eq!(finished.account.label.as_deref(), Some("third"));
    }

    #[test]
    fn bidirectional_unified_and_legacy_switching_via_manager() {
        let (tmp, mgr, legacy_file, scope_dir) = setup();
        let unified_file = tmp.path().join(STANDALONE_UNIFIED_TOKEN_FILENAME);
        let flag_file = tmp.path().join(UNIFIED_SESSION_FLAG_FILENAME);

        let alice = agy15_cred("alice@example.test", "acc-a", "ref-a", "w-a");
        let bob = unified_cred("bob@example.test", "acc-b", "ref-b");

        fs::write(&legacy_file, serde_json::to_vec(&alice).unwrap()).unwrap();
        let cap_a = mgr.capture(None, Some("legacy".into()), None).unwrap();
        assert!(!cap_a.unified);

        // Two-phase add where official client upgrades to Unified Google Session.
        mgr.add_start().unwrap();
        fs::write(&flag_file, b"").unwrap();
        fs::write(&unified_file, serde_json::to_vec(&bob).unwrap()).unwrap();
        let cap_b = mgr.add_finish(Some("unified".into()), None).unwrap();
        assert!(cap_b.account.unified);
        assert_eq!(cap_b.target_file, unified_file);

        let cur = mgr.current().unwrap();
        assert!(cur.unified_session);
        assert_eq!(cur.target_file, unified_file);

        // Switch from unified back to legacy: removes flag & unified file, writes legacy.
        let scope_file = scope_dir.join(DESKTOP_CREDENTIAL_SCOPE_FILENAME);
        fs::write(&scope_file, "bob-scope").unwrap();
        let sw_legacy = mgr.switch("legacy", true).unwrap();
        assert!(!sw_legacy.already_current);
        assert_eq!(sw_legacy.target_file, legacy_file);
        assert!(!flag_file.exists());
        assert!(!unified_file.exists());
        assert!(!scope_file.exists());

        // Switch from legacy to unified: creates flag, writes unified file, and cleans up legacy file.
        let sw_unified = mgr.switch("unified", true).unwrap();
        assert!(!sw_unified.already_current);
        assert_eq!(sw_unified.target_file, unified_file);
        assert!(flag_file.is_file());
        assert!(unified_file.is_file());
        assert!(!legacy_file.exists());
    }

    #[test]
    fn logged_out_metadata_is_treated_as_not_logged_in() {
        let (_tmp, mgr, token_file, _) = setup();
        let metadata_only = json!({
            "auth_method": "consumer",
            "writer_id": "w-1",
            "token": {}
        });
        fs::write(&token_file, serde_json::to_vec(&metadata_only).unwrap()).unwrap();

        let list = mgr.list().unwrap();
        assert!(!list.live_unrecognized);
        assert!(list.live_untracked_email.is_none());

        let cur = mgr.current().unwrap();
        assert!(!cur.live_unrecognized);
        assert!(cur.matched_account.is_none());
        assert!(cur.live_email.is_none());

        let cap_err = mgr.capture(None, None, None).unwrap_err();
        assert!(cap_err.contains("logged-out metadata"));

        // add_start does not stash logged-out metadata or save it as restore_raw.
        let started = mgr.add_start().unwrap();
        assert!(!started.stashed_previous);
        let canceled = mgr.add_cancel().unwrap();
        assert!(!canceled.restored_previous_live);
        assert!(!token_file.exists());
    }

    #[test]
    fn switch_skips_when_already_current_and_completes_when_switch_incomplete() {
        let (_tmp, mgr, token_file, scope_dir) = setup();
        let alice = agy15_cred("alice@example.test", "acc-a1", "ref-a", "w-a");
        fs::write(&token_file, serde_json::to_vec(&alice).unwrap()).unwrap();
        mgr.capture(None, Some("main".into()), None).unwrap();

        let scope_file = scope_dir.join(DESKTOP_CREDENTIAL_SCOPE_FILENAME);
        fs::write(&scope_file, "keep-me").unwrap();

        // Already current and switch_incomplete == false: no-op, no backup, scope untouched.
        let sw = mgr.switch("main", true).unwrap();
        assert!(sw.already_current);
        assert!(sw.backup_file.is_none());
        assert!(sw.cleared_scope_files.is_empty());
        assert!(scope_file.is_file());

        // Simulate an interrupted prior switch (switch_incomplete == true) with refreshed live token.
        let mut store = mgr.load_store().unwrap();
        store.switch_incomplete = true;
        mgr.save_store(&store).unwrap();
        let alice_v2 = agy15_cred("alice@example.test", "acc-a2-fresh", "ref-a", "w-a");
        fs::write(&token_file, serde_json::to_vec(&alice_v2).unwrap()).unwrap();

        let retry = mgr.switch("main", true).unwrap();
        assert!(!retry.already_current);
        assert!(retry.backup_file.is_none());
        assert_eq!(retry.cleared_scope_files.len(), 1);
        assert!(!scope_file.exists());
        assert!(!mgr.load_store().unwrap().switch_incomplete);
        // Live token was reclaimed and not overwritten with stale copy.
        let live_json: Value = serde_json::from_str(&fs::read_to_string(&token_file).unwrap()).unwrap();
        assert_eq!(live_json["token"]["access_token"], "acc-a2-fresh");
    }

    #[test]
    fn switch_stashes_uncollected_and_dismissed_without_reimporting_and_aborts_on_corrupt_stash() {
        let (_tmp, mgr, token_file, _) = setup();
        let alice = agy15_cred("alice@example.test", "acc-a1", "ref-a", "w-a");
        let bob = agy15_cred("bob@example.test", "acc-b1", "ref-b", "w-b");
        let carol = agy15_cred("carol@example.test", "acc-c1", "ref-c", "w-c");

        fs::write(&token_file, serde_json::to_vec(&alice).unwrap()).unwrap();
        mgr.capture(None, Some("main".into()), None).unwrap();

        // Bob is live and uncollected; switching to Alice stashes Bob without importing him.
        let bob_raw = serde_json::to_string(&bob).unwrap();
        fs::write(&token_file, &bob_raw).unwrap();
        let sw = mgr.switch("main", false).unwrap();
        assert!(sw.stashed_previous);
        assert!(!mgr.load_store().unwrap().accounts.contains_key("email:bob@example.test"));
        assert_eq!(
            stash::raw_of(&mgr.stash_path(), "email:bob@example.test").as_deref(),
            Some(bob_raw.as_str())
        );

        // Formally capturing Bob cleans up his stash entry.
        fs::write(&token_file, &bob_raw).unwrap();
        mgr.capture(None, Some("bob".into()), None).unwrap();
        assert!(stash::raw_of(&mgr.stash_path(), "email:bob@example.test").is_none());

        // Removing Bob marks him dismissed; switching away while Bob is still live stashes him
        // instead of resurrecting him in agy_accounts.json.
        mgr.remove("bob").unwrap();
        let sw2 = mgr.switch("main", false).unwrap();
        assert!(sw2.stashed_previous);
        assert!(!mgr.load_store().unwrap().accounts.contains_key("email:bob@example.test"));
        assert_eq!(
            stash::raw_of(&mgr.stash_path(), "email:bob@example.test").as_deref(),
            Some(bob_raw.as_str())
        );

        // Corrupt stash aborts switch when live login needs stashing, leaving live file intact.
        fs::write(mgr.stash_path(), "{corrupt").unwrap();
        let carol_raw = serde_json::to_string(&carol).unwrap();
        fs::write(&token_file, &carol_raw).unwrap();
        let err = mgr.switch("main", false).unwrap_err();
        assert!(err.contains("cannot be parsed"));
        assert_eq!(fs::read_to_string(&token_file).unwrap(), carol_raw);
    }
}

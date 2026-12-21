use crate::fs_atomic::{remove_if_exists, write_atomic_verified};
use chrono::Utc;
use serde_json::Value;
use std::path::{Path, PathBuf};

pub const STANDALONE_TOKEN_FILENAME: &str = "jetski-standalone-oauth-token";
pub const STANDALONE_UNIFIED_TOKEN_FILENAME: &str = "jetski-standalone-oauth-token-unified";
pub const UNIFIED_SESSION_FLAG_FILENAME: &str = "jetski-standalone-oauth-token-unified-session";
pub const CLI_TOKEN_FILENAME: &str = "antigravity-oauth-token";
pub const CLI_UNIFIED_TOKEN_FILENAME: &str = "antigravity-oauth-token-unified";
pub const CLI_UNIFIED_SESSION_FLAG_FILENAME: &str = "antigravity-oauth-token-unified-session";
pub const DESKTOP_CREDENTIAL_SCOPE_FILENAME: &str = "credential-user-scope";

/// Returns true when the credential JSON belongs to Antigravity Unified Google Session.
pub fn is_unified_credential(credential: &Value) -> bool {
    credential.get("unified").and_then(Value::as_bool) == Some(true)
}

#[derive(Debug, Clone)]
pub struct FileLoginStore {
    pub token_file: PathBuf,
    pub unified_token_file: Option<PathBuf>,
    pub unified_flag_file: Option<PathBuf>,
    pub scope_dirs: Vec<PathBuf>,
}

impl FileLoginStore {
    pub fn new(token_file: PathBuf, scope_dirs: Vec<PathBuf>) -> Self {
        let (unified_token_file, unified_flag_file) =
            match token_file.file_name().and_then(|n| n.to_str()) {
                Some(STANDALONE_TOKEN_FILENAME) => (
                    Some(token_file.with_file_name(STANDALONE_UNIFIED_TOKEN_FILENAME)),
                    Some(token_file.with_file_name(UNIFIED_SESSION_FLAG_FILENAME)),
                ),
                Some(CLI_TOKEN_FILENAME) => (
                    Some(token_file.with_file_name(CLI_UNIFIED_TOKEN_FILENAME)),
                    Some(token_file.with_file_name(CLI_UNIFIED_SESSION_FLAG_FILENAME)),
                ),
                _ => (None, None),
            };
        Self {
            token_file,
            unified_token_file,
            unified_flag_file,
            scope_dirs,
        }
    }

    pub fn resolve(
        target_override: Option<PathBuf>,
        scope_dir_override: Option<PathBuf>,
    ) -> Result<Self, String> {
        let token_file = match target_override {
            Some(p) => p,
            None => default_token_file()?,
        };
        let scope_dirs = match scope_dir_override {
            Some(dir) => vec![dir],
            None => default_scope_dirs()?,
        };
        Ok(Self::new(token_file, scope_dirs))
    }

    pub fn has_unified_flag(&self) -> Result<bool, String> {
        let Some(flag) = self.unified_flag_file.as_deref() else {
            return Ok(false);
        };
        match std::fs::symlink_metadata(flag) {
            Ok(_) => Ok(true),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(error) => Err(format!(
                "Failed to inspect unified session flag {:?}: {error}",
                flag
            )),
        }
    }

    pub fn active_token_file(&self) -> Result<&Path, String> {
        if self.has_unified_flag()? {
            if let Some(unified) = self.unified_token_file.as_deref() {
                return Ok(unified);
            }
        }
        Ok(&self.token_file)
    }

    pub fn read_raw(&self) -> Result<Option<String>, String> {
        let active = self.active_token_file()?;
        match std::fs::read_to_string(active) {
            Ok(text) => Ok(Some(text)),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(format!(
                "Failed to read live credential file {:?}: {error}",
                active
            )),
        }
    }

    fn write_unified_raw_with(
        &self,
        raw: &str,
        create_backup: bool,
        write_flag: impl FnOnce(&Path) -> Result<(), String>,
    ) -> Result<Option<PathBuf>, String> {
        let unified_file = self
            .unified_token_file
            .as_deref()
            .ok_or_else(|| "Unified slot is not enabled for custom single-file target".to_string())?;
        let flag_file = self
            .unified_flag_file
            .as_deref()
            .ok_or_else(|| "Unified flag is not enabled for custom single-file target".to_string())?;

        let flag_existed = self.has_unified_flag()?;
        let previous_unified = match std::fs::read(unified_file) {
            Ok(bytes) => Some(bytes),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => {
                return Err(format!(
                    "Failed to snapshot existing unified credential file {:?}: {error}",
                    unified_file
                ));
            }
        };

        let backup_source = if flag_existed {
            unified_file
        } else {
            self.token_file.as_path()
        };
        let backup_path = if create_backup {
            backup_file_if_exists(backup_source)?
        } else {
            None
        };

        write_atomic_verified(unified_file, raw.as_bytes())?;

        if !flag_existed {
            if let Err(error) = write_flag(flag_file) {
                if let Some(prev) = previous_unified {
                    let _ = write_atomic_verified(unified_file, &prev);
                } else {
                    let _ = remove_if_exists(unified_file);
                }
                return Err(error);
            }
        }

        // Remove stale legacy token file once the unified slot and flag are safely committed.
        remove_if_exists(&self.token_file)?;

        Ok(backup_path)
    }

    fn write_unified_raw(&self, raw: &str, create_backup: bool) -> Result<Option<PathBuf>, String> {
        self.write_unified_raw_with(raw, create_backup, |flag| write_atomic_verified(flag, b""))
    }

    fn write_legacy_raw(&self, raw: &str, create_backup: bool) -> Result<Option<PathBuf>, String> {
        let flag_existed = self.has_unified_flag()?;
        let backup_source = if flag_existed {
            self.unified_token_file
                .as_deref()
                .unwrap_or(self.token_file.as_path())
        } else {
            self.token_file.as_path()
        };
        let backup_path = if create_backup {
            backup_file_if_exists(backup_source)?
        } else {
            None
        };

        write_atomic_verified(&self.token_file, raw.as_bytes())?;

        if flag_existed {
            if let Some(flag_file) = self.unified_flag_file.as_deref() {
                remove_if_exists(flag_file)?;
            }
        }
        if let Some(unified_file) = self.unified_token_file.as_deref() {
            remove_if_exists(unified_file)?;
        }

        Ok(backup_path)
    }

    pub fn write_raw(&self, raw: &str, create_backup: bool) -> Result<Option<PathBuf>, String> {
        if self.unified_token_file.is_none() {
            let backup_path = if create_backup {
                backup_file_if_exists(&self.token_file)?
            } else {
                None
            };
            write_atomic_verified(&self.token_file, raw.as_bytes())?;
            return Ok(backup_path);
        }

        match decode_credential_json(raw) {
            Ok(cred) if is_unified_credential(&cred) => self.write_unified_raw(raw, create_backup),
            Ok(_) => self.write_legacy_raw(raw, create_backup),
            Err(_) => {
                let active = self.active_token_file()?.to_path_buf();
                let backup_path = if create_backup {
                    backup_file_if_exists(&active)?
                } else {
                    None
                };
                write_atomic_verified(&active, raw.as_bytes())?;
                Ok(backup_path)
            }
        }
    }

    pub fn write_credential(
        &self,
        credential: &Value,
        create_backup: bool,
    ) -> Result<Option<PathBuf>, String> {
        let raw = serde_json::to_string(credential)
            .map_err(|e| format!("Failed to serialize credential JSON: {e}"))?;
        if self.unified_token_file.is_none() {
            let backup_path = if create_backup {
                backup_file_if_exists(&self.token_file)?
            } else {
                None
            };
            write_atomic_verified(&self.token_file, raw.as_bytes())?;
            return Ok(backup_path);
        }
        if is_unified_credential(credential) {
            self.write_unified_raw(&raw, create_backup)
        } else {
            self.write_legacy_raw(&raw, create_backup)
        }
    }

    /// Delete only the currently active slot's token file; preserves `jetski-standalone-oauth-token-unified-session`
    /// so `read_raw()` never falls through to a stale legacy file during an in-progress login flow.
    pub fn delete_token_file(&self) -> Result<bool, String> {
        let active = self.active_token_file()?.to_path_buf();
        remove_if_exists(&active)
    }

    /// Remove `credential-user-scope` from all candidate Antigravity config directories
    /// (covering both lowercase `antigravity` on Linux and capitalized `Antigravity`).
    pub fn clear_user_scope_files(&self) -> Result<Vec<PathBuf>, String> {
        let mut removed = Vec::new();
        for dir in &self.scope_dirs {
            let scope_path = dir.join(DESKTOP_CREDENTIAL_SCOPE_FILENAME);
            if remove_if_exists(&scope_path)? {
                removed.push(scope_path);
            }
        }
        Ok(removed)
    }

    pub fn existing_scope_files(&self) -> Vec<PathBuf> {
        self.scope_dirs
            .iter()
            .map(|dir| dir.join(DESKTOP_CREDENTIAL_SCOPE_FILENAME))
            .filter(|p| p.is_file())
            .collect()
    }
}

fn backup_file_if_exists(path: &Path) -> Result<Option<PathBuf>, String> {
    if !path.is_file() {
        return Ok(None);
    }
    let ts = Utc::now().format("%Y%m%d_%H%M%S_%3f");
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(STANDALONE_TOKEN_FILENAME);
    let backup = path.with_file_name(format!("{file_name}.bak.{ts}"));
    let old_bytes = std::fs::read(path)
        .map_err(|e| format!("Failed to read existing credential file for backup: {e}"))?;
    write_atomic_verified(&backup, &old_bytes)?;
    Ok(Some(backup))
}

pub fn decode_credential_json(raw: &str) -> Result<Value, String> {
    let trimmed = raw.trim();
    let value: Value = serde_json::from_str(trimmed)
        .map_err(|e| format!("Live credential file is not valid JSON: {e}"))?;
    if !value.is_object() {
        return Err("Live credential payload must be a JSON object.".into());
    }
    Ok(value)
}

pub fn default_token_file() -> Result<PathBuf, String> {
    if let Ok(override_path) = std::env::var("AGY_ACCOUNT_TARGET_FILE") {
        let trimmed = override_path.trim();
        if !trimmed.is_empty() {
            return Ok(PathBuf::from(trimmed));
        }
    }
    let home = dirs::home_dir().ok_or_else(|| "Failed to resolve home directory".to_string())?;
    Ok(home.join(".gemini").join(STANDALONE_TOKEN_FILENAME))
}

fn resolve_scope_dirs(
    os_config: Option<PathBuf>,
    xdg_config: Option<PathBuf>,
    home: &Path,
) -> Vec<PathBuf> {
    let mut config_roots = Vec::new();
    if let Some(root) = os_config {
        config_roots.push(root);
    }
    let fallback_xdg = xdg_config
        .filter(|p| p.is_absolute())
        .unwrap_or_else(|| home.join(".config"));
    if !config_roots.contains(&fallback_xdg) {
        config_roots.push(fallback_xdg);
    }

    let mut dirs = Vec::new();
    for root in config_roots {
        for name in ["antigravity", "Antigravity"] {
            let candidate = root.join(name);
            if !dirs.contains(&candidate) {
                dirs.push(candidate);
            }
        }
    }
    dirs
}

pub fn default_scope_dirs() -> Result<Vec<PathBuf>, String> {
    if let Ok(override_dir) = std::env::var("AGY_ACCOUNT_SCOPE_DIR") {
        let trimmed = override_dir.trim();
        if !trimmed.is_empty() {
            return Ok(vec![PathBuf::from(trimmed)]);
        }
    }
    let home = dirs::home_dir().ok_or_else(|| "Failed to resolve home directory".to_string())?;
    let xdg_config = std::env::var_os("XDG_CONFIG_HOME").map(PathBuf::from);
    Ok(resolve_scope_dirs(dirs::config_dir(), xdg_config, &home))
}

pub fn read_file_raw(path: &Path) -> Result<String, String> {
    std::fs::read_to_string(path).map_err(|e| format!("Failed to read {:?}: {e}", path))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::fs;

    #[test]
    fn unified_flag_routes_slots_and_supports_bidirectional_switching() {
        let dir = tempfile::tempdir().unwrap();
        let legacy_file = dir.path().join(STANDALONE_TOKEN_FILENAME);
        let unified_file = dir.path().join(STANDALONE_UNIFIED_TOKEN_FILENAME);
        let flag_file = dir.path().join(UNIFIED_SESSION_FLAG_FILENAME);
        assert_eq!(
            UNIFIED_SESSION_FLAG_FILENAME,
            "jetski-standalone-oauth-token-unified-session"
        );
        let store = FileLoginStore::new(legacy_file.clone(), vec![]);

        let legacy_alice = json!({
            "auth_method": "consumer",
            "id_token_email": "alice@example.test",
            "token": {"refresh_token": "r-alice"}
        });
        let unified_bob = json!({
            "auth_method": "consumer",
            "unified": true,
            "id_token_email": "bob@example.test",
            "token": {"refresh_token": "r-bob"}
        });

        // 1. Without flag, only legacy slot is read even if unified file has leftovers
        //    (and an unrelated legacy keyring name `antigravity-unified-session` does not trigger unified mode).
        fs::write(&legacy_file, serde_json::to_vec(&legacy_alice).unwrap()).unwrap();
        fs::write(&unified_file, serde_json::to_vec(&unified_bob).unwrap()).unwrap();
        fs::write(dir.path().join("antigravity-unified-session"), b"").unwrap();
        assert!(!store.has_unified_flag().unwrap());
        assert_eq!(
            decode_credential_json(&store.read_raw().unwrap().unwrap()).unwrap(),
            legacy_alice
        );

        // 2. Writing unified credential writes unified file, creates flag, and removes stale legacy file.
        let backup = store.write_credential(&unified_bob, true).unwrap();
        assert!(backup.is_some());
        assert!(flag_file.is_file());
        assert!(!legacy_file.exists());
        assert_eq!(store.active_token_file().unwrap(), unified_file.as_path());
        assert_eq!(
            decode_credential_json(&store.read_raw().unwrap().unwrap()).unwrap(),
            unified_bob
        );

        // 3. Deleting active slot keeps flag so read_raw() does not fall through even if a stray legacy file exists.
        fs::write(&legacy_file, serde_json::to_vec(&legacy_alice).unwrap()).unwrap();
        assert!(store.delete_token_file().unwrap());
        assert!(!unified_file.exists());
        assert!(flag_file.is_file());
        assert!(store.read_raw().unwrap().is_none());
        assert!(legacy_file.is_file());

        // 4. write_raw restores unified slot, recreates flag, and removes stray legacy file.
        fs::remove_file(&flag_file).unwrap();
        store
            .write_raw(&serde_json::to_string(&unified_bob).unwrap(), false)
            .unwrap();
        assert!(flag_file.is_file());
        assert!(!legacy_file.exists());
        assert_eq!(
            decode_credential_json(&store.read_raw().unwrap().unwrap()).unwrap(),
            unified_bob
        );

        // 5. Switching back to legacy writes legacy file, removes flag and unified file.
        store.write_credential(&legacy_alice, false).unwrap();
        assert!(!flag_file.exists());
        assert!(!unified_file.exists());
        assert_eq!(store.active_token_file().unwrap(), legacy_file.as_path());
        assert_eq!(
            decode_credential_json(&store.read_raw().unwrap().unwrap()).unwrap(),
            legacy_alice
        );
    }

    #[test]
    fn write_unified_rolls_back_when_flag_creation_fails() {
        let dir = tempfile::tempdir().unwrap();
        let legacy_file = dir.path().join(STANDALONE_TOKEN_FILENAME);
        let unified_file = dir.path().join(STANDALONE_UNIFIED_TOKEN_FILENAME);
        let flag_file = dir.path().join(UNIFIED_SESSION_FLAG_FILENAME);
        let store = FileLoginStore::new(legacy_file.clone(), vec![]);

        let legacy_alice = json!({
            "auth_method": "consumer",
            "id_token_email": "alice@example.test",
            "token": {"refresh_token": "r-alice"}
        });
        fs::write(&legacy_file, serde_json::to_vec(&legacy_alice).unwrap()).unwrap();

        let unified_bob = json!({
            "auth_method": "consumer",
            "unified": true,
            "id_token_email": "bob@example.test",
            "token": {"refresh_token": "r-bob"}
        });
        let raw = serde_json::to_string(&unified_bob).unwrap();
        let err = store
            .write_unified_raw_with(&raw, false, |_| Err("simulated disk full".into()))
            .unwrap_err();
        assert!(err.contains("simulated disk full"));
        assert!(!flag_file.exists());
        assert!(!unified_file.exists());
        assert!(legacy_file.is_file());
    }

    #[test]
    fn cli_token_filename_supports_unified_dual_slots() {
        let dir = tempfile::tempdir().unwrap();
        let cli_legacy = dir.path().join(CLI_TOKEN_FILENAME);
        let cli_unified = dir.path().join(CLI_UNIFIED_TOKEN_FILENAME);
        let cli_flag = dir.path().join(CLI_UNIFIED_SESSION_FLAG_FILENAME);
        let store = FileLoginStore::new(cli_legacy.clone(), vec![]);
        assert_eq!(store.unified_token_file.as_deref(), Some(cli_unified.as_path()));
        assert_eq!(store.unified_flag_file.as_deref(), Some(cli_flag.as_path()));

        let legacy_cred = json!({
            "auth_method": "consumer",
            "id_token_email": "alice@example.test",
            "token": {"refresh_token": "r-alice"}
        });
        let unified_cred = json!({
            "auth_method": "consumer",
            "unified": true,
            "id_token_email": "bob@example.test",
            "token": {"refresh_token": "r-bob"}
        });

        store.write_credential(&legacy_cred, false).unwrap();
        assert!(cli_legacy.is_file());
        assert!(!cli_flag.exists());

        store.write_credential(&unified_cred, false).unwrap();
        assert!(cli_unified.is_file());
        assert!(cli_flag.is_file());
        assert!(!cli_legacy.exists());
        assert_eq!(store.active_token_file().unwrap(), cli_unified.as_path());
        assert_eq!(
            decode_credential_json(&store.read_raw().unwrap().unwrap()).unwrap(),
            unified_cred
        );

        store.write_credential(&legacy_cred, false).unwrap();
        assert!(cli_legacy.is_file());
        assert!(!cli_unified.exists());
        assert!(!cli_flag.exists());
    }

    #[test]
    fn custom_non_slotted_target_stays_single_file() {
        let dir = tempfile::tempdir().unwrap();
        let custom = dir.path().join("custom-oauth-token");
        let store = FileLoginStore::new(custom.clone(), vec![]);
        assert!(store.unified_token_file.is_none());
        assert!(store.unified_flag_file.is_none());

        let unified_cred = json!({
            "auth_method": "consumer",
            "unified": true,
            "id_token_email": "bob@example.test",
            "token": {"refresh_token": "r-bob"}
        });
        store.write_credential(&unified_cred, false).unwrap();
        assert!(custom.is_file());
        assert!(!dir.path().join(UNIFIED_SESSION_FLAG_FILENAME).exists());
        assert!(!dir.path().join(STANDALONE_UNIFIED_TOKEN_FILENAME).exists());
        assert!(!dir.path().join(CLI_UNIFIED_SESSION_FLAG_FILENAME).exists());
        assert!(!dir.path().join(CLI_UNIFIED_TOKEN_FILENAME).exists());
    }

    #[test]
    fn resolve_scope_dirs_includes_os_config_and_deduplicates_xdg() {
        let home = PathBuf::from("/Users/alice");
        let mac_support = PathBuf::from("/Users/alice/Library/Application Support");
        let mac_dirs = resolve_scope_dirs(Some(mac_support.clone()), None, &home);
        assert_eq!(
            mac_dirs,
            vec![
                mac_support.join("antigravity"),
                mac_support.join("Antigravity"),
                home.join(".config").join("antigravity"),
                home.join(".config").join("Antigravity"),
            ]
        );

        let linux_home = PathBuf::from("/home/alice");
        let linux_cfg = linux_home.join(".config");
        let linux_dirs = resolve_scope_dirs(Some(linux_cfg.clone()), None, &linux_home);
        assert_eq!(
            linux_dirs,
            vec![
                linux_cfg.join("antigravity"),
                linux_cfg.join("Antigravity"),
            ]
        );
    }
}

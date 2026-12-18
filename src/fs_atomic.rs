use std::io::Write;
use std::path::{Path, PathBuf};
use uuid::Uuid;

/// Atomically write bytes to `target_path` with mode 0600 on Unix.
pub fn write_atomic<P: AsRef<Path>>(target_path: P, content: &[u8]) -> Result<(), String> {
    let target = target_path.as_ref();
    let parent_dir = target
        .parent()
        .ok_or_else(|| "Target path has no parent directory".to_string())?;
    std::fs::create_dir_all(parent_dir)
        .map_err(|e| format!("Failed to create parent directory {:?}: {e}", parent_dir))?;

    let file_name = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("file");
    let temp_path: PathBuf = parent_dir.join(format!("{file_name}.tmp.{}", Uuid::new_v4()));

    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }

    let mut file = options
        .open(&temp_path)
        .map_err(|e| format!("Failed to create temp file {:?}: {e}", temp_path))?;

    if let Err(e) = file.write_all(content) {
        let _ = std::fs::remove_file(&temp_path);
        return Err(format!("Failed to write temp file {:?}: {e}", temp_path));
    }

    if let Err(e) = file.sync_all() {
        let _ = std::fs::remove_file(&temp_path);
        return Err(format!("Failed to fsync temp file {:?}: {e}", temp_path));
    }

    drop(file);

    if let Err(e) = std::fs::rename(&temp_path, target) {
        let _ = std::fs::remove_file(&temp_path);
        return Err(format!("Failed to replace {:?}: {e}", target));
    }

    Ok(())
}

/// Reject symlinks and directories before atomically writing and verifying readback.
pub fn write_atomic_verified(target: &Path, content: &[u8]) -> Result<(), String> {
    match std::fs::symlink_metadata(target) {
        Ok(metadata) if !metadata.file_type().is_file() => {
            return Err("Target path must be a regular file, not a symlink or directory.".into());
        }
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(format!("Cannot inspect target file: {error}")),
    }

    let previous = match std::fs::read(target) {
        Ok(bytes) => Some(bytes),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => return Err(format!("Cannot snapshot target file: {error}")),
    };

    write_atomic(target, content)?;

    match std::fs::read(target) {
        Ok(actual) if actual == content => Ok(()),
        _ => {
            let recovered = if let Some(old) = previous {
                write_atomic(target, &old)
            } else {
                std::fs::remove_file(target).map_err(|e| e.to_string())
            };
            Err(if recovered.is_ok() {
                "Readback verification failed; previous file was restored.".into()
            } else {
                "Readback verification and recovery failed; check target file.".into()
            })
        }
    }
}

pub fn remove_if_exists(path: &Path) -> Result<bool, String> {
    match std::fs::symlink_metadata(path) {
        Ok(metadata) if !metadata.file_type().is_file() => {
            return Err(format!(
                "Refusing to remove non-regular file {:?}",
                path
            ));
        }
        Ok(_) => {
            std::fs::remove_file(path)
                .map_err(|e| format!("Failed to remove {:?}: {e}", path))?;
            Ok(true)
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(format!("Cannot inspect {:?}: {error}", path)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[cfg(unix)]
    #[test]
    fn enforces_0600_and_rejects_symlinks() {
        use std::os::unix::fs::PermissionsExt;

        let temp = tempfile::tempdir().unwrap();
        let target = temp.path().join("token.json");
        write_atomic_verified(&target, b"{\"a\":1}").unwrap();
        assert_eq!(
            fs::metadata(&target).unwrap().permissions().mode() & 0o777,
            0o600
        );

        let link = temp.path().join("link.json");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(write_atomic_verified(&link, b"{\"a\":2}")
            .unwrap_err()
            .contains("symlink"));
        assert!(remove_if_exists(&link).is_err());
        assert_eq!(fs::read(&target).unwrap(), b"{\"a\":1}");
    }
}

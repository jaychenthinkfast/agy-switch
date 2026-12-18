mod fs_atomic;
mod identity;
mod live_store;
mod manager;
mod stash;

use live_store::FileLoginStore;
use manager::{resolve_data_dir, AccountManager};
use std::path::PathBuf;
use std::process::ExitCode;

const VERSION: &str = env!("CARGO_PKG_VERSION");

const HELP: &str = "\
agy-switch - Zero-network Antigravity account manager (ported from cc-switch agy_account)

USAGE:
  agy-switch capture [--file PATH] [--label TEXT] [--email EMAIL] [--json]
  agy-switch add-start [--target-file PATH] [--scope-dir DIR] [--json]
  agy-switch add-finish [--label TEXT] [--email EMAIL] [--target-file PATH] [--json]
  agy-switch add-cancel [--target-file PATH] [--json]
  agy-switch add-watch [--timeout SECS] [--label TEXT] [--email EMAIL] [--target-file PATH] [--scope-dir DIR] [--json]
  agy-switch list [--target-file PATH] [--json]
  agy-switch current [--target-file PATH] [--scope-dir DIR] [--json]
  agy-switch switch <ID|EMAIL|LABEL> [--target-file PATH] [--scope-dir DIR] [--no-backup] [--json]
  agy-switch label <ID|EMAIL|LABEL> <NEW_LABEL> [--target-file PATH] [--json]
  agy-switch label <ID|EMAIL|LABEL> --clear [--target-file PATH] [--json]
  agy-switch remove <ID|EMAIL|LABEL> [--json]
  agy-switch --version
  agy-switch --help

ADD ACCOUNT:
  1. Capture current live login (or an explicit backup file):
     agy-switch capture [--label <LABEL>] [--file <PATH>] [--email <EMAIL>]
     - Imports the current live credential into the local store without logging out.
     - Re-running `capture` on an already saved account updates its stored token (and overwrites its label if --label is provided).

  2. Add a new account (two-phase flow, recommended for Cursor Remote / window reload):
     a) agy-switch add-start
        Saves/reclaims the current account, writes a rollback snapshot, and clears the live token + user-scope cache.
     b) Reload Cursor (`Developer: Reload Window`) or open official Antigravity / `agy`, then sign in with the new Google account.
     c) agy-switch add-finish [--label <LABEL>] [--email <EMAIL>]
        Captures the new credential into the local store and clears the pending flow.
     - Run `agy-switch add-cancel` at any time before `add-finish` to restore the previous account.

  3. Add a new account (single-command polling, for external SSH terminals):
     agy-switch add-watch [--timeout <SECS>] [--label <LABEL>] [--email <EMAIL>]
     - Runs `add-start`, waits for the new login (default timeout: 600s), and auto-restores on timeout.

LABELS:
  Set or overwrite a label on any saved account (does not touch the live credential file):
    agy-switch label <ID|EMAIL|LABEL> <NEW_LABEL>
    Example: agy-switch label user@gmail.com main
    Example: agy-switch label old-label new-label

  Clear an existing label:
    agy-switch label <ID|EMAIL|LABEL> --clear
    Example: agy-switch label main --clear

  Rules:
    - <ID|EMAIL|LABEL> matches by exact ID, email (case-insensitive), or current label (case-insensitive).
    - Labels are trimmed and must be unique across accounts (case-insensitive) in `label`, `capture`, `add-finish`, and `add-watch`.
    - Empty/whitespace labels are rejected; use `--clear` to remove a label.

DESIGN:
  - Zero network calls: never contacts Google OAuth or internal Antigravity APIs.
  - Accounts are added via first-party official Antigravity / agy sign-in.
  - Verbatim credential JSON is preserved and restored; official client refreshes expired tokens itself.

ENVIRONMENT:
  AGY_ACCOUNT_DATA_DIR     Override local store directory (default: ~/.agy_account_cli)
  AGY_ACCOUNT_TARGET_FILE  Override live credential file (default: ~/.gemini/jetski-standalone-oauth-token)
  AGY_ACCOUNT_SCOPE_DIR    Override scope cache directory (default: ~/.config/{antigravity,Antigravity})
";

#[derive(Debug)]
struct CliError {
    code: u8,
    message: String,
}

impl CliError {
    fn usage(msg: impl Into<String>) -> Self {
        Self {
            code: 2,
            message: msg.into(),
        }
    }
    fn runtime(msg: impl Into<String>) -> Self {
        Self {
            code: 1,
            message: msg.into(),
        }
    }
}

fn next_value(args: &[String], i: &mut usize, flag: &str) -> Result<String, CliError> {
    *i += 1;
    args.get(*i)
        .cloned()
        .ok_or_else(|| CliError::usage(format!("Missing value for {flag}")))
}

fn to_json<T: serde::Serialize>(value: &T) -> Result<String, CliError> {
    serde_json::to_string_pretty(value).map_err(|e| CliError::runtime(e.to_string()))
}

fn run(args: Vec<String>) -> Result<String, CliError> {
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help" | "help") {
        return Ok(HELP.to_string());
    }
    if matches!(args[0].as_str(), "-V" | "--version") {
        return Ok(format!("agy-switch {VERSION}"));
    }

    let data_dir = resolve_data_dir().map_err(CliError::runtime)?;
    run_with_data_dir(data_dir, args)
}

fn run_with_data_dir(data_dir: PathBuf, args: Vec<String>) -> Result<String, CliError> {
    let cmd = args[0].as_str();
    let rest = &args[1..];

    match cmd {
        "capture" => {
            let mut file: Option<PathBuf> = None;
            let mut label: Option<String> = None;
            let mut email: Option<String> = None;
            let mut target_file: Option<PathBuf> = None;
            let mut json = false;

            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--file" => file = Some(PathBuf::from(next_value(rest, &mut i, "--file")?)),
                    "--target-file" => {
                        target_file =
                            Some(PathBuf::from(next_value(rest, &mut i, "--target-file")?))
                    }
                    "--label" => label = Some(next_value(rest, &mut i, "--label")?),
                    "--email" => email = Some(next_value(rest, &mut i, "--email")?),
                    "--json" => json = true,
                    other => return Err(CliError::usage(format!("Unknown argument: {other}"))),
                }
                i += 1;
            }

            let store = FileLoginStore::resolve(target_file, None).map_err(CliError::runtime)?;
            let mgr = AccountManager::new(data_dir, store);
            let account = mgr
                .capture(file.as_deref(), label, email.as_deref())
                .map_err(CliError::runtime)?;

            if json {
                return to_json(&serde_json::json!({
                    "schema_version": 1,
                    "captured": true,
                    "account": account
                }));
            }
            let email_disp = account.email.as_deref().unwrap_or("(no email)");
            Ok(format!("Captured {email_disp} ({})", account.id))
        }

        "add-start" => {
            let mut target_file: Option<PathBuf> = None;
            let mut scope_dir: Option<PathBuf> = None;
            let mut json = false;

            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--target-file" => {
                        target_file =
                            Some(PathBuf::from(next_value(rest, &mut i, "--target-file")?))
                    }
                    "--scope-dir" => {
                        scope_dir = Some(PathBuf::from(next_value(rest, &mut i, "--scope-dir")?))
                    }
                    "--json" => json = true,
                    other => return Err(CliError::usage(format!("Unknown argument: {other}"))),
                }
                i += 1;
            }

            let store =
                FileLoginStore::resolve(target_file, scope_dir).map_err(CliError::runtime)?;
            let mgr = AccountManager::new(data_dir, store);
            let report = mgr.add_start().map_err(CliError::runtime)?;
            if json {
                return to_json(&serde_json::json!({
                    "schema_version": 1,
                    "started": true,
                    "report": report
                }));
            }
            Ok(format!(
                "Prepared native login (cleared {}).\n1. Reload Cursor / open official Antigravity or `agy` and sign in with the new Google account.\n2. Run `agy-switch add-finish` to save it (or `agy-switch add-cancel` to restore the previous account).",
                report.target_file.display()
            ))
        }

        "add-finish" => {
            let mut label: Option<String> = None;
            let mut email: Option<String> = None;
            let mut target_file: Option<PathBuf> = None;
            let mut json = false;

            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--label" => label = Some(next_value(rest, &mut i, "--label")?),
                    "--email" => email = Some(next_value(rest, &mut i, "--email")?),
                    "--target-file" => {
                        target_file =
                            Some(PathBuf::from(next_value(rest, &mut i, "--target-file")?))
                    }
                    "--json" => json = true,
                    other => return Err(CliError::usage(format!("Unknown argument: {other}"))),
                }
                i += 1;
            }

            let store = FileLoginStore::resolve(target_file, None).map_err(CliError::runtime)?;
            let mgr = AccountManager::new(data_dir, store);
            let report = mgr
                .add_finish(label, email.as_deref())
                .map_err(CliError::runtime)?;
            if json {
                return to_json(&serde_json::json!({
                    "schema_version": 1,
                    "added": true,
                    "report": report
                }));
            }
            let email_disp = report.account.email.as_deref().unwrap_or("(no email)");
            Ok(format!("Saved new account {email_disp} ({})", report.account.id))
        }

        "add-cancel" => {
            let mut target_file: Option<PathBuf> = None;
            let mut json = false;

            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--target-file" => {
                        target_file =
                            Some(PathBuf::from(next_value(rest, &mut i, "--target-file")?))
                    }
                    "--json" => json = true,
                    other => return Err(CliError::usage(format!("Unknown argument: {other}"))),
                }
                i += 1;
            }

            let store = FileLoginStore::resolve(target_file, None).map_err(CliError::runtime)?;
            let mgr = AccountManager::new(data_dir, store);
            let report = mgr.add_cancel().map_err(CliError::runtime)?;
            if json {
                return to_json(&serde_json::json!({
                    "schema_version": 1,
                    "canceled": true,
                    "report": report
                }));
            }
            Ok(if report.restored_previous_live {
                format!(
                    "Canceled add-account flow and restored {}.",
                    report.target_file.display()
                )
            } else {
                "Canceled add-account flow (live file was already present or no snapshot existed)."
                    .to_string()
            })
        }

        "add-watch" => {
            let mut timeout_secs: u64 = 600;
            let mut label: Option<String> = None;
            let mut email: Option<String> = None;
            let mut target_file: Option<PathBuf> = None;
            let mut scope_dir: Option<PathBuf> = None;
            let mut json = false;

            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--timeout" => {
                        let raw = next_value(rest, &mut i, "--timeout")?;
                        timeout_secs = raw
                            .parse::<u64>()
                            .map_err(|_| CliError::usage("Invalid --timeout value"))?;
                    }
                    "--label" => label = Some(next_value(rest, &mut i, "--label")?),
                    "--email" => email = Some(next_value(rest, &mut i, "--email")?),
                    "--target-file" => {
                        target_file =
                            Some(PathBuf::from(next_value(rest, &mut i, "--target-file")?))
                    }
                    "--scope-dir" => {
                        scope_dir = Some(PathBuf::from(next_value(rest, &mut i, "--scope-dir")?))
                    }
                    "--json" => json = true,
                    other => return Err(CliError::usage(format!("Unknown argument: {other}"))),
                }
                i += 1;
            }

            let store =
                FileLoginStore::resolve(target_file, scope_dir).map_err(CliError::runtime)?;
            let mgr = AccountManager::new(data_dir, store);
            let report = mgr
                .add_watch(timeout_secs, label, email.as_deref())
                .map_err(CliError::runtime)?;
            if json {
                return to_json(&serde_json::json!({
                    "schema_version": 1,
                    "added": true,
                    "report": report
                }));
            }
            let email_disp = report.account.email.as_deref().unwrap_or("(no email)");
            Ok(format!("Saved new account {email_disp} ({})", report.account.id))
        }

        "list" => {
            let mut target_file: Option<PathBuf> = None;
            let mut json = false;
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--target-file" => {
                        target_file =
                            Some(PathBuf::from(next_value(rest, &mut i, "--target-file")?))
                    }
                    "--json" => json = true,
                    other => return Err(CliError::usage(format!("Unknown argument: {other}"))),
                }
                i += 1;
            }

            let store = FileLoginStore::resolve(target_file, None).map_err(CliError::runtime)?;
            let mgr = AccountManager::new(data_dir, store);
            let report = mgr.list().map_err(CliError::runtime)?;
            if json {
                return to_json(&serde_json::json!({
                    "schema_version": 1,
                    "report": report
                }));
            }

            let mut lines = Vec::new();
            if report.accounts.is_empty() {
                lines.push("No saved accounts.".to_string());
            } else {
                for acc in &report.accounts {
                    let mark = if acc.is_current { "*" } else { " " };
                    let email = acc.email.as_deref().unwrap_or("(no email)");
                    let label = acc
                        .label
                        .as_deref()
                        .map(|l| format!(" [{l}]"))
                        .unwrap_or_default();
                    lines.push(format!("{mark} {}  {}{}", acc.id, email, label));
                }
            }
            if let Some(untracked) = report.live_untracked_email {
                lines.push(format!(
                    "(live untracked login present: {untracked}; run `capture` to save)"
                ));
            } else if report.live_unrecognized {
                lines.push("(live credential file present but unrecognized)".to_string());
            }
            if report.pending_login {
                lines.push("(pending add-account flow in progress; run `add-finish` or `add-cancel`)".to_string());
            }
            Ok(lines.join("\n"))
        }

        "current" => {
            let mut target_file: Option<PathBuf> = None;
            let mut scope_dir: Option<PathBuf> = None;
            let mut json = false;
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--target-file" => {
                        target_file =
                            Some(PathBuf::from(next_value(rest, &mut i, "--target-file")?))
                    }
                    "--scope-dir" => {
                        scope_dir = Some(PathBuf::from(next_value(rest, &mut i, "--scope-dir")?))
                    }
                    "--json" => json = true,
                    other => return Err(CliError::usage(format!("Unknown argument: {other}"))),
                }
                i += 1;
            }

            let store =
                FileLoginStore::resolve(target_file, scope_dir).map_err(CliError::runtime)?;
            let mgr = AccountManager::new(data_dir, store);
            let report = mgr.current().map_err(CliError::runtime)?;
            if json {
                return to_json(&serde_json::json!({
                    "schema_version": 1,
                    "report": report
                }));
            }

            let matched = match &report.matched_account {
                Some(acc) => format!(
                    "{} ({})",
                    acc.email.as_deref().unwrap_or("(no email)"),
                    acc.id
                ),
                None if report.live_unrecognized => "unrecognized".to_string(),
                None => match &report.live_email {
                    Some(email) => format!("untracked ({email})"),
                    None => "None (not logged in)".to_string(),
                },
            };
            let slot = if report.unified_session {
                "unified"
            } else {
                "legacy"
            };
            Ok(format!(
                "Live account: {matched}\nTarget file: {} [slot={slot}, exists={}, auth_method={}, expiry={}]\nScope files present: {}\nPending add-account flow: {}",
                report.target_file.display(),
                report.target_exists,
                report.auth_method.as_deref().unwrap_or("unknown"),
                report.expiry.as_deref().unwrap_or("unknown"),
                report.scope_files_present.len(),
                report.pending_login
            ))
        }

        "switch" => {
            let mut selector: Option<String> = None;
            let mut target_file: Option<PathBuf> = None;
            let mut scope_dir: Option<PathBuf> = None;
            let mut create_backup = true;
            let mut json = false;

            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--target-file" => {
                        target_file =
                            Some(PathBuf::from(next_value(rest, &mut i, "--target-file")?))
                    }
                    "--scope-dir" => {
                        scope_dir = Some(PathBuf::from(next_value(rest, &mut i, "--scope-dir")?))
                    }
                    "--no-backup" => create_backup = false,
                    "--json" => json = true,
                    other if other.starts_with('-') => {
                        return Err(CliError::usage(format!("Unknown argument: {other}")));
                    }
                    other => {
                        if selector.is_none() {
                            selector = Some(other.to_string());
                        } else {
                            return Err(CliError::usage(format!("Unexpected argument: {other}")));
                        }
                    }
                }
                i += 1;
            }

            let selector =
                selector.ok_or_else(|| CliError::usage("Missing <ID|EMAIL|LABEL> argument"))?;
            let store =
                FileLoginStore::resolve(target_file, scope_dir).map_err(CliError::runtime)?;
            let mgr = AccountManager::new(data_dir, store);
            let report = mgr
                .switch(&selector, create_backup)
                .map_err(CliError::runtime)?;
            if json {
                return to_json(&serde_json::json!({
                    "schema_version": 1,
                    "switched": true,
                    "report": report
                }));
            }
            let email = report.switched_to.email.as_deref().unwrap_or("(no email)");
            if report.already_current {
                return Ok(format!(
                    "Already using {email} ({}). No changes written.",
                    report.switched_to.id
                ));
            }
            let backup_line = report
                .backup_file
                .map(|p| format!("\nBackup saved: {}", p.display()))
                .unwrap_or_default();
            Ok(format!(
                "Switched to {email} ({})\nWritten to: {}{backup_line}\nCleared scope files: {}\nReload Cursor window or start a new agy session; the official client will refresh tokens automatically if needed.",
                report.switched_to.id,
                report.target_file.display(),
                report.cleared_scope_files.len()
            ))
        }

        "label" => {
            let mut selector: Option<String> = None;
            let mut new_label: Option<String> = None;
            let mut clear = false;
            let mut target_file: Option<PathBuf> = None;
            let mut json = false;

            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--clear" => clear = true,
                    "--target-file" => {
                        target_file =
                            Some(PathBuf::from(next_value(rest, &mut i, "--target-file")?))
                    }
                    "--json" => json = true,
                    other if other.starts_with('-') => {
                        return Err(CliError::usage(format!("Unknown argument: {other}")));
                    }
                    other => {
                        if selector.is_none() {
                            selector = Some(other.to_string());
                        } else if new_label.is_none() {
                            new_label = Some(other.to_string());
                        } else {
                            return Err(CliError::usage(format!("Unexpected argument: {other}")));
                        }
                    }
                }
                i += 1;
            }

            let selector =
                selector.ok_or_else(|| CliError::usage("Missing <ID|EMAIL|LABEL> argument"))?;
            if clear && new_label.is_some() {
                return Err(CliError::usage(
                    "Cannot specify both <NEW_LABEL> and --clear",
                ));
            }
            if !clear && new_label.is_none() {
                return Err(CliError::usage(
                    "Missing <NEW_LABEL> argument (or pass --clear to remove label)",
                ));
            }

            let store = FileLoginStore::resolve(target_file, None).map_err(CliError::runtime)?;
            let mgr = AccountManager::new(data_dir, store);
            let account = mgr
                .set_label(&selector, new_label.as_deref())
                .map_err(CliError::runtime)?;
            if json {
                return to_json(&serde_json::json!({
                    "schema_version": 1,
                    "updated": true,
                    "account": account
                }));
            }
            let email = account.email.as_deref().unwrap_or("(no email)");
            Ok(match account.label.as_deref() {
                Some(l) => format!("Updated label for {email} ({}) to '{l}'.", account.id),
                None => format!("Cleared label for {email} ({}).", account.id),
            })
        }

        "remove" => {
            let mut selector: Option<String> = None;
            let mut json = false;
            for arg in rest {
                if arg == "--json" {
                    json = true;
                } else if arg.starts_with('-') {
                    return Err(CliError::usage(format!("Unknown argument: {arg}")));
                } else if selector.is_none() {
                    selector = Some(arg.clone());
                } else {
                    return Err(CliError::usage(format!("Unexpected argument: {arg}")));
                }
            }
            let selector =
                selector.ok_or_else(|| CliError::usage("Missing <ID|EMAIL|LABEL> argument"))?;
            let store = FileLoginStore::resolve(None, None).map_err(CliError::runtime)?;
            let mgr = AccountManager::new(data_dir, store);
            let removed = mgr.remove(&selector).map_err(CliError::runtime)?;
            if json {
                return to_json(&serde_json::json!({
                    "schema_version": 1,
                    "removed": true,
                    "account": removed
                }));
            }
            let email = removed.email.as_deref().unwrap_or("(no email)");
            Ok(format!(
                "Removed local copy for {email} ({}). Live credential file was not modified.",
                removed.id
            ))
        }

        other => Err(CliError::usage(format!(
            "Unknown command '{other}'. Run with --help."
        ))),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(args) {
        Ok(output) => {
            if !output.is_empty() {
                println!("{output}");
            }
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("Error: {}", err.message);
            ExitCode::from(err.code)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::fs;

    fn vec_args(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn label_cli_parses_validates_and_outputs_json() {
        let temp = tempfile::tempdir().unwrap();
        let data_dir = temp.path().join("data");
        let token_file = temp.path().join("jetski-standalone-oauth-token");
        let cred = json!({
            "auth_method": "consumer",
            "id_token_email": "alice@example.test",
            "writer_id": "w-a",
            "token": {
                "access_token": "acc-a1",
                "expires_in": 3599,
                "expiry": "2026-11-30T03:00:00.000000Z",
                "refresh_token": "ref-a",
                "token_type": "Bearer"
            }
        });
        fs::write(&token_file, serde_json::to_vec(&cred).unwrap()).unwrap();
        let tf = token_file.to_str().unwrap();

        run_with_data_dir(data_dir.clone(), vec_args(&["capture", "--target-file", tf])).unwrap();

        // Missing arguments -> exit code 2.
        let err = run_with_data_dir(data_dir.clone(), vec_args(&["label"])).unwrap_err();
        assert_eq!(err.code, 2);
        let err = run_with_data_dir(
            data_dir.clone(),
            vec_args(&["label", "alice@example.test"]),
        )
        .unwrap_err();
        assert_eq!(err.code, 2);

        // Both <NEW_LABEL> and --clear -> exit code 2.
        let err = run_with_data_dir(
            data_dir.clone(),
            vec_args(&["label", "alice@example.test", "main", "--clear"]),
        )
        .unwrap_err();
        assert_eq!(err.code, 2);

        // Set label with --json.
        let out = run_with_data_dir(
            data_dir.clone(),
            vec_args(&[
                "label",
                "alice@example.test",
                "main",
                "--target-file",
                tf,
                "--json",
            ]),
        )
        .unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert_eq!(parsed["schema_version"], 1);
        assert_eq!(parsed["updated"], true);
        assert_eq!(parsed["account"]["label"], "main");
        assert_eq!(parsed["account"]["is_current"], true);

        // Clear label.
        let out = run_with_data_dir(
            data_dir,
            vec_args(&["label", "main", "--clear", "--target-file", tf]),
        )
        .unwrap();
        assert!(out.contains("Cleared label for alice@example.test"));
    }
}

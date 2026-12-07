//! `ctx endpoint approver`, and signing approvals and task authorizations with an
//! approver key (see `contextos_endpoint::approver`).
//!
//! The passphrase is read from the terminal (`/dev/tty`) with echo off, or from an
//! environment variable named on the command line for automation. Once the trust
//! file lists approvers, `approve` and `authorize` must sign: an unsigned grant would
//! be written and then ignored by the hook.

use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use contextos_endpoint::approver::{self, KeyFile};
use contextos_endpoint::bundle::TrustedKey;
use contextos_endpoint::engine::Trust;
use contextos_endpoint::fleet::DeviceKey;
use contextos_endpoint::store::{Store, read_json, write_json};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::Failure;
use crate::endpoint_args::{ApproverCommand, Signer};

fn keys_dir() -> PathBuf {
    approver::default_dir(std::env::var_os("HOME").map(PathBuf::from).as_deref())
}

fn usage(e: impl std::fmt::Display) -> Failure {
    Failure::Usage(e.to_string())
}

/// Sets the terminal's echo on or off; reads and writes go through `/dev/tty`.
fn echo(on: bool) {
    if let Ok(tty) = std::fs::File::open("/dev/tty") {
        let _ = Command::new("stty")
            .arg(if on { "echo" } else { "-echo" })
            .stdin(tty)
            .stderr(Stdio::null())
            .status();
    }
}

fn passphrase(signer: &Signer, prompt: &str) -> Result<Zeroizing<String>, Failure> {
    if let Some(name) = &signer.passphrase_env {
        return std::env::var(name)
            .map(Zeroizing::new)
            .map_err(|_| usage(format!("{name} is not set")));
    }
    let mut tty = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")
        .map_err(|e| usage(format!("a passphrase needs a terminal (or --passphrase-env): {e}")))?;
    write!(tty, "{prompt}").map_err(usage)?;
    tty.flush().map_err(usage)?;
    echo(false);
    let mut line = Zeroizing::new(String::new());
    let read = BufReader::new(&tty).read_line(&mut line);
    echo(true);
    let _ = writeln!(tty);
    read.map_err(usage)?;
    Ok(Zeroizing::new(line.trim_end_matches(['\n', '\r']).to_owned()))
}

/// Approver `kid`'s key, opened with its passphrase, whatever the trust file lists:
/// for signing decisions elsewhere (`ctx scan-findings resolve --approver`).
pub(crate) fn open_key(kid: &str, signer: &Signer) -> Result<DeviceKey, Failure> {
    let file: KeyFile = read_json(&key_path(&keys_dir(), kid))
        .map_err(usage)?
        .ok_or_else(|| usage(format!("no key file for approver {kid} in ~/.contextos/approvers")))?;
    let secret = passphrase(signer, &format!("Passphrase for approver {kid}: "))?;
    file.open(&secret).map_err(usage)
}

fn key_path(dir: &Path, kid: &str) -> PathBuf {
    dir.join(format!("{}.json", contextos_endpoint::store::safe(kid)))
}

pub(crate) fn command(store: &Store, command: ApproverCommand) -> Result<Value, Failure> {
    match command {
        ApproverCommand::Init { kid, signer } => {
            let dir = keys_dir();
            let path = key_path(&dir, &kid);
            if path.exists() {
                return Err(usage(format!("{} exists; choose another --kid", path.display())));
            }
            let first = passphrase(&signer, &format!("Passphrase for approver {kid}: "))?;
            if signer.passphrase_env.is_none() {
                let again = passphrase(&signer, "Again: ")?;
                if *again != *first {
                    return Err(usage("the passphrases differ"));
                }
            }
            let (file, _) = KeyFile::create(&kid, &first).map_err(usage)?;
            write_json(&path, &file).map_err(usage)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).map_err(usage)?;
            }
            Ok(json!({"kid": kid, "public_key": file.public_key, "key_file": path,
                "next": format!("ctx endpoint approver trust --kid {kid} --public-key {}", file.public_key)}))
        }
        ApproverCommand::Trust { kid, public_key } => {
            let path = store.dir.join("trust.json");
            let mut trust: Trust = read_json(&path).map_err(usage)?.unwrap_or_default();
            trust.approvers.retain(|k| k.kid != kid);
            trust.approvers.push(TrustedKey {
                kid: kid.clone(),
                public_key,
            });
            write_json(&path, &trust).map_err(usage)?;
            Ok(
                json!({"approvers": trust.approvers.iter().map(|k| &k.kid).collect::<Vec<_>>(),
                "note": "approvals and task authorizations now need one of these signatures"}),
            )
        }
    }
}

/// The approver key to sign with, when the trust file lists approvers; `None` when it
/// lists none and no approver was named (grants then work as before).
pub(crate) fn signing_key(store: &Store, signer: &Signer) -> Result<Option<(String, DeviceKey)>, Failure> {
    let dir = keys_dir();
    // State owned by the endpoint service: this user cannot read which approvers
    // are listed. Sign with the key named, or the only one this user has; the
    // service checks the signature.
    if read_json::<serde_json::Value>(&store.dir.join("trust.json")).is_err() {
        let kid = if let Some(kid) = &signer.approver {
            kid.clone()
        } else {
            let mine: Vec<String> = std::fs::read_dir(&dir)
                .map(|entries| {
                    entries
                        .filter_map(Result::ok)
                        .filter_map(|e| e.file_name().to_str()?.strip_suffix(".json").map(String::from))
                        .collect()
                })
                .unwrap_or_default();
            match mine.as_slice() {
                [only] => only.clone(),
                [] => return Ok(None),
                _ => {
                    return Err(usage(format!(
                        "several approver keys ({}); name one with --approver",
                        mine.join(", ")
                    )));
                }
            }
        };
        return open_key(&kid, signer).map(|key| Some((kid, key)));
    }
    let approvers = store.approvers();
    if approvers.is_empty() && signer.approver.is_none() {
        return Ok(None);
    }
    let kid = if let Some(kid) = &signer.approver {
        kid.clone()
    } else {
        let mine: Vec<String> = approvers
            .iter()
            .map(|k| k.kid.clone())
            .filter(|kid| key_path(&dir, kid).exists())
            .collect();
        match mine.as_slice() {
            [only] => only.clone(),
            [] => {
                return Err(usage(
                    "the trust file requires an approver signature and no approver key of yours is in ~/.contextos/approvers",
                ));
            }
            _ => {
                return Err(usage(format!(
                    "several approver keys ({}); name one with --approver",
                    mine.join(", ")
                )));
            }
        }
    };
    if !approvers.iter().any(|k| k.kid == kid) {
        return Err(usage(format!(
            "approver {kid} is not in the trust file: its signature would not count"
        )));
    }
    open_key(&kid, signer).map(|key| Some((kid, key)))
}

#![allow(clippy::unwrap_used, clippy::expect_used)]
//! `openmail-mcp attachments ...` against a real SQLite registry and blob store in a temp state
//! dir, exercising the same binary an operator runs.
use std::path::{Path, PathBuf};

use assert_cmd::Command;
use serde_json::Value;
use sha2::{Digest, Sha256};

const CFG: &str = r#"
version = 1
[[account]]
id = "work"
display_name = "Work"
email = "work@example.com"
auth = "password"
credential = { kind = "env", var = "OPENMAIL_TEST_UNUSED" }
imap = { host = "imap.example.com", port = 993, tls = "implicit" }
smtp = { host = "smtp.example.com", port = 465, tls = "implicit" }
"#;
const PDF: &[u8] = b"%PDF-1.7\n1 0 obj<</Type/Catalog>>endobj\n%%EOF\n";

struct Env {
    dir: tempfile::TempDir,
    config: PathBuf,
}

impl Env {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("config.toml");
        std::fs::write(&config, CFG).unwrap();
        Self { dir, config }
    }

    fn file(&self, name: &str, bytes: &[u8]) -> PathBuf {
        let p = self.dir.path().join(name);
        std::fs::write(&p, bytes).unwrap();
        p
    }

    fn cmd(&self, args: &[&str]) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_openmail-mcp"));
        c.arg("--config")
            .arg(&self.config)
            .arg("attachments")
            .args(args);
        c.env("OPENMAIL_STATE_DIR", self.dir.path().join("state"));
        for var in std::env::vars()
            .map(|(k, _)| k)
            .filter(|k| k.starts_with("OPENMAIL_ATTACH"))
        {
            c.env_remove(var);
        }
        c
    }

    fn json(&self, args: &[&str]) -> Value {
        let out = self
            .cmd(args)
            .arg("--json")
            .assert()
            .success()
            .get_output()
            .stdout
            .clone();
        serde_json::from_slice(&out)
            .unwrap_or_else(|e| panic!("not JSON ({e}): {}", String::from_utf8_lossy(&out)))
    }
}

fn path_str(p: &Path) -> &str {
    p.to_str().unwrap()
}

fn hex(b: &[u8]) -> String {
    Sha256::digest(b)
        .iter()
        .map(|x| format!("{x:02x}"))
        .collect()
}

#[test]
fn add_pdf_prints_id_and_matching_sha256() {
    let e = Env::new();
    let f = e.file("Order Form.pdf", PDF);
    let j = e.json(&["add", "--account", "work", path_str(&f)]);
    assert!(j["attachment_id"].as_str().unwrap().starts_with("att_"));
    assert_eq!(j["sha256"], hex(PDF));
    assert_eq!(j["size_bytes"], PDF.len());
    assert_eq!(j["status"], "READY");
    assert_eq!(j["filename"], "Order Form.pdf");
    assert_eq!(j["av_scanned"], false);
    assert!(j["expires_at"].as_str().unwrap().contains('T'));
}

#[test]
fn add_readable_output_has_the_key_fields() {
    let e = Env::new();
    let f = e.file("a.pdf", PDF);
    let out = e
        .cmd(&[
            "add",
            "--account",
            "work",
            path_str(&f),
            "--filename",
            "Renamed.pdf",
            "--purpose",
            "q3",
        ])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let text = String::from_utf8_lossy(&out);
    for key in [
        "attachment_id: att_",
        "filename: Renamed.pdf",
        &format!("sha256: {}", hex(PDF)),
        "state: READY",
        "expires_at:",
    ] {
        assert!(text.contains(key), "missing `{key}` in:\n{text}");
    }
}

#[test]
fn executable_named_pdf_is_quarantined_with_a_nonzero_exit() {
    let e = Env::new();
    let mut exe = b"MZ\x90\x00\x03\x00\x00\x00\x04\x00\x00\x00\xff\xff\x00\x00".to_vec();
    exe.extend_from_slice(&[0u8; 64]);
    let f = e.file("invoice.pdf", &exe);
    let a = e
        .cmd(&["add", "--account", "work", path_str(&f), "--json"])
        .assert()
        .failure();
    let out = a.get_output();
    let j: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(j["status"], "QUARANTINED");
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("QUARANTINED") && err.contains("cannot be sent"),
        "{err}"
    );
}

#[test]
fn list_status_delete_round_trip() {
    let e = Env::new();
    let f = e.file("a.pdf", PDF);
    let id = e.json(&["add", "--account", "work", path_str(&f)])["attachment_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let list = e.json(&["list", "--account", "work"]);
    assert_eq!(list.as_array().unwrap().len(), 1);
    assert_eq!(list[0]["attachment_id"], id.as_str());
    assert_eq!(
        e.json(&["status", "--account", "work", &id])["sha256"],
        hex(PDF)
    );
    e.cmd(&["delete", "--account", "work", &id])
        .assert()
        .success();
    e.cmd(&["status", "--account", "work", &id])
        .assert()
        .failure();
    assert!(
        e.json(&["list", "--account", "work"])
            .as_array()
            .unwrap()
            .is_empty()
    );
}

#[test]
fn unknown_account_directory_and_oversize_are_refused_before_ingest() {
    let e = Env::new();
    let f = e.file("a.pdf", PDF);
    let err = |a: assert_cmd::assert::Assert| {
        String::from_utf8_lossy(&a.get_output().stderr).into_owned()
    };
    let msg = err(e
        .cmd(&["add", "--account", "nope", path_str(&f)])
        .assert()
        .failure());
    assert!(
        msg.contains("unknown account") && msg.contains("work"),
        "{msg}"
    );
    let msg = err(e
        .cmd(&["add", "--account", "work", path_str(e.dir.path())])
        .assert()
        .failure());
    assert!(msg.contains("not a regular file"), "{msg}");
    let big = e.file("big.bin", &[b'a'; 2000]);
    let msg = err(e
        .cmd(&["add", "--account", "work", path_str(&big)])
        .env("OPENMAIL_ATTACH_MAX_BYTES", "1024")
        .assert()
        .failure());
    assert!(msg.contains("limit is 1024"), "{msg}");
}

#[test]
fn bad_environment_values_name_the_variable() {
    let e = Env::new();
    let f = e.file("a.pdf", PDF);
    for (var, value) in [
        ("OPENMAIL_ATTACH_MAX_BYTES", "ten"),
        ("OPENMAIL_ATTACH_RETENTION_HOURS", "0"),
        ("OPENMAIL_ATTACH_ALLOW_EXECUTABLES", "yes"),
        ("OPENMAIL_ATTACH_CLAMD", "localhost:3310"),
        ("OPENMAIL_ATTACH_PUBLIC_URL", "http://mail.example.com"),
    ] {
        let a = e
            .cmd(&["add", "--account", "work", path_str(&f)])
            .env(var, value)
            .assert()
            .failure();
        let msg = String::from_utf8_lossy(&a.get_output().stderr).into_owned();
        assert!(msg.contains(var), "{var}: {msg}");
    }
}

#[test]
fn disabled_gc_and_health() {
    let e = Env::new();
    e.cmd(&["health"]).assert().success();
    assert_eq!(e.json(&["gc"])["expired"], 0);
    let a = e
        .cmd(&["health"])
        .env("OPENMAIL_ATTACHMENTS", "off")
        .assert()
        .failure();
    assert!(String::from_utf8_lossy(&a.get_output().stderr).contains("OPENMAIL_ATTACHMENTS"));
}

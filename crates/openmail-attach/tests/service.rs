//! Behavioural tests of the attachment service against a real SQLite registry and real files.
#![allow(clippy::unwrap_used, clippy::expect_used)]
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};
use std::time::Duration;

use openmail_attach::{
    AttachmentLimits, AttachmentRef, AttachmentService, ClamAvConfig, ClamTarget, ContentPolicy,
    IngestRequest, Scanner, Source, State,
};
use openmail_core::ErrorCode;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const PDF: &[u8] = b"%PDF-1.7\n1 0 obj<</Type/Catalog>>endobj\n%%EOF\n";

struct Fixture {
    svc: AttachmentService,
    clock: Arc<AtomicI64>,
    dir: tempfile::TempDir,
}

fn fixture_with(limits: AttachmentLimits, scanner: Scanner) -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    // Real time as the base: blob mtimes come from the filesystem, so GC tests need agreement.
    let clock = Arc::new(AtomicI64::new(
        time::OffsetDateTime::now_utc().unix_timestamp(),
    ));
    let c = Arc::clone(&clock);
    let svc = AttachmentService::open(dir.path(), limits, ContentPolicy::default(), scanner)
        .unwrap()
        .with_clock(Arc::new(move || c.load(Ordering::SeqCst)));
    Fixture { svc, clock, dir }
}

fn fixture() -> Fixture {
    fixture_with(AttachmentLimits::default(), Scanner::BuiltinOnly)
}

fn req(account: &str, name: &str, bytes: &[u8]) -> IngestRequest {
    IngestRequest {
        account: account.into(),
        created_by: "agent".into(),
        filename: name.into(),
        declared_type: "application/pdf".into(),
        bytes: bytes.to_vec(),
        expected_sha256: None,
        source: Source::Base64,
        source_ref: None,
        purpose: None,
    }
}

fn hex(b: &[u8]) -> String {
    Sha256::digest(b)
        .iter()
        .map(|x| format!("{x:02x}"))
        .collect()
}

fn aref(id: &str) -> AttachmentRef {
    AttachmentRef {
        id: id.into(),
        ..AttachmentRef::default()
    }
}

#[tokio::test]
async fn ingest_then_resolve_returns_identical_bytes() {
    let f = fixture();
    let rec = f
        .svc
        .ingest(req("work", "Insertion Order.pdf", PDF))
        .await
        .unwrap();
    assert!(rec.id.starts_with("att_") && rec.id.len() == 36);
    assert_eq!(rec.state, State::Ready);
    assert_eq!(rec.sha256, hex(PDF));
    assert!(
        !rec.av_scanned,
        "no AV configured must never be reported as AV-scanned"
    );
    let got = f.svc.resolve("work", &[aref(&rec.id)]).unwrap();
    assert_eq!(got[0].data, PDF);
    assert_eq!(got[0].filename, "Insertion Order.pdf");
    assert_eq!(
        f.svc.status("work", &rec.id).unwrap().state,
        State::Attached
    );
}

#[tokio::test]
async fn other_accounts_cannot_see_or_use_an_attachment() {
    let f = fixture();
    let rec = f.svc.ingest(req("work", "a.pdf", PDF)).await.unwrap();
    for r in [
        f.svc.status("personal", &rec.id).unwrap_err(),
        f.svc.resolve("personal", &[aref(&rec.id)]).unwrap_err(),
        f.svc.delete("personal", &rec.id).unwrap_err(),
        f.svc
            .status("work", "att_00000000000000000000000000000000")
            .unwrap_err(),
    ] {
        assert_eq!(
            r.code(),
            ErrorCode::AttachmentNotFound,
            "must not reveal existence"
        );
    }
    assert!(f.svc.list("personal").unwrap().is_empty());
    assert_eq!(f.svc.status("work", &rec.id).unwrap().state, State::Ready);
}

#[tokio::test]
async fn checksum_size_and_empty_validation() {
    let f = fixture();
    let mut r = req("work", "a.pdf", PDF);
    r.expected_sha256 = Some("00".repeat(32));
    assert_eq!(
        f.svc.ingest(r).await.unwrap_err().code(),
        ErrorCode::AttachmentChecksumMismatch
    );
    let mut ok = req("work", "a.pdf", PDF);
    ok.expected_sha256 = Some(hex(PDF).to_uppercase());
    f.svc.ingest(ok).await.unwrap();
    assert_eq!(
        f.svc
            .ingest(req("work", "e.txt", b""))
            .await
            .unwrap_err()
            .code(),
        ErrorCode::InvalidInput
    );
    let small = AttachmentLimits {
        max_attachment_bytes: 10,
        ..AttachmentLimits::default()
    };
    let f2 = fixture_with(small, Scanner::BuiltinOnly);
    assert_eq!(
        f2.svc
            .ingest(req("work", "a.pdf", PDF))
            .await
            .unwrap_err()
            .code(),
        ErrorCode::AttachmentTooLarge
    );
}

#[tokio::test]
async fn blocked_content_is_quarantined_and_never_sendable_or_stored() {
    let f = fixture();
    let rec = f
        .svc
        .ingest(req("work", "invoice.pdf", b"MZ\x90\0\x03\0\0\0 not a pdf"))
        .await
        .unwrap();
    assert_eq!(rec.state, State::Quarantined);
    assert!(rec.locator.is_empty(), "blocked bytes must not be retained");
    assert_eq!(
        f.svc.resolve("work", &[aref(&rec.id)]).unwrap_err().code(),
        ErrorCode::AttachmentQuarantined
    );
    let blobs = std::fs::read_dir(f.dir.path().join("blobs"))
        .unwrap()
        .flatten()
        .filter(|e| e.path().is_dir())
        .count();
    assert_eq!(blobs, 0);
}

#[tokio::test]
async fn expiry_blocks_use_and_gc_removes_blob() {
    let f = fixture();
    let rec = f.svc.ingest(req("work", "a.pdf", PDF)).await.unwrap();
    f.clock.fetch_add(24 * 3600 + 1, Ordering::SeqCst);
    assert_eq!(f.svc.status("work", &rec.id).unwrap().state, State::Expired);
    assert_eq!(
        f.svc.resolve("work", &[aref(&rec.id)]).unwrap_err().code(),
        ErrorCode::AttachmentExpired
    );
    assert!(f.svc.list("work").unwrap().is_empty());
    let report = f.svc.gc().unwrap();
    assert_eq!(report.expired, 1);
    assert_eq!(f.svc.usage("work").unwrap(), (0, 0));
}

#[tokio::test]
async fn use_slides_expiry_so_an_approved_pending_message_keeps_its_files() {
    let f = fixture();
    let rec = f.svc.ingest(req("work", "a.pdf", PDF)).await.unwrap();
    f.clock.fetch_add(20 * 3600, Ordering::SeqCst);
    f.svc.resolve("work", &[aref(&rec.id)]).unwrap();
    f.clock.fetch_add(20 * 3600, Ordering::SeqCst); // 40h after creation, 20h after last use
    assert!(f.svc.resolve("work", &[aref(&rec.id)]).is_ok());
}

#[tokio::test]
async fn quota_and_count_limits() {
    let l = AttachmentLimits {
        account_quota_bytes: (PDF.len() * 2) as u64,
        ..AttachmentLimits::default()
    };
    let f = fixture_with(l, Scanner::BuiltinOnly);
    f.svc.ingest(req("work", "a.pdf", PDF)).await.unwrap();
    f.svc.ingest(req("work", "b.pdf", PDF)).await.unwrap();
    assert_eq!(
        f.svc
            .ingest(req("work", "c.pdf", PDF))
            .await
            .unwrap_err()
            .code(),
        ErrorCode::LimitExceeded
    );
    f.svc.ingest(req("other", "c.pdf", PDF)).await.unwrap(); // quota is per account
    let blobs_before = f.svc.list("work").unwrap().len();
    assert_eq!(blobs_before, 2, "the rejected insert must not leave a row");
}

#[tokio::test]
async fn per_message_limits() {
    let l = AttachmentLimits {
        max_attachments_per_message: 2,
        max_total_raw_bytes: PDF.len() * 2 - 1,
        ..AttachmentLimits::default()
    };
    let f = fixture_with(l, Scanner::BuiltinOnly);
    let ids: Vec<String> = {
        let mut v = vec![];
        for n in ["a", "b", "c"] {
            v.push(
                f.svc
                    .ingest(req("work", &format!("{n}.pdf"), PDF))
                    .await
                    .unwrap()
                    .id,
            );
        }
        v
    };
    let three: Vec<_> = ids.iter().map(|i| aref(i)).collect();
    assert_eq!(
        f.svc.resolve("work", &three).unwrap_err().code(),
        ErrorCode::LimitExceeded
    );
    assert_eq!(
        f.svc.resolve("work", &three[..2]).unwrap_err().code(),
        ErrorCode::AttachmentTooLarge
    );
    assert_eq!(
        f.svc
            .resolve("work", &[aref(&ids[0]), aref(&ids[0])])
            .unwrap_err()
            .code(),
        ErrorCode::InvalidInput
    );
    // A failed resolve must not have marked anything used.
    assert_eq!(f.svc.status("work", &ids[0]).unwrap().state, State::Ready);
}

#[tokio::test]
async fn swapped_file_on_disk_is_detected_not_sent() {
    let f = fixture();
    let rec = f.svc.ingest(req("work", "a.pdf", PDF)).await.unwrap();
    let path = f
        .dir
        .path()
        .join("blobs")
        .join(&rec.locator[..2])
        .join(&rec.locator[3..]);
    std::fs::write(&path, b"%PDF-1.7 tampered").unwrap();
    assert_eq!(
        f.svc.resolve("work", &[aref(&rec.id)]).unwrap_err().code(),
        ErrorCode::AttachmentChecksumMismatch
    );
}

#[tokio::test]
async fn inline_only_for_raster_images_with_unique_cids() {
    let f = fixture();
    let png = b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR\0\0\0\x01\0\0\0\x01\x08\x06\0\0\0";
    let img = f
        .svc
        .ingest(IngestRequest {
            declared_type: "image/png".into(),
            ..req("work", "logo.png", png)
        })
        .await
        .unwrap();
    let pdf = f.svc.ingest(req("work", "a.pdf", PDF)).await.unwrap();
    let inline = |id: &str, cid: Option<&str>| AttachmentRef {
        id: id.into(),
        inline: true,
        content_id: cid.map(Into::into),
        filename: None,
    };
    let ok = f
        .svc
        .resolve("work", &[inline(&img.id, Some("logo@x"))])
        .unwrap();
    assert_eq!(ok[0].content_id.as_deref(), Some("logo@x"));
    assert_eq!(
        f.svc
            .resolve("work", &[inline(&pdf.id, None)])
            .unwrap_err()
            .code(),
        ErrorCode::InvalidInput
    );
    assert_eq!(
        f.svc
            .resolve("work", &[inline(&img.id, Some("bad cid\r\nBcc: x"))])
            .unwrap_err()
            .code(),
        ErrorCode::InvalidInput
    );
}

#[tokio::test]
async fn filename_override_is_sanitised() {
    let f = fixture();
    let rec = f.svc.ingest(req("work", "a.pdf", PDF)).await.unwrap();
    let r = AttachmentRef {
        id: rec.id,
        filename: Some("../../x\r\nBcc: e@x.y.pdf".into()),
        ..AttachmentRef::default()
    };
    let out = f.svc.resolve("work", &[r]).unwrap();
    assert!(
        !out[0].filename.contains(['/', '\r', '\n']),
        "{}",
        out[0].filename
    );
}

// ---- upload sessions -------------------------------------------------------------------------

#[tokio::test]
async fn upload_session_is_single_use_and_expires() {
    let f = fixture();
    let t = f
        .svc
        .create_upload(
            "work",
            "agent",
            Some("Contract.pdf"),
            None,
            Some(&hex(PDF)),
            None,
        )
        .unwrap();
    assert_ne!(t.token, t.upload.id);
    let claim = f.svc.claim_upload(&t.token).unwrap();
    // Second claimant while the first is uploading.
    assert_eq!(
        f.svc.claim_upload(&t.token).unwrap_err().code(),
        ErrorCode::AttachmentNotFound
    );
    let rec = f
        .svc
        .finish_upload(
            claim,
            PDF.to_vec(),
            Some("ignored.pdf"),
            Some("application/pdf"),
        )
        .await
        .unwrap();
    assert_eq!(
        rec.filename, "Contract.pdf",
        "agent-chosen name wins over the browser's"
    );
    assert_eq!(rec.source, "upload");
    // Replay after completion.
    assert_eq!(
        f.svc.claim_upload(&t.token).unwrap_err().code(),
        ErrorCode::AttachmentNotFound
    );
    let (up, att) = f.svc.upload_status("work", &t.upload.id).unwrap();
    assert_eq!(up.attachment_id.as_deref(), Some(rec.id.as_str()));
    assert!(att.is_some());
    assert_eq!(
        f.svc
            .upload_status("other", &t.upload.id)
            .unwrap_err()
            .code(),
        ErrorCode::AttachmentNotFound
    );

    let t2 = f
        .svc
        .create_upload("work", "agent", None, None, None, None)
        .unwrap();
    f.clock.fetch_add(15 * 60 + 1, Ordering::SeqCst);
    assert_eq!(
        f.svc.claim_upload(&t2.token).unwrap_err().code(),
        ErrorCode::AttachmentNotFound
    );
    assert_eq!(
        f.svc
            .upload_status("work", &t2.upload.id)
            .unwrap()
            .0
            .state
            .as_str(),
        "EXPIRED"
    );
}

#[tokio::test]
async fn failed_or_interrupted_upload_can_be_retried_until_expiry() {
    let f = fixture();
    let t = f
        .svc
        .create_upload("work", "agent", Some("a.pdf"), None, Some(&hex(PDF)), None)
        .unwrap();
    let claim = f.svc.claim_upload(&t.token).unwrap();
    // Wrong bytes (corrupted in transit): checksum mismatch releases the slot.
    let err = f
        .svc
        .finish_upload(claim, b"%PDF-corrupted".to_vec(), None, None)
        .await
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::AttachmentChecksumMismatch);
    let claim = f.svc.claim_upload(&t.token).unwrap();
    f.svc.abort_upload(&claim, "connection dropped").unwrap();
    drop(claim);
    let claim = f.svc.claim_upload(&t.token).unwrap();
    f.svc
        .finish_upload(claim, PDF.to_vec(), None, None)
        .await
        .unwrap();
}

#[tokio::test]
async fn crashed_uploader_lease_lapses() {
    let f = fixture();
    let t = f
        .svc
        .create_upload("work", "agent", None, None, None, None)
        .unwrap();
    let claim = f.svc.claim_upload(&t.token).unwrap();
    drop(claim); // process died mid-upload: state stays UPLOADING until the lease lapses
    assert!(f.svc.claim_upload(&t.token).is_err());
    f.clock.fetch_add(331, Ordering::SeqCst);
    assert!(f.svc.claim_upload(&t.token).is_ok());
}

#[tokio::test]
async fn open_upload_sessions_are_capped_per_account() {
    let l = AttachmentLimits {
        account_max_open_uploads: 2,
        ..AttachmentLimits::default()
    };
    let f = fixture_with(l, Scanner::BuiltinOnly);
    f.svc
        .create_upload("work", "a", None, None, None, None)
        .unwrap();
    f.svc
        .create_upload("work", "a", None, None, None, None)
        .unwrap();
    assert_eq!(
        f.svc
            .create_upload("work", "a", None, None, None, None)
            .unwrap_err()
            .code(),
        ErrorCode::RateLimited
    );
    f.svc
        .create_upload("other", "a", None, None, None, None)
        .unwrap();
}

#[tokio::test]
async fn concurrent_receivers_are_bounded() {
    let l = AttachmentLimits {
        max_concurrent_uploads: 1,
        account_max_open_uploads: 5,
        ..AttachmentLimits::default()
    };
    let f = fixture_with(l, Scanner::BuiltinOnly);
    let a = f
        .svc
        .create_upload("work", "x", None, None, None, None)
        .unwrap();
    let b = f
        .svc
        .create_upload("other", "x", None, None, None, None)
        .unwrap();
    let first = f.svc.claim_upload(&a.token).unwrap();
    assert_eq!(
        f.svc.claim_upload(&b.token).unwrap_err().code(),
        ErrorCode::RateLimited
    );
    drop(first);
    assert!(
        f.svc.claim_upload(&b.token).is_ok(),
        "slot freed and session b was released for retry"
    );
}

// ---- scanner ---------------------------------------------------------------------------------

async fn fake_clamd(up: Arc<std::sync::atomic::AtomicBool>) -> String {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap().to_string();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            if !up.load(Ordering::SeqCst) {
                continue; // accept and hang up: clamd "crashed"
            }
            let mut cmd = [0u8; 10];
            let _ = s.read_exact(&mut cmd).await;
            let mut body = vec![];
            loop {
                let mut len = [0u8; 4];
                if s.read_exact(&mut len).await.is_err() {
                    break;
                }
                let n = u32::from_be_bytes(len) as usize;
                if n == 0 {
                    break;
                }
                let mut c = vec![0u8; n];
                s.read_exact(&mut c).await.unwrap();
                body.extend(c);
            }
            let r: &[u8] = if body.windows(5).any(|w| w == b"EICAR") {
                b"stream: Eicar-Test-Signature FOUND\0"
            } else {
                b"stream: OK\0"
            };
            let _ = s.write_all(r).await;
        }
    });
    addr
}

fn clam(addr: String, fail_closed: bool) -> Scanner {
    Scanner::ClamAv(ClamAvConfig {
        target: ClamTarget::Tcp(addr),
        timeout: Duration::from_secs(5),
        fail_closed,
    })
}

#[tokio::test]
async fn clamav_clean_infected_and_fail_closed_rescan() {
    let up = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let addr = fake_clamd(Arc::clone(&up)).await;
    let f = fixture_with(AttachmentLimits::default(), clam(addr, true));
    let ok = f.svc.ingest(req("work", "a.pdf", PDF)).await.unwrap();
    assert!(ok.state == State::Ready && ok.av_scanned);
    let bad = f
        .svc
        .ingest(req("work", "b.txt", b"hello EICAR world"))
        .await
        .unwrap();
    assert_eq!(bad.state, State::Quarantined);
    assert!(bad.scan_detail.unwrap().contains("Eicar"));

    up.store(false, Ordering::SeqCst); // scanner goes down
    let stuck = f.svc.ingest(req("work", "c.pdf", PDF)).await.unwrap();
    assert_eq!(
        stuck.state,
        State::Scanning,
        "fail-closed: not Ready without a verdict"
    );
    assert_ne!(stuck.scan_status, "clean");
    assert_eq!(
        f.svc
            .resolve("work", &[aref(&stuck.id)])
            .unwrap_err()
            .code(),
        ErrorCode::AttachmentScanPending
    );
    assert_eq!(
        f.svc.rescan("work", &stuck.id).await.unwrap_err().code(),
        ErrorCode::AttachmentScanPending
    );

    up.store(true, Ordering::SeqCst); // back up
    let fixed = f.svc.rescan("work", &stuck.id).await.unwrap();
    assert!(fixed.state == State::Ready && fixed.av_scanned);
    assert!(f.svc.resolve("work", &[aref(&stuck.id)]).is_ok());
}

#[tokio::test]
async fn fail_open_records_that_av_did_not_run() {
    let addr = "127.0.0.1:1".to_owned();
    let f = fixture_with(AttachmentLimits::default(), clam(addr, false));
    let rec = f.svc.ingest(req("work", "a.pdf", PDF)).await.unwrap();
    assert_eq!(rec.state, State::Ready);
    assert!(!rec.av_scanned);
    assert!(rec.scan_detail.unwrap().contains("static policy only"));
}

// ---- gc --------------------------------------------------------------------------------------

#[tokio::test]
async fn gc_reclaims_orphans_but_not_fresh_blobs() {
    let f = fixture();
    let keep = f.svc.ingest(req("work", "a.pdf", PDF)).await.unwrap();
    // An orphan: blob on disk with no registry row (crash between put and insert).
    let shard = f.dir.path().join("blobs/ab");
    std::fs::create_dir_all(&shard).unwrap();
    let orphan = shard.join("0123456789abcdef0123456789abcdef");
    std::fs::write(&orphan, b"orphan").unwrap();
    assert_eq!(
        f.svc.gc().unwrap().orphans,
        0,
        "fresh blobs are never raced"
    );
    let old = std::time::SystemTime::now() - Duration::from_secs(2 * 3600);
    std::fs::File::options()
        .write(true)
        .open(&orphan)
        .unwrap()
        .set_modified(old)
        .unwrap();
    // The registered blob must survive: the registry references it.
    let report = f.svc.gc().unwrap();
    assert_eq!(report.orphans, 1);
    assert!(!orphan.exists());
    assert!(f.svc.resolve("work", &[aref(&keep.id)]).is_ok());
}

#[tokio::test]
async fn delete_removes_bytes_and_hides_the_row() {
    let f = fixture();
    let rec = f.svc.ingest(req("work", "a.pdf", PDF)).await.unwrap();
    f.svc.delete("work", &rec.id).unwrap();
    assert_eq!(
        f.svc.status("work", &rec.id).unwrap_err().code(),
        ErrorCode::AttachmentNotFound
    );
    assert_eq!(f.svc.usage("work").unwrap(), (0, 0));
    assert_eq!(
        f.svc.delete("work", &rec.id).unwrap_err().code(),
        ErrorCode::AttachmentNotFound
    );
}

#[tokio::test]
async fn concurrent_ingests_respect_the_account_quota() {
    let l = AttachmentLimits {
        account_max_attachments: 5,
        ..AttachmentLimits::default()
    };
    let f = Arc::new(fixture_with(l, Scanner::BuiltinOnly));
    let mut tasks = vec![];
    for i in 0..20 {
        let f = Arc::clone(&f);
        tasks.push(tokio::spawn(async move {
            f.svc.ingest(req("work", &format!("{i}.pdf"), PDF)).await
        }));
    }
    let mut ok = 0;
    for t in tasks {
        if t.await.unwrap().is_ok() {
            ok += 1;
        }
    }
    assert_eq!(ok, 5);
    assert_eq!(f.svc.usage("work").unwrap().0, 5);
}

#[tokio::test]
async fn metrics_count_outcomes_without_leaking_filenames() {
    use openmail_observe::metrics::{Counter, Histogram, Labels, Metrics};
    use openmail_observe::observer::Observer;
    let metrics = Arc::new(Metrics::new());
    let dir = tempfile::tempdir().unwrap();
    let svc = AttachmentService::open(
        dir.path(),
        AttachmentLimits::default(),
        ContentPolicy::default(),
        Scanner::BuiltinOnly,
    )
    .unwrap()
    .with_observer(Observer::recording(Arc::clone(&metrics)));
    svc.ingest(req("work", "secret-contract-name.pdf", PDF))
        .await
        .unwrap();
    svc.ingest(req("work", "bad.pdf", b"MZ\x90\0\x03\0\0\0"))
        .await
        .unwrap();
    assert!(svc.ingest(req("work", "e.pdf", b"")).await.is_err());
    let work = Labels::none().account("work");
    assert_eq!(metrics.counter_with(Counter::AttachmentsStored, &work), 1);
    assert_eq!(
        metrics.counter_with(Counter::AttachmentsQuarantined, &work),
        1
    );
    assert_eq!(
        metrics.counter_with(
            Counter::AttachmentRejections,
            &work.clone().code("InvalidInput")
        ),
        1
    );
    assert_eq!(metrics.histogram_totals(Histogram::AttachmentIngest).0, 3);
    let text = metrics.render_prometheus();
    assert!(!text.contains("secret-contract-name") && !text.contains("bad.pdf"));
}

#[tokio::test]
async fn renaming_at_attach_time_is_judged_under_the_new_name() {
    let f = fixture();
    let rec = f
        .svc
        .ingest(req("work", "notes.txt", b"@echo off\r\ncalc.exe"))
        .await
        .unwrap();
    assert_eq!(rec.state, State::Ready, "harmless as .txt");
    let as_bat = AttachmentRef {
        id: rec.id.clone(),
        filename: Some("run.bat".into()),
        ..AttachmentRef::default()
    };
    assert_eq!(
        f.svc.resolve("work", &[as_bat]).unwrap_err().code(),
        ErrorCode::AttachmentQuarantined
    );
    let ok = AttachmentRef {
        id: rec.id,
        filename: Some("readme.txt".into()),
        ..AttachmentRef::default()
    };
    assert!(f.svc.resolve("work", &[ok]).is_ok());
}

#[tokio::test]
async fn a_link_yields_one_attachment_even_if_two_requests_race_past_the_lease() {
    let f = fixture();
    let t = f
        .svc
        .create_upload("work", "a", Some("a.pdf"), None, None, None)
        .unwrap();
    let slow = f.svc.claim_upload(&t.token).unwrap();
    f.clock.fetch_add(331, Ordering::SeqCst); // lease lapsed while the first stream is still running
    let second = f.svc.claim_upload(&t.token).unwrap();
    f.svc
        .finish_upload(second, PDF.to_vec(), None, None)
        .await
        .unwrap();
    let late = f
        .svc
        .finish_upload(slow, PDF.to_vec(), None, None)
        .await
        .unwrap_err();
    assert_eq!(late.code(), ErrorCode::AttachmentNotFound);
    assert_eq!(
        f.svc.list("work").unwrap().len(),
        1,
        "exactly one attachment per link"
    );
    assert_eq!(f.svc.usage("work").unwrap().0, 1);
}

#[tokio::test]
async fn one_account_cannot_hold_several_receiver_slots() {
    let f = fixture();
    let a = f
        .svc
        .create_upload("work", "x", None, None, None, None)
        .unwrap();
    let b = f
        .svc
        .create_upload("work", "x", None, None, None, None)
        .unwrap();
    let other = f
        .svc
        .create_upload("other", "x", None, None, None, None)
        .unwrap();
    let _first = f.svc.claim_upload(&a.token).unwrap();
    assert_eq!(
        f.svc.claim_upload(&b.token).unwrap_err().code(),
        ErrorCode::RateLimited
    );
    assert!(
        f.svc.claim_upload(&other.token).is_ok(),
        "other accounts are unaffected"
    );
}

#[tokio::test]
async fn scan_status_never_says_clean_without_an_antivirus() {
    let f = fixture();
    let rec = f.svc.ingest(req("work", "a.pdf", PDF)).await.unwrap();
    assert_eq!(
        (rec.scan_status.as_str(), rec.av_scanned),
        ("passed_policy", false)
    );
}

#[tokio::test]
async fn inline_requires_content_detected_as_a_raster_image() {
    let f = fixture();
    // Declared PNG, but the bytes are not recognisable as any image: it cannot be inline.
    let fake = f
        .svc
        .ingest(IngestRequest {
            declared_type: "image/png".into(),
            ..req("work", "logo.png", b"zzzz not an image")
        })
        .await
        .unwrap();
    let r = AttachmentRef {
        id: fake.id,
        inline: true,
        content_id: Some("c".into()),
        ..AttachmentRef::default()
    };
    assert_eq!(
        f.svc.resolve("work", &[r]).unwrap_err().code(),
        ErrorCode::InvalidInput
    );
}

#[tokio::test]
async fn blocked_uploads_neither_crowd_the_listing_nor_grow_without_bound() {
    let l = AttachmentLimits {
        account_max_attachments: 3,
        ..AttachmentLimits::default()
    };
    let f = fixture_with(l, Scanner::BuiltinOnly);
    let good = f.svc.ingest(req("work", "a.pdf", PDF)).await.unwrap();
    let mut refused = 0;
    for i in 0..30 {
        if f.svc
            .ingest(req("work", &format!("x{i}.bat"), b"echo"))
            .await
            .is_err()
        {
            refused += 1;
        }
    }
    assert!(refused > 0, "blocked rows are capped per account");
    let listed = f.svc.list("work").unwrap();
    assert_eq!(listed.len(), 1, "blocked files are not listed");
    assert_eq!(listed[0].id, good.id);
}

#[test]
fn upload_ticket_debug_does_not_print_the_token() {
    let f = fixture();
    let t = f
        .svc
        .create_upload("work", "a", None, None, None, None)
        .unwrap();
    assert!(!format!("{t:?}").contains(&t.token));
}

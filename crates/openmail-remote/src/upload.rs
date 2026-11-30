//! Capability-URL upload endpoint for outgoing attachments.
//!
//! `PUT /upload/{token}` streams a raw file body into [`AttachmentService`]; `GET` serves a tiny
//! self-contained page that does the same from a browser. The token is the only credential: no
//! bearer auth and no Origin check apply here (the PUT is same-origin, and a rebinding attacker
//! would still need the unguessable token). The token and file bytes never reach logs or errors.

use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::extract::{Path, Request, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode, Uri, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use http_body_util::BodyExt;
use openmail_attach::{AttachmentService, ClaimedUpload, Record, rfc3339};
use openmail_core::{Error, ErrorCode};
use serde_json::json;
use tower_http::limit::RequestBodyLimitLayer;
use tower_http::timeout::TimeoutLayer;

/// Route template; the MCP layer builds `{public_base_url}/upload/{token}`.
pub const UPLOAD_PATH: &str = "/upload/{token}";
/// A slow phone upload of a 10 MiB file must finish; the normal 30 s edge timeout would cut it.
const UPLOAD_TIMEOUT: Duration = Duration::from_secs(5 * 60);
/// Defense-in-depth slack above the per-file cap for the outer body limiter. The handler enforces
/// the exact cap; this only stops a runaway body from a path that skipped the handler.
const BODY_LIMIT_SLACK: usize = 64 * 1024;
/// Tokens are 43 base64url characters; anything much longer is junk and never reaches SQLite.
const MAX_TOKEN_LEN: usize = 128;
/// Filename hints are advisory; the service sanitises them, this just bounds the work.
const MAX_HINT_LEN: usize = 255;
const NONCE_BYTES: usize = 16;
const PAGE_TEMPLATE: &str = include_str!("upload_page.html");

/// Build the upload router. Mount it via `HttpConfig::upload_routes`.
pub fn upload_router(service: Arc<AttachmentService>) -> Router {
    let body_limit = service
        .limits()
        .max_attachment_bytes
        .saturating_add(BODY_LIMIT_SLACK);
    Router::new()
        .route(UPLOAD_PATH, get(page).put(put_upload))
        .with_state(service)
        .layer(RequestBodyLimitLayer::new(body_limit))
        .layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            UPLOAD_TIMEOUT,
        ))
        .layer(middleware::from_fn(security_headers))
}

async fn security_headers(req: Request, next: Next) -> Response {
    let mut resp = next.run(req).await;
    let h = resp.headers_mut();
    for (name, value) in [
        (header::CACHE_CONTROL, "no-store"),
        (header::REFERRER_POLICY, "no-referrer"),
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        (header::X_FRAME_OPTIONS, "DENY"),
    ] {
        h.insert(name, HeaderValue::from_static(value));
    }
    resp
}

fn nonce() -> Option<String> {
    let mut b = [0u8; NONCE_BYTES];
    getrandom::fill(&mut b).ok()?;
    Some(URL_SAFE_NO_PAD.encode(b))
}

/// Static page; deliberately independent of the token so GET reveals nothing about its validity.
async fn page() -> Response {
    let Some(nonce) = nonce() else {
        return error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "INTERNAL",
            "the server could not prepare the page",
        );
    };
    let csp = format!(
        "default-src 'none'; script-src 'nonce-{nonce}'; style-src 'nonce-{nonce}'; connect-src 'self'; \
         frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
    );
    let html = PAGE_TEMPLATE.replace("{{NONCE}}", &nonce);
    let mut resp = (StatusCode::OK, html).into_response();
    let h = resp.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    if let Ok(v) = HeaderValue::from_str(&csp) {
        h.insert(HeaderName::from_static("content-security-policy"), v);
    }
    resp
}

fn error_response(status: StatusCode, code: &str, message: &str) -> Response {
    let body = json!({ "error": { "code": code, "message": message } });
    (
        status,
        [(header::CONTENT_TYPE, "application/json")],
        body.to_string(),
    )
        .into_response()
}

/// Maps a service error to a client-safe response. Messages for anything unexpected are generic
/// so internal detail (paths, SQL) never leaks; unknown/expired/used tokens stay one answer.
fn service_error(e: &Error) -> Response {
    match e.code() {
        ErrorCode::AttachmentTooLarge => error_response(
            StatusCode::PAYLOAD_TOO_LARGE,
            "ATTACHMENT_TOO_LARGE",
            "the file is larger than the allowed size",
        ),
        ErrorCode::AttachmentChecksumMismatch => error_response(
            StatusCode::CONFLICT,
            "ATTACHMENT_CHECKSUM_MISMATCH",
            "the file does not match the checksum this upload was created for; send the right file",
        ),
        ErrorCode::RateLimited => error_response(
            StatusCode::TOO_MANY_REQUESTS,
            "RATE_LIMITED",
            "too many uploads in progress; retry shortly",
        ),
        ErrorCode::InvalidInput => error_response(
            StatusCode::BAD_REQUEST,
            "INVALID_INPUT",
            "the upload was rejected (for example, the file is empty)",
        ),
        ErrorCode::LimitExceeded => error_response(
            StatusCode::INSUFFICIENT_STORAGE,
            "STORAGE_QUOTA_EXCEEDED",
            "this account's attachment storage is full; delete unused attachments or wait for expiry, then retry the same link",
        ),
        ErrorCode::Internal => internal(),
        _ => not_found(),
    }
}

fn internal() -> Response {
    error_response(
        StatusCode::INTERNAL_SERVER_ERROR,
        "INTERNAL",
        "the upload could not be processed",
    )
}

fn not_found() -> Response {
    error_response(
        StatusCode::NOT_FOUND,
        "ATTACHMENT_NOT_FOUND",
        "this upload link is invalid, expired or already used",
    )
}

/// Returns a claimed slot to `Pending` on any early exit, including the handler future being
/// dropped when the client disconnects or the route timeout fires.
struct ClaimGuard {
    service: Arc<AttachmentService>,
    claim: Option<ClaimedUpload>,
}

impl ClaimGuard {
    fn release(&mut self, detail: &str) {
        if let Some(claim) = self.claim.take()
            && let Err(e) = self.service.abort_upload(&claim, detail)
        {
            tracing::warn!(target: "openmail::attachments", event = "upload_release_failed", error = %e);
        }
    }
}

impl Drop for ClaimGuard {
    fn drop(&mut self) {
        self.release("upload interrupted");
    }
}

fn content_length(headers: &HeaderMap) -> Option<u64> {
    headers
        .get(header::CONTENT_LENGTH)?
        .to_str()
        .ok()?
        .trim()
        .parse()
        .ok()
}

fn clip(s: String) -> String {
    s.chars().take(MAX_HINT_LEN).collect()
}

fn filename_hint(uri: &Uri, headers: &HeaderMap) -> Option<String> {
    let from_query = uri.query().and_then(|q| {
        url::form_urlencoded::parse(q.as_bytes())
            .find(|(k, _)| k == "filename")
            .map(|(_, v)| v.into_owned())
    });
    let from_header = || {
        headers
            .get("x-filename")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned)
    };
    from_query
        .or_else(from_header)
        .filter(|s| !s.trim().is_empty())
        .map(clip)
}

fn content_type_hint(headers: &HeaderMap) -> Option<String> {
    headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(|s| clip(s.to_owned()))
}

async fn put_upload(
    State(service): State<Arc<AttachmentService>>,
    Path(token): Path<String>,
    uri: Uri,
    headers: HeaderMap,
    body: Body,
) -> Response {
    if token.len() > MAX_TOKEN_LEN {
        return not_found();
    }
    // Claim before reading a single body byte: an invalid token must cost nothing.
    let claim = match service.claim_upload(&token) {
        Ok(c) => c,
        Err(e) => return service_error(&e),
    };
    let max = usize::try_from(claim.upload.max_bytes).unwrap_or(usize::MAX);
    let mut guard = ClaimGuard {
        service: Arc::clone(&service),
        claim: Some(claim),
    };

    if content_length(&headers).is_some_and(|len| len > max as u64) {
        guard.release("declared length over the limit");
        return service_error(&Error::new(ErrorCode::AttachmentTooLarge, "too large"));
    }
    let bytes = match read_capped(body, max).await {
        Ok(b) => b,
        Err(ReadError::TooLarge) => {
            guard.release("body over the limit");
            return service_error(&Error::new(ErrorCode::AttachmentTooLarge, "too large"));
        }
        Err(ReadError::Io) => {
            guard.release("body read failed");
            return error_response(
                StatusCode::BAD_REQUEST,
                "INVALID_INPUT",
                "the upload body could not be read",
            );
        }
    };
    let Some(claim) = guard.claim.take() else {
        return internal();
    };
    match service
        .finish_upload(
            claim,
            bytes,
            filename_hint(&uri, &headers).as_deref(),
            content_type_hint(&headers).as_deref(),
        )
        .await
    {
        Ok(rec) => created(&rec),
        Err(e) => {
            if e.code() == ErrorCode::Internal {
                tracing::error!(target: "openmail::attachments", event = "upload_failed", error = %e);
            }
            service_error(&e)
        }
    }
}

fn created(rec: &Record) -> Response {
    let mut body = json!({
        "attachment_id": rec.id,
        "filename": rec.filename,
        "content_type": rec.content_type,
        "size_bytes": rec.size,
        "sha256": rec.sha256,
        "status": rec.state.as_str(),
        "av_scanned": rec.av_scanned,
        "expires_at": rfc3339(rec.expires_unix),
    });
    if let (Some(detail), Some(obj)) = (&rec.scan_detail, body.as_object_mut()) {
        obj.insert("scan_detail".to_owned(), json!(detail));
    }
    (
        StatusCode::CREATED,
        [(header::CONTENT_TYPE, "application/json")],
        body.to_string(),
    )
        .into_response()
}

enum ReadError {
    TooLarge,
    Io,
}

/// Reads frame by frame so a chunked body without Content-Length still hits the hard cap, and
/// stops at the first byte over it instead of buffering the rest.
async fn read_capped(mut body: Body, max: usize) -> Result<Vec<u8>, ReadError> {
    let mut buf: Vec<u8> = Vec::new();
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|_| ReadError::Io)?;
        let Ok(data) = frame.into_data() else {
            continue; // trailers carry no file bytes
        };
        if buf.len().saturating_add(data.len()) > max {
            return Err(ReadError::TooLarge);
        }
        buf.extend_from_slice(&data);
    }
    Ok(buf)
}

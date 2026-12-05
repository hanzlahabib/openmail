//! Optional antivirus layer: ClamAV's `clamd` over its INSTREAM protocol. The static policy in
//! `policy` always runs; this adds signature scanning when an operator provides a daemon.
//!
//! A file is only ever reported as AV-scanned when clamd actually answered. When clamd is
//! configured and fails, the default is fail-closed (the attachment stays unsendable).
use std::path::PathBuf;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// clamd's default `StreamMaxLength` is 25 MiB; we never send more than the per-file cap.
const CHUNK: usize = 64 * 1024;
const MAX_REPLY_BYTES: u64 = 4096;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClamTarget {
    Tcp(String),
    #[cfg(unix)]
    Unix(PathBuf),
}

#[derive(Debug, Clone)]
pub struct ClamAvConfig {
    pub target: ClamTarget,
    pub timeout: Duration,
    /// true: a clamd failure leaves the attachment unsendable. false: the failure is recorded
    /// (`av_scanned = false`) and only the static policy decides.
    pub fail_closed: bool,
}

#[derive(Debug, Clone, Default)]
pub enum Scanner {
    /// Static policy only. Reports `av_scanned = false`.
    #[default]
    BuiltinOnly,
    ClamAv(ClamAvConfig),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AvOutcome {
    NotConfigured,
    Clean,
    Infected(String),
    /// clamd was configured but did not give a verdict.
    Unavailable(String),
}

impl Scanner {
    pub fn fail_closed(&self) -> bool {
        matches!(self, Self::ClamAv(c) if c.fail_closed)
    }

    pub fn is_configured(&self) -> bool {
        matches!(self, Self::ClamAv(_))
    }

    pub async fn scan(&self, bytes: &[u8]) -> AvOutcome {
        let Self::ClamAv(cfg) = self else {
            return AvOutcome::NotConfigured;
        };
        match tokio::time::timeout(cfg.timeout, instream(&cfg.target, bytes)).await {
            Ok(Ok(reply)) => parse_reply(&reply),
            Ok(Err(e)) => AvOutcome::Unavailable(e.to_string()),
            Err(_) => AvOutcome::Unavailable("clamd timed out".to_owned()),
        }
    }

    /// Reachability probe for health checks (`PING`/`PONG`).
    pub async fn health(&self) -> Result<(), String> {
        let Self::ClamAv(cfg) = self else {
            return Ok(());
        };
        let probe = async {
            let mut conn = connect(&cfg.target).await?;
            conn.write_all(b"zPING\0").await?;
            let mut buf = Vec::new();
            conn.take(MAX_REPLY_BYTES).read_to_end(&mut buf).await?;
            Ok::<_, std::io::Error>(buf)
        };
        match tokio::time::timeout(cfg.timeout, probe).await {
            Ok(Ok(r)) if r.starts_with(b"PONG") => Ok(()),
            Ok(Ok(_)) => Err("unexpected clamd reply".to_owned()),
            Ok(Err(e)) => Err(e.to_string()),
            Err(_) => Err("clamd timed out".to_owned()),
        }
    }
}

trait Conn: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send {}
impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send> Conn for T {}

async fn connect(target: &ClamTarget) -> std::io::Result<Box<dyn Conn>> {
    Ok(match target {
        ClamTarget::Tcp(addr) => Box::new(tokio::net::TcpStream::connect(addr).await?),
        #[cfg(unix)]
        ClamTarget::Unix(p) => Box::new(tokio::net::UnixStream::connect(p).await?),
    })
}

async fn instream(target: &ClamTarget, bytes: &[u8]) -> std::io::Result<Vec<u8>> {
    let mut conn = connect(target).await?;
    conn.write_all(b"zINSTREAM\0").await?;
    for chunk in bytes.chunks(CHUNK) {
        // chunk <= 64 KiB, so the length always fits a u32.
        conn.write_all(&u32::try_from(chunk.len()).unwrap_or(0).to_be_bytes())
            .await?;
        conn.write_all(chunk).await?;
    }
    conn.write_all(&0u32.to_be_bytes()).await?;
    conn.flush().await?;
    let mut reply = Vec::new();
    conn.take(MAX_REPLY_BYTES).read_to_end(&mut reply).await?;
    Ok(reply)
}

fn parse_reply(raw: &[u8]) -> AvOutcome {
    let text = String::from_utf8_lossy(raw);
    let text = text.trim_matches(|c: char| c == '\0' || c.is_whitespace());
    if text.ends_with("OK") {
        AvOutcome::Clean
    } else if let Some(body) = text.strip_suffix("FOUND") {
        let sig = body.trim().trim_start_matches("stream:").trim();
        AvOutcome::Infected(sig.chars().take(120).collect())
    } else {
        AvOutcome::Unavailable(format!(
            "clamd said: {}",
            text.chars().take(120).collect::<String>()
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    /// Fake clamd: reads the INSTREAM frames and answers FOUND if the EICAR marker was sent.
    async fn fake_clamd(reply_override: Option<&'static [u8]>) -> String {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap().to_string();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = l.accept().await {
                let mut cmd = [0u8; 10];
                if s.read_exact(&mut cmd).await.is_err() {
                    continue;
                }
                let mut body = Vec::new();
                loop {
                    let mut len = [0u8; 4];
                    if s.read_exact(&mut len).await.is_err() {
                        break;
                    }
                    let n = u32::from_be_bytes(len) as usize;
                    if n == 0 {
                        break;
                    }
                    let mut chunk = vec![0u8; n];
                    s.read_exact(&mut chunk).await.unwrap();
                    body.extend(chunk);
                }
                let reply: &[u8] =
                    reply_override.unwrap_or(if body.windows(5).any(|w| w == b"EICAR") {
                        b"stream: Eicar-Test-Signature FOUND\0"
                    } else {
                        b"stream: OK\0"
                    });
                let _ = s.write_all(reply).await;
            }
        });
        addr
    }

    fn scanner(addr: String, fail_closed: bool) -> Scanner {
        Scanner::ClamAv(ClamAvConfig {
            target: ClamTarget::Tcp(addr),
            timeout: Duration::from_secs(5),
            fail_closed,
        })
    }

    #[tokio::test]
    async fn clean_and_infected_over_instream() {
        let addr = fake_clamd(None).await;
        let s = scanner(addr, true);
        assert_eq!(s.scan(&vec![7u8; 200_000]).await, AvOutcome::Clean);
        assert_eq!(
            s.scan(b"xx EICAR yy").await,
            AvOutcome::Infected("Eicar-Test-Signature".into())
        );
    }

    #[tokio::test]
    async fn unreachable_daemon_is_unavailable_never_clean() {
        let s = scanner("127.0.0.1:1".into(), true);
        assert!(matches!(s.scan(b"x").await, AvOutcome::Unavailable(_)));
        assert!(s.fail_closed());
    }

    #[tokio::test]
    async fn error_reply_is_unavailable() {
        let addr = fake_clamd(Some(b"INSTREAM size limit exceeded. ERROR\0")).await;
        assert!(matches!(
            scanner(addr, true).scan(b"x").await,
            AvOutcome::Unavailable(_)
        ));
    }

    #[tokio::test]
    async fn builtin_only_reports_not_configured() {
        assert_eq!(
            Scanner::BuiltinOnly.scan(b"x").await,
            AvOutcome::NotConfigured
        );
    }
}

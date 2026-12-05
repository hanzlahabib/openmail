//! Registered clients and refresh tokens (hashed) in SQLite. Authorization codes and pending
//! authorizations are short-lived and live in memory only.
use std::path::Path;
use std::sync::{Mutex, MutexGuard, PoisonError};

use rusqlite::{Connection, OptionalExtension, params};

use crate::Error;

/// Registered clients kept at most; dynamic registration is unauthenticated, so the table
/// must not grow without bound.
pub const MAX_CLIENTS: i64 = 200;
/// A registered client that has never obtained a token may be evicted after this long.
const UNUSED_CLIENT_TTL_SECS: i64 = 24 * 3600;

#[derive(Debug)]
pub struct Store {
    conn: Mutex<Connection>,
}

#[derive(Debug, Clone)]
pub struct Client {
    pub client_id: String,
    pub name: String,
    pub redirect_uris: Vec<String>,
    /// Unix seconds; shown on the consent page so a freshly minted client looks fresh.
    pub created_at: i64,
}

#[derive(Debug, Clone)]
pub struct RefreshGrant {
    pub client_id: String,
    pub scope: String,
}

/// Result of presenting a refresh token for rotation.
#[derive(Debug, Clone)]
pub enum RefreshOutcome {
    /// Live token consumed; caller must mint a replacement.
    Valid(RefreshGrant),
    /// Unknown, expired, or already rotated with no further action.
    Invalid,
    /// A previously rotated token was presented again: every live refresh token
    /// for that client was revoked (theft signal).
    ReuseRevoked { client_id: String },
}

/// Keep retired hashes long enough to catch delayed reuse; prune older ones.
const RETIRED_REFRESH_TTL_SECS: i64 = 30 * 24 * 3600;

fn db(e: impl std::fmt::Display) -> Error {
    Error::Store(e.to_string())
}

impl Store {
    pub fn open(path: &Path) -> Result<Self, Error> {
        let conn = Connection::open(path).map_err(db)?;
        conn.pragma_update(None, "journal_mode", "WAL")
            .map_err(db)?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS clients (
                client_id TEXT PRIMARY KEY, name TEXT NOT NULL,
                redirect_uris TEXT NOT NULL, created_at INTEGER NOT NULL, last_used INTEGER);
             CREATE TABLE IF NOT EXISTS refresh_tokens (
                token_hash TEXT PRIMARY KEY, client_id TEXT NOT NULL,
                scope TEXT NOT NULL, expires_at INTEGER NOT NULL);
             CREATE TABLE IF NOT EXISTS refresh_retired (
                token_hash TEXT PRIMARY KEY, client_id TEXT NOT NULL,
                retired_at INTEGER NOT NULL);",
        )
        .map_err(db)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
        }
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    fn lock(&self) -> MutexGuard<'_, Connection> {
        self.conn.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn add_client(&self, c: &Client, now: i64) -> Result<(), Error> {
        let conn = self.lock();
        let count = |c: &Connection| -> Result<i64, Error> {
            c.query_row("SELECT COUNT(*) FROM clients", [], |r| r.get(0))
                .map_err(db)
        };
        if count(&conn)? >= MAX_CLIENTS {
            // Registration is unauthenticated, so anyone could fill the table and lock real
            // clients out. Clients that never completed a login are disposable after a day.
            conn.execute(
                "DELETE FROM clients WHERE last_used IS NULL AND created_at < ?1",
                [now - UNUSED_CLIENT_TTL_SECS],
            )
            .map_err(db)?;
            if count(&conn)? >= MAX_CLIENTS {
                return Err(Error::TooManyClients);
            }
        }
        conn.execute(
            "INSERT INTO clients (client_id, name, redirect_uris, created_at) VALUES (?1, ?2, ?3, ?4)",
            params![
                c.client_id,
                c.name,
                serde_json::to_string(&c.redirect_uris).map_err(db)?,
                now
            ],
        )
        .map_err(db)?;
        Ok(())
    }

    /// Marks a client as having completed a login, which protects it from eviction.
    pub fn touch_client(&self, id: &str, now: i64) -> Result<(), Error> {
        self.lock()
            .execute(
                "UPDATE clients SET last_used = ?2 WHERE client_id = ?1",
                params![id, now],
            )
            .map_err(db)?;
        Ok(())
    }

    /// True once any client has completed a login: from then on the owner has a working
    /// connection, and new registrations need the owner to open a window.
    pub fn any_client_logged_in(&self) -> Result<bool, Error> {
        self.lock()
            .query_row(
                "SELECT EXISTS (SELECT 1 FROM clients WHERE last_used IS NOT NULL)",
                [],
                |r| r.get(0),
            )
            .map_err(db)
    }

    pub fn client(&self, id: &str) -> Result<Option<Client>, Error> {
        let row: Option<(String, String, i64)> = self
            .lock()
            .query_row(
                "SELECT name, redirect_uris, created_at FROM clients WHERE client_id = ?1",
                [id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()
            .map_err(db)?;
        row.map(|(name, uris, created_at)| {
            Ok(Client {
                client_id: id.to_owned(),
                name,
                redirect_uris: serde_json::from_str(&uris).map_err(db)?,
                created_at,
            })
        })
        .transpose()
    }

    pub fn put_refresh(
        &self,
        hash: &str,
        client_id: &str,
        scope: &str,
        exp: i64,
    ) -> Result<(), Error> {
        self.lock()
            .execute(
                "INSERT INTO refresh_tokens (token_hash, client_id, scope, expires_at) VALUES (?1, ?2, ?3, ?4)",
                params![hash, client_id, scope, exp],
            )
            .map_err(db)?;
        Ok(())
    }

    /// Atomically consume a refresh token (rotation). Re-presenting a rotated
    /// token revokes every remaining refresh token for that client.
    pub fn take_refresh(&self, hash: &str, now: i64) -> Result<RefreshOutcome, Error> {
        let mut conn = self.lock();
        let tx = conn.transaction().map_err(db)?;
        let row: Option<(String, String, i64)> = tx
            .query_row(
                "SELECT client_id, scope, expires_at FROM refresh_tokens WHERE token_hash = ?1",
                [hash],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()
            .map_err(db)?;
        tx.execute("DELETE FROM refresh_tokens WHERE expires_at <= ?1", [now])
            .map_err(db)?;
        tx.execute(
            "DELETE FROM refresh_retired WHERE retired_at < ?1",
            [now - RETIRED_REFRESH_TTL_SECS],
        )
        .map_err(db)?;

        let outcome = if let Some((client_id, scope, exp)) = row {
            tx.execute("DELETE FROM refresh_tokens WHERE token_hash = ?1", [hash])
                .map_err(db)?;
            if exp > now {
                tx.execute(
                    "INSERT OR REPLACE INTO refresh_retired (token_hash, client_id, retired_at)
                     VALUES (?1, ?2, ?3)",
                    params![hash, &client_id, now],
                )
                .map_err(db)?;
                RefreshOutcome::Valid(RefreshGrant { client_id, scope })
            } else {
                RefreshOutcome::Invalid
            }
        } else {
            let retired_client: Option<String> = tx
                .query_row(
                    "SELECT client_id FROM refresh_retired WHERE token_hash = ?1",
                    [hash],
                    |r| r.get(0),
                )
                .optional()
                .map_err(db)?;
            if let Some(client_id) = retired_client {
                tx.execute(
                    "DELETE FROM refresh_tokens WHERE client_id = ?1",
                    [&client_id],
                )
                .map_err(db)?;
                tx.execute(
                    "DELETE FROM refresh_retired WHERE client_id = ?1",
                    [&client_id],
                )
                .map_err(db)?;
                RefreshOutcome::ReuseRevoked { client_id }
            } else {
                RefreshOutcome::Invalid
            }
        };
        tx.commit().map_err(db)?;
        Ok(outcome)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn client(i: i64) -> Client {
        Client {
            client_id: format!("c{i}"),
            name: "n".into(),
            redirect_uris: vec![],
            created_at: 0,
        }
    }

    #[test]
    fn a_full_table_evicts_stale_unused_clients_but_never_ones_that_logged_in() {
        let dir = tempfile::tempdir().unwrap();
        let s = Store::open(&dir.path().join("o.db")).unwrap();
        let day = UNUSED_CLIENT_TTL_SECS;
        for i in 0..MAX_CLIENTS {
            s.add_client(&client(i), 1000).unwrap();
        }
        s.touch_client("c0", 1500).unwrap();
        // Table full and nothing is old enough yet: refused.
        assert!(matches!(
            s.add_client(&client(9999), 1000 + day - 1),
            Err(Error::TooManyClients)
        ));
        // A day later the unused ones are disposable; the one that logged in survives.
        s.add_client(&client(10_000), 1001 + day).unwrap();
        assert!(s.client("c0").unwrap().is_some());
        assert!(s.client("c1").unwrap().is_none());
        assert!(s.client("c10000").unwrap().is_some());
    }

    #[test]
    fn refresh_reuse_revokes_the_clients_live_tokens() {
        let dir = tempfile::tempdir().unwrap();
        let s = Store::open(&dir.path().join("o.db")).unwrap();
        s.put_refresh("hash-a", "client-1", "mail:read", 10_000)
            .unwrap();
        match s.take_refresh("hash-a", 1_000).unwrap() {
            RefreshOutcome::Valid(g) => {
                assert_eq!(g.client_id, "client-1");
                assert_eq!(g.scope, "mail:read");
            }
            other => panic!("expected Valid, got {other:?}"),
        }
        // Rotated replacement still live for this client.
        s.put_refresh("hash-b", "client-1", "mail:read", 10_000)
            .unwrap();
        s.put_refresh("hash-other", "client-2", "mail:read", 10_000)
            .unwrap();
        match s.take_refresh("hash-a", 1_001).unwrap() {
            RefreshOutcome::ReuseRevoked { client_id } => assert_eq!(client_id, "client-1"),
            other => panic!("expected ReuseRevoked, got {other:?}"),
        }
        assert!(matches!(
            s.take_refresh("hash-b", 1_002).unwrap(),
            RefreshOutcome::Invalid
        ));
        assert!(matches!(
            s.take_refresh("hash-other", 1_002).unwrap(),
            RefreshOutcome::Valid(_)
        ));
    }
}

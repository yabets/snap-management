//! Authentication.
//!
//! The design separates *proving identity* from *being logged in*:
//!
//! * An identity provider (today only [`local`]: username + password) resolves
//!   credentials to a [`User`].
//! * [`sessions`] then issues a session for that user, recording which method
//!   was used. Everything downstream (middleware, roles, audit) only sees the
//!   session and the user, so adding an OAuth provider means adding a provider
//!   module + callback route that ends in `sessions::create(.., "oauth:<name>")`.

use crate::users::User;

pub mod password {
    use argon2::password_hash::rand_core::OsRng;
    use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
    use argon2::Argon2;

    pub const MIN_LEN: usize = 10;

    /// Argon2 is deliberately slow; keep it off the async executor.
    pub async fn hash(pw: String) -> anyhow::Result<String> {
        tokio::task::spawn_blocking(move || {
            let salt = SaltString::generate(&mut OsRng);
            Argon2::default()
                .hash_password(pw.as_bytes(), &salt)
                .map(|h| h.to_string())
                .map_err(|e| anyhow::anyhow!("hashing password: {e}"))
        })
        .await?
    }

    pub async fn verify(pw: String, hash: String) -> bool {
        tokio::task::spawn_blocking(move || {
            PasswordHash::new(&hash)
                .map(|parsed| {
                    Argon2::default()
                        .verify_password(pw.as_bytes(), &parsed)
                        .is_ok()
                })
                .unwrap_or(false)
        })
        .await
        .unwrap_or(false)
    }
}

pub mod local {
    use std::sync::OnceLock;

    use sqlx::SqlitePool;

    use super::password;
    use crate::users::{row_to_user, User};

    pub const METHOD: &str = "local";

    /// Hash checked when the user doesn't exist, so response timing doesn't
    /// reveal which usernames are valid.
    async fn dummy_hash() -> &'static str {
        static DUMMY: OnceLock<String> = OnceLock::new();
        if let Some(h) = DUMMY.get() {
            return h;
        }
        let h = password::hash("not-a-real-password".into())
            .await
            .unwrap_or_default();
        DUMMY.get_or_init(|| h)
    }

    /// Returns the user if the credentials are valid and the account is enabled.
    pub async fn authenticate(
        pool: &SqlitePool,
        username: &str,
        pw: &str,
    ) -> anyhow::Result<Option<User>> {
        let row = sqlx::query(
            "SELECT u.id, u.username, u.role, u.disabled, u.created_at, c.password_hash
             FROM users u JOIN local_credentials c ON c.user_id = u.id
             WHERE u.username = ?",
        )
        .bind(username)
        .fetch_optional(pool)
        .await?;

        let Some(row) = row else {
            password::verify(pw.to_owned(), dummy_hash().await.to_owned()).await;
            return Ok(None);
        };
        let hash: String = sqlx::Row::try_get(&row, "password_hash")?;
        let user = row_to_user(&row)?;
        if !password::verify(pw.to_owned(), hash).await || user.disabled {
            return Ok(None);
        }
        Ok(Some(user))
    }
}

pub mod sessions {
    use rand::RngCore;
    use sha2::{Digest, Sha256};
    use sqlx::SqlitePool;

    use super::Session;
    use crate::db::now;
    use crate::users::row_to_user;

    fn random_token() -> String {
        let mut buf = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut buf);
        hex::encode(buf)
    }

    fn hash_token(token: &str) -> String {
        hex::encode(Sha256::digest(token.as_bytes()))
    }

    /// Returns the raw token to put in the cookie.
    pub async fn create(
        pool: &SqlitePool,
        user_id: i64,
        method: &str,
        ttl_secs: i64,
    ) -> sqlx::Result<String> {
        let token = random_token();
        let ts = now();
        sqlx::query(
            "INSERT INTO sessions (token_hash, user_id, csrf_token, auth_method, created_at, expires_at)
             VALUES (?, ?, ?, ?, ?, ?)",
        )
        .bind(hash_token(&token))
        .bind(user_id)
        .bind(random_token())
        .bind(method)
        .bind(ts)
        .bind(ts + ttl_secs)
        .execute(pool)
        .await?;
        Ok(token)
    }

    /// Looks up a live session for an enabled user.
    pub async fn lookup(pool: &SqlitePool, token: &str) -> sqlx::Result<Option<Session>> {
        let row = sqlx::query(
            "SELECT u.id, u.username, u.role, u.disabled, u.created_at, s.csrf_token
             FROM sessions s JOIN users u ON u.id = s.user_id
             WHERE s.token_hash = ? AND s.expires_at > ? AND u.disabled = 0",
        )
        .bind(hash_token(token))
        .bind(now())
        .fetch_optional(pool)
        .await?;
        row.map(|r| {
            Ok(Session {
                user: row_to_user(&r)?,
                csrf_token: sqlx::Row::try_get(&r, "csrf_token")?,
            })
        })
        .transpose()
    }

    pub async fn delete(pool: &SqlitePool, token: &str) -> sqlx::Result<()> {
        sqlx::query("DELETE FROM sessions WHERE token_hash = ?")
            .bind(hash_token(token))
            .execute(pool)
            .await?;
        Ok(())
    }

    pub async fn purge_expired(pool: &SqlitePool) -> sqlx::Result<u64> {
        Ok(sqlx::query("DELETE FROM sessions WHERE expires_at <= ?")
            .bind(now())
            .execute(pool)
            .await?
            .rows_affected())
    }
}

#[derive(Debug, Clone)]
pub struct Session {
    pub user: User,
    pub csrf_token: String,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{db, roles::Role, users};

    #[tokio::test]
    async fn local_login_and_session_lifecycle() {
        let pool = db::connect_memory().await.unwrap();
        let u = users::create_local(&pool, "alice", "correct horse", Role::Viewer)
            .await
            .unwrap();

        assert!(local::authenticate(&pool, "alice", "wrong password")
            .await
            .unwrap()
            .is_none());
        assert!(local::authenticate(&pool, "nobody", "correct horse")
            .await
            .unwrap()
            .is_none());
        let authed = local::authenticate(&pool, "alice", "correct horse")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(authed.id, u.id);

        let token = sessions::create(&pool, u.id, local::METHOD, 3600)
            .await
            .unwrap();
        let s = sessions::lookup(&pool, &token).await.unwrap().unwrap();
        assert_eq!(s.user.username, "alice");
        assert_eq!(s.csrf_token.len(), 64);

        sessions::delete(&pool, &token).await.unwrap();
        assert!(sessions::lookup(&pool, &token).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn disabled_user_loses_access() {
        let pool = db::connect_memory().await.unwrap();
        users::create_local(&pool, "admin", "correct horse", Role::Admin)
            .await
            .unwrap();
        let u = users::create_local(&pool, "bob", "correct horse", Role::Operator)
            .await
            .unwrap();
        let token = sessions::create(&pool, u.id, local::METHOD, 3600)
            .await
            .unwrap();

        users::set_disabled(&pool, u.id, true).await.unwrap();
        assert!(sessions::lookup(&pool, &token).await.unwrap().is_none());
        assert!(local::authenticate(&pool, "bob", "correct horse")
            .await
            .unwrap()
            .is_none());
    }

    #[tokio::test]
    async fn expired_sessions_are_rejected() {
        let pool = db::connect_memory().await.unwrap();
        let u = users::create_local(&pool, "alice", "correct horse", Role::Viewer)
            .await
            .unwrap();
        let token = sessions::create(&pool, u.id, local::METHOD, -1)
            .await
            .unwrap();
        assert!(sessions::lookup(&pool, &token).await.unwrap().is_none());
        assert_eq!(sessions::purge_expired(&pool).await.unwrap(), 1);
    }
}

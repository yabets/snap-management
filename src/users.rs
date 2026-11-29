use sqlx::{Row, SqlitePool};

use crate::auth::password;
use crate::db::now;
use crate::roles::Role;

#[derive(Debug, Clone, PartialEq)]
pub struct User {
    pub id: i64,
    pub username: String,
    pub role: Role,
    pub disabled: bool,
    pub created_at: i64,
}

#[derive(Debug, thiserror::Error)]
pub enum UserError {
    #[error("username must be 1-64 characters of letters, digits, '.', '_' or '-'")]
    InvalidUsername,
    #[error("password must be at least {} characters", password::MIN_LEN)]
    WeakPassword,
    #[error("a user with that name already exists")]
    Exists,
    #[error("user not found")]
    NotFound,
    #[error("at least one enabled admin must remain")]
    LastAdmin,
    #[error(transparent)]
    Db(#[from] sqlx::Error),
    #[error(transparent)]
    Other(#[from] anyhow::Error),
}

pub fn is_valid_username(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

pub(crate) fn row_to_user(row: &sqlx::sqlite::SqliteRow) -> Result<User, sqlx::Error> {
    let role: String = row.try_get("role")?;
    Ok(User {
        id: row.try_get("id")?,
        username: row.try_get("username")?,
        role: role
            .parse()
            .map_err(|e: String| sqlx::Error::Decode(e.into()))?,
        disabled: row.try_get::<i64, _>("disabled")? != 0,
        created_at: row.try_get("created_at")?,
    })
}

/// Create a user with a local password.
pub async fn create_local(
    pool: &SqlitePool,
    username: &str,
    pw: &str,
    role: Role,
) -> Result<User, UserError> {
    if !is_valid_username(username) {
        return Err(UserError::InvalidUsername);
    }
    if pw.chars().count() < password::MIN_LEN {
        return Err(UserError::WeakPassword);
    }
    let hash = password::hash(pw.to_owned()).await?;
    let ts = now();

    let mut tx = pool.begin().await?;
    let res = sqlx::query("INSERT INTO users (username, role, created_at) VALUES (?, ?, ?)")
        .bind(username)
        .bind(role.as_str())
        .bind(ts)
        .execute(&mut *tx)
        .await;
    let id = match res {
        Ok(r) => r.last_insert_rowid(),
        Err(sqlx::Error::Database(e)) if e.is_unique_violation() => return Err(UserError::Exists),
        Err(e) => return Err(e.into()),
    };
    sqlx::query(
        "INSERT INTO local_credentials (user_id, password_hash, updated_at) VALUES (?, ?, ?)",
    )
    .bind(id)
    .bind(&hash)
    .bind(ts)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;

    Ok(User {
        id,
        username: username.to_owned(),
        role,
        disabled: false,
        created_at: ts,
    })
}

pub async fn get(pool: &SqlitePool, id: i64) -> Result<User, UserError> {
    let row =
        sqlx::query("SELECT id, username, role, disabled, created_at FROM users WHERE id = ?")
            .bind(id)
            .fetch_optional(pool)
            .await?
            .ok_or(UserError::NotFound)?;
    Ok(row_to_user(&row)?)
}

pub async fn find_by_username(pool: &SqlitePool, username: &str) -> Result<User, UserError> {
    let row = sqlx::query(
        "SELECT id, username, role, disabled, created_at FROM users WHERE username = ?",
    )
    .bind(username)
    .fetch_optional(pool)
    .await?
    .ok_or(UserError::NotFound)?;
    Ok(row_to_user(&row)?)
}

pub async fn list(pool: &SqlitePool) -> Result<Vec<User>, UserError> {
    let rows =
        sqlx::query("SELECT id, username, role, disabled, created_at FROM users ORDER BY username")
            .fetch_all(pool)
            .await?;
    Ok(rows.iter().map(row_to_user).collect::<Result<_, _>>()?)
}

pub async fn count(pool: &SqlitePool) -> Result<i64, UserError> {
    Ok(sqlx::query_scalar("SELECT COUNT(*) FROM users")
        .fetch_one(pool)
        .await?)
}

/// Fails with `LastAdmin` if the change would leave no enabled admin.
async fn ensure_admin_remains(
    tx: &mut sqlx::SqliteConnection,
    changing: i64,
) -> Result<(), UserError> {
    let others: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM users WHERE role = 'admin' AND disabled = 0 AND id != ?",
    )
    .bind(changing)
    .fetch_one(&mut *tx)
    .await?;
    if others == 0 {
        return Err(UserError::LastAdmin);
    }
    Ok(())
}

pub async fn set_role(pool: &SqlitePool, id: i64, role: Role) -> Result<User, UserError> {
    let mut tx = pool.begin().await?;
    let current = get_in(&mut tx, id).await?;
    if current.role == Role::Admin && role != Role::Admin && !current.disabled {
        ensure_admin_remains(&mut tx, id).await?;
    }
    sqlx::query("UPDATE users SET role = ? WHERE id = ?")
        .bind(role.as_str())
        .bind(id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(User { role, ..current })
}

/// Disabling a user also ends all their sessions.
pub async fn set_disabled(pool: &SqlitePool, id: i64, disabled: bool) -> Result<User, UserError> {
    let mut tx = pool.begin().await?;
    let current = get_in(&mut tx, id).await?;
    if disabled && current.role == Role::Admin && !current.disabled {
        ensure_admin_remains(&mut tx, id).await?;
    }
    sqlx::query("UPDATE users SET disabled = ? WHERE id = ?")
        .bind(disabled as i64)
        .bind(id)
        .execute(&mut *tx)
        .await?;
    if disabled {
        sqlx::query("DELETE FROM sessions WHERE user_id = ?")
            .bind(id)
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await?;
    Ok(User {
        disabled,
        ..current
    })
}

/// Set (or create) a local password. Ends the user's existing sessions.
pub async fn set_password(pool: &SqlitePool, id: i64, pw: &str) -> Result<(), UserError> {
    if pw.chars().count() < password::MIN_LEN {
        return Err(UserError::WeakPassword);
    }
    let hash = password::hash(pw.to_owned()).await?;
    let mut tx = pool.begin().await?;
    get_in(&mut tx, id).await?;
    sqlx::query(
        "INSERT INTO local_credentials (user_id, password_hash, updated_at) VALUES (?, ?, ?)
         ON CONFLICT(user_id) DO UPDATE SET password_hash = excluded.password_hash, updated_at = excluded.updated_at",
    )
    .bind(id)
    .bind(&hash)
    .bind(now())
    .execute(&mut *tx)
    .await?;
    sqlx::query("DELETE FROM sessions WHERE user_id = ?")
        .bind(id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(())
}

async fn get_in(conn: &mut sqlx::SqliteConnection, id: i64) -> Result<User, UserError> {
    let row =
        sqlx::query("SELECT id, username, role, disabled, created_at FROM users WHERE id = ?")
            .bind(id)
            .fetch_optional(&mut *conn)
            .await?
            .ok_or(UserError::NotFound)?;
    Ok(row_to_user(&row)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db;

    #[tokio::test]
    async fn create_and_lookup() {
        let pool = db::connect_memory().await.unwrap();
        let u = create_local(&pool, "alice", "correct horse", Role::Operator)
            .await
            .unwrap();
        assert_eq!(find_by_username(&pool, "ALICE").await.unwrap().id, u.id);
        assert!(matches!(
            create_local(&pool, "Alice", "correct horse", Role::Viewer).await,
            Err(UserError::Exists)
        ));
    }

    #[tokio::test]
    async fn rejects_bad_input() {
        let pool = db::connect_memory().await.unwrap();
        assert!(matches!(
            create_local(&pool, "bad name", "correct horse", Role::Viewer).await,
            Err(UserError::InvalidUsername)
        ));
        assert!(matches!(
            create_local(&pool, "bob", "short", Role::Viewer).await,
            Err(UserError::WeakPassword)
        ));
    }

    #[tokio::test]
    async fn cannot_remove_last_admin() {
        let pool = db::connect_memory().await.unwrap();
        let a = create_local(&pool, "root", "correct horse", Role::Admin)
            .await
            .unwrap();
        assert!(matches!(
            set_role(&pool, a.id, Role::Viewer).await,
            Err(UserError::LastAdmin)
        ));
        assert!(matches!(
            set_disabled(&pool, a.id, true).await,
            Err(UserError::LastAdmin)
        ));

        let b = create_local(&pool, "root2", "correct horse", Role::Admin)
            .await
            .unwrap();
        set_disabled(&pool, a.id, true).await.unwrap();
        assert!(matches!(
            set_role(&pool, b.id, Role::Operator).await,
            Err(UserError::LastAdmin)
        ));
    }
}

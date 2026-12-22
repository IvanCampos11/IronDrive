use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};
use sqlx::SqlitePool;
use std::str::FromStr;
use tracing::info;

pub type DbPool = SqlitePool;

/// Check if a sqlx error is a SQLite UNIQUE constraint violation.
pub fn is_unique_violation(err: &sqlx::Error) -> bool {
    match err {
        sqlx::Error::Database(db_err) => {
            db_err
                .message()
                .to_ascii_lowercase()
                .contains("unique constraint")
                || db_err.code().is_some_and(|c| c == "2067")
        }
        _ => false,
    }
}

/// Create a SQLite connection pool from a database URL string.
pub async fn init_pool(db_url: &str) -> Result<DbPool, sqlx::Error> {
    info!(url = %db_url, "Connecting to database");

    let options = SqliteConnectOptions::from_str(db_url)?
        .create_if_missing(true)
        .journal_mode(sqlx::sqlite::SqliteJournalMode::Wal)
        // FULL is SQLite's default, but builds can change it to NORMAL for
        // WAL, where a committed change (a deleted file's record, a new key)
        // can be lost on power failure. Ask for it explicitly.
        .synchronous(sqlx::sqlite::SqliteSynchronous::Full)
        .busy_timeout(std::time::Duration::from_secs(5))
        // Per-connection setting: must be on the connect options, not a
        // one-off PRAGMA, or only one pooled connection would enforce FKs.
        .foreign_keys(true);

    let pool = SqlitePoolOptions::new()
        .max_connections(5)
        .connect_with(options)
        .await?;

    Ok(pool)
}

struct MigrationFile {
    filename: String,
    sql: String,
}

/// Read and sort all `.sql` files from `migrations/`. Blocking I/O.
fn read_migration_files() -> Result<Vec<MigrationFile>, std::io::Error> {
    let migrations_dir = std::path::Path::new("migrations");

    if !migrations_dir.exists() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "migrations/ directory not found — cannot start without schema migrations",
        ));
    }

    let mut filenames: Vec<String> = std::fs::read_dir(migrations_dir)?
        .filter_map(|entry| {
            let entry = entry.ok()?;
            let name = entry.file_name().into_string().ok()?;
            if name.ends_with(".sql") {
                Some(name)
            } else {
                None
            }
        })
        .collect();

    filenames.sort();

    let mut migrations = Vec::with_capacity(filenames.len());
    for filename in filenames {
        let path = migrations_dir.join(&filename);
        let sql = std::fs::read_to_string(&path).map_err(|e| {
            tracing::error!(file = %filename, error = %e, "Failed to read migration file");
            e
        })?;
        migrations.push(MigrationFile { filename, sql });
    }

    Ok(migrations)
}

/// Migration files in `migrations/` that `_migrations` doesn't list yet.
/// `None` for a database that has never been migrated (a fresh install).
pub async fn pending_migrations(pool: &DbPool) -> Result<Option<Vec<String>>, sqlx::Error> {
    let has_table: Option<i64> = sqlx::query_scalar(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = '_migrations'",
    )
    .fetch_optional(pool)
    .await?;
    if has_table.is_none() {
        return Ok(None);
    }
    let applied: Vec<String> = sqlx::query_scalar("SELECT filename FROM _migrations")
        .fetch_all(pool)
        .await?;
    if applied.is_empty() {
        return Ok(None);
    }
    let files = tokio::task::spawn_blocking(read_migration_files)
        .await
        .map_err(|e| sqlx::Error::Io(std::io::Error::other(e)))?
        .map_err(sqlx::Error::Io)?;
    Ok(Some(
        files
            .into_iter()
            .map(|m| m.filename)
            .filter(|name| !applied.contains(name))
            .collect(),
    ))
}

/// Run all `.sql` files from `migrations/` in order, tracking applied files
/// in a `_migrations` table so they're never re-applied.
pub async fn run_migrations(pool: &DbPool) -> Result<(), sqlx::Error> {
    sqlx::query(
        "CREATE TABLE IF NOT EXISTS _migrations (
            filename TEXT PRIMARY KEY,
            applied_at TEXT NOT NULL DEFAULT (datetime('now'))
        );",
    )
    .execute(pool)
    .await?;

    let migrations = tokio::task::spawn_blocking(read_migration_files)
        .await
        .map_err(|e| sqlx::Error::Io(std::io::Error::other(e)))?
        .map_err(sqlx::Error::Io)?;

    let mut applied_count: usize = 0;

    for migration in &migrations {
        let already_applied: Option<(String,)> =
            sqlx::query_as("SELECT filename FROM _migrations WHERE filename = ?")
                .bind(&migration.filename)
                .fetch_optional(pool)
                .await?;

        if already_applied.is_some() {
            continue;
        }

        info!(file = %migration.filename, "Applying migration");

        // Migration files ship with the server; their SQL is trusted.
        sqlx::raw_sql(sqlx::AssertSqlSafe(migration.sql.as_str()))
            .execute(pool)
            .await
            .map_err(|e| {
                tracing::error!(
                    file = %migration.filename,
                    error = %e,
                    "Migration failed"
                );
                e
            })?;

        sqlx::query("INSERT INTO _migrations (filename) VALUES (?)")
            .bind(&migration.filename)
            .execute(pool)
            .await?;

        applied_count += 1;
    }

    info!(
        total_files = migrations.len(),
        applied = applied_count,
        "Migrations checked"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn every_connection_syncs_fully() {
        let tmp = tempfile::tempdir().unwrap();
        let pool = init_pool(&format!("sqlite:{}/t.db?mode=rwc", tmp.path().display()))
            .await
            .unwrap();
        // Hold three at once so they are different connections.
        let mut conns = Vec::new();
        for _ in 0..3 {
            conns.push(pool.acquire().await.unwrap());
        }
        for conn in &mut conns {
            let level: i64 = sqlx::query_scalar("PRAGMA synchronous")
                .fetch_one(&mut **conn)
                .await
                .unwrap();
            assert_eq!(level, 2, "FULL");
        }
    }
}

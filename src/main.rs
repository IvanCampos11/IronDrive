#[macro_use]
extern crate rocket;

use rocket::fairing::AdHoc;
use rocket_dyn_templates::Template;
use sqlx::SqlitePool;
use tracing_subscriber::fmt::writer::BoxMakeWriter;
use tracing_subscriber::{fmt, EnvFilter};

mod backup;
mod catchers;
mod config;
mod data_check;
mod db;
mod errors;
mod guards;
mod models;
mod routes;
mod services;
mod utils;

#[cfg(test)]
mod tests;

/// Create required data directories. Panics on failure.
async fn ensure_data_directories(data_dir: &str) {
    let subdirs = ["libraries", "spaces", ".chunks", "blobs"];

    for name in subdirs {
        let path = format!("{data_dir}/{name}");
        tokio::fs::create_dir_all(&path)
            .await
            .unwrap_or_else(|e| panic!("Failed to create directory '{path}': {e}"));
        tracing::info!(dir = %path, "Ensured data directory exists");
    }
}

/// Create the database directory. Panics on failure.
async fn ensure_db_directory(db_dir: &str) {
    tokio::fs::create_dir_all(db_dir)
        .await
        .unwrap_or_else(|e| panic!("Failed to create database directory '{db_dir}': {e}"));
    tracing::info!(dir = %db_dir, "Ensured database directory exists");
}

/// Open the DB pool, back it up if migrations are pending, then run them.
/// Panics on failure.
async fn init_database(db_url: &str, backups: &backup::BackupConfig) -> SqlitePool {
    let pool = db::init_pool(db_url)
        .await
        .expect("Failed to initialize database pool");

    if let Err(e) = backup::upgrade::backup_before_migrations(&pool, backups).await {
        panic!(
            "Could not back up the database before upgrading it: {e}. Nothing was migrated. \
             Free some space or fix permissions on {}, or set {}=true to migrate without a backup.",
            backups.dir.display(),
            backup::upgrade::SKIP_ENV
        );
    }

    db::run_migrations(&pool)
        .await
        .expect("Failed to run database migrations");

    tracing::info!("Database ready");
    pool
}

/// Stop before touching anything if the database and the data folder don't
/// belong together (see `data_check`). Panics with what to check.
async fn check_data_folder(pool: &SqlitePool, data_dir: &str) {
    match data_check::check(pool, std::path::Path::new(data_dir)).await {
        Ok(Ok(())) => {}
        Ok(Err(mismatch)) if data_check::skip_requested() => {
            tracing::warn!(
                "{mismatch}; starting anyway because {} is set",
                data_check::SKIP_ENV
            );
        }
        Ok(Err(mismatch)) => panic!(
            "Refusing to start: {mismatch}. Fix the volume, or set {}=true \
             if this is really intended.",
            data_check::SKIP_ENV
        ),
        Err(e) => panic!("Could not compare the database with the data folder: {e}"),
    }
}

/// The blob store must be this server's (storage-safety §6), like the data
/// folder check above.
async fn check_blob_store(pool: &SqlitePool, cfg: &config::AppConfig) -> services::blobs::Blobs {
    let blobs = services::blobs::Blobs::local(cfg);
    match services::blobs::check_identity(pool, blobs.store()).await {
        Ok(Ok(())) => {}
        Ok(Err(mismatch)) if data_check::skip_requested() => {
            tracing::warn!(
                "{mismatch}; starting anyway because {} is set",
                data_check::SKIP_ENV
            );
        }
        Ok(Err(mismatch)) => panic!(
            "Refusing to start: {mismatch}. Fix the volume, or set {}=true \
             if this is really intended.",
            data_check::SKIP_ENV
        ),
        Err(e) => panic!("Could not check the blob store: {e}"),
    }
    blobs
}

#[rocket::main]
async fn main() {
    // dotenv_override so .env always wins over stale shell env vars.
    // Log the outcome so misconfigured working directories are immediately visible.
    let dotenv_result = dotenvy::dotenv_override();
    let args: Vec<String> = std::env::args().skip(1).collect();

    // Command-line tools log warnings only, to stderr, so their output stays readable.
    let (default_filter, writer) = if args.is_empty() {
        ("info", BoxMakeWriter::new(std::io::stdout))
    } else {
        ("warn", BoxMakeWriter::new(std::io::stderr))
    };
    fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(default_filter)),
        )
        .with_writer(writer)
        .init();

    match dotenv_result {
        Ok(path) => tracing::info!(path = %path.display(), "Loaded .env file"),
        Err(e) => {
            tracing::warn!("No .env file loaded ({e}); using environment variables / defaults")
        }
    }

    if !args.is_empty() {
        std::process::exit(backup::cli::main(&args).await);
    }

    if let Err(e) = rocket().launch().await {
        tracing::error!(error = %e, "Server stopped with an error");
        std::process::exit(1);
    }
}

fn rocket() -> rocket::Rocket<rocket::Build> {
    let app_config = config::AppConfig::from_env();
    tracing::info!(
        data_dir = %app_config.data_dir,
        db_dir = %app_config.db_dir,
        max_upload_bytes = app_config.max_upload_bytes,
        default_quota_bytes = app_config.default_quota_bytes,
        "IronDrive starting up"
    );

    let backup_config = backup::BackupConfig::from_env(&app_config);

    rocket::custom(rocket_figment(&app_config))
        .manage(app_config)
        .manage(backup_config)
        .manage(services::e2ee::E2eeSettings::from_env())
        .manage(services::rate_limit::RateLimiter::new())
        .attach(AdHoc::on_ignite("Database Setup", setup_database))
        .attach(templates_fairing())
        .attach(security_headers_fairing())
        .attach(cache_control_fairing())
        .attach(AdHoc::on_liftoff("Background Workers", |rocket| {
            Box::pin(async move {
                let pool = rocket
                    .state::<SqlitePool>()
                    .expect("DbPool not managed")
                    .clone();
                let config = rocket
                    .state::<config::AppConfig>()
                    .expect("AppConfig not managed")
                    .clone();
                let backups = rocket
                    .state::<backup::BackupConfig>()
                    .expect("BackupConfig not managed")
                    .clone();
                let unlock_state = rocket
                    .state::<services::unlock_state::UnlockState>()
                    .expect("UnlockState not managed")
                    .clone();
                services::background::BackgroundRunner::start(pool, config, backups, unlock_state);
            })
        }))
        .mount("/", routes::all_routes())
        .mount("/static", routes::static_file_server())
        .register("/", catchers::all())
}

/// Build the Rocket Figment, merging `Rocket.toml` defaults with our
/// `IRONDRIVE_SECRET_KEY` so Rocket has a `secret_key` in release mode.
fn rocket_figment(app_config: &config::AppConfig) -> rocket::figment::Figment {
    use rocket::figment::providers::{Env, Format, Serialized, Toml};
    rocket::figment::Figment::from(rocket::Config::default())
        .merge(Toml::file("Rocket.toml").nested())
        .merge(Env::prefixed("ROCKET_").global())
        .merge(Serialized::default(
            "secret_key",
            app_config.rocket_secret_key(),
        ))
}

/// Tera templates plus an `asset_v()` function returning a content hash of
/// the CSS/JS bundle, used as a cache-busting query string. Static files are
/// served with a one-year `immutable` cache, so the URL must change whenever
/// their contents do.
pub fn templates_fairing() -> impl rocket::fairing::Fairing {
    let version = asset_version();
    Template::custom(move |engines| {
        let v = version.clone();
        engines.tera.register_function(
            "asset_v",
            move |_: &std::collections::HashMap<String, rocket_dyn_templates::tera::Value>| {
                Ok(rocket_dyn_templates::tera::Value::String(v.clone()))
            },
        );
    })
}

/// Short SHA-256 over every file in static/css and static/js.
fn asset_version() -> String {
    use sha2::{Digest, Sha256};
    let mut files: Vec<std::path::PathBuf> = ["static/css", "static/js"]
        .iter()
        .filter_map(|dir| std::fs::read_dir(dir).ok())
        .flatten()
        .filter_map(|entry| entry.ok().map(|e| e.path()))
        .filter(|p| p.is_file())
        .collect();
    files.sort();
    if files.is_empty() {
        return env!("CARGO_PKG_VERSION").to_string();
    }
    let mut hasher = Sha256::new();
    for path in files {
        if let Ok(bytes) = std::fs::read(&path) {
            hasher.update(path.to_string_lossy().as_bytes());
            hasher.update(&bytes);
        }
    }
    hex::encode(&hasher.finalize()[..5])
}

/// Attach security headers to every response.
pub fn security_headers_fairing() -> AdHoc {
    AdHoc::on_response("Security Headers", |req, res| {
        Box::pin(async move {
            use rocket::http::Header;
            res.set_header(Header::new("X-Content-Type-Options", "nosniff"));
            // `DENY` everywhere (over Rocket's default `SAMEORIGIN`), except
            // the document E2EE previews open in, which the app frames
            // (`/app/<build>/preview.html` sets `SAMEORIGIN` itself).
            let path = req.uri().path().as_str();
            let preview = path.starts_with("/app/")
                && path.ends_with("/preview.html")
                && res.headers().get_one("X-Frame-Options") == Some("SAMEORIGIN");
            if !preview {
                res.set_header(Header::new("X-Frame-Options", "DENY"));
            }
            // The E2EE app (/app/) sends `no-referrer`; keep it.
            if !res.headers().contains("Referrer-Policy") {
                res.set_header(Header::new(
                    "Referrer-Policy",
                    "strict-origin-when-cross-origin",
                ));
            }
            res.set_header(Header::new(
                "Permissions-Policy",
                "camera=(), microphone=(), geolocation=()",
            ));
            // Responders serving user file content set a stricter sandbox CSP;
            // don't overwrite it with the app-page policy.
            if !res.headers().contains("Content-Security-Policy") {
                res.set_header(Header::new(
                    "Content-Security-Policy",
                    "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
                ));
            }
        })
    })
}

/// Cache-Control: long cache for static assets, no-cache for HTML pages.
pub fn cache_control_fairing() -> AdHoc {
    AdHoc::on_response("Cache-Control", |req, res| {
        Box::pin(async move {
            use rocket::http::Header;
            let path = req.uri().path().as_str();
            // The E2EE app sets its own: immutable files under a build's
            // path, `no-cache` for its page and redirects.
            if path.starts_with("/app/") && res.headers().contains("Cache-Control") {
                return;
            }
            if path.starts_with("/static/") {
                res.set_header(Header::new(
                    "Cache-Control",
                    "public, max-age=31536000, immutable",
                ));
            } else {
                res.set_header(Header::new(
                    "Cache-Control",
                    "no-cache, no-store, must-revalidate",
                ));
            }
        })
    })
}

/// Dirs, DB pool, migrations, master key bootstrap, unlock state.
async fn setup_database(rocket: rocket::Rocket<rocket::Build>) -> rocket::Rocket<rocket::Build> {
    let cfg = rocket
        .state::<config::AppConfig>()
        .expect("AppConfig must be managed before Database Setup runs");

    ensure_data_directories(&cfg.data_dir).await;
    ensure_db_directory(&cfg.db_dir).await;

    let backups = rocket
        .state::<backup::BackupConfig>()
        .expect("BackupConfig must be managed before Database Setup runs");
    let pool = init_database(&cfg.db_url(), backups).await;
    check_data_folder(&pool, &cfg.data_dir).await;

    let blobs = check_blob_store(&pool, cfg).await;

    let master_key = services::crypto_service::bootstrap_master_key(&pool, &cfg.secret_key)
        .await
        .expect("Failed to bootstrap master encryption key");
    tracing::info!("Master encryption key ready");

    let unlock_state = services::unlock_state::UnlockState::new();
    tracing::info!("UnlockState initialized (no keys loaded yet)");

    let loaded =
        services::library_service::load_server_mode_keys(&pool, &master_key, &unlock_state)
            .await
            .expect("Failed to load server-mode library keys");
    tracing::info!(
        count = loaded,
        "Server-mode library keys loaded into UnlockState"
    );

    let space_loaded =
        services::space_service::load_server_mode_keys(&pool, &master_key, &unlock_state)
            .await
            .expect("Failed to load server-mode space keys");
    tracing::info!(
        count = space_loaded,
        "Server-mode space keys loaded into UnlockState"
    );

    let created = services::key_service::ensure_keys_for_existing_users(&pool, &master_key)
        .await
        .expect("Failed to create key pairs for existing accounts");
    if created > 0 {
        tracing::info!(
            count = created,
            "Created server-tier key pairs for existing accounts"
        );
    }
    let users_unlocked =
        services::key_service::unlock_server_tier_users(&pool, &master_key, &unlock_state)
            .await
            .expect("Failed to unlock server-tier accounts");
    tracing::info!(count = users_unlocked, "Server-tier accounts unlocked");

    // Clean up expired chunked upload sessions from previous runs.
    if let Err(e) = services::chunk_service::cleanup_expired_uploads(&pool, cfg).await {
        tracing::warn!(error = %e, "Failed to clean up expired chunked uploads on startup");
    }

    rocket
        .manage(pool)
        .manage(master_key)
        .manage(unlock_state)
        .manage(blobs)
}

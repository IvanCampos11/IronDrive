//! Server settings changed from the admin pages, and the overview.

use rocket::http::{ContentType, Status};
use rocket::local::asynchronous::Client;
use serde_json::{json, Value};

use super::page_routes::{
    alice_password, get_csrf_token, page_test_client, signed_in_with_library, test_password,
};
use crate::db::DbPool;
use crate::services::settings;

/// POST a form and return the status.
async fn form(client: &Client, url: &str, body: String) -> Status {
    client
        .post(url.to_string())
        .header(ContentType::Form)
        .body(body)
        .dispatch()
        .await
        .status()
}

async fn page(client: &Client, url: &str) -> (Status, String) {
    let r = client.get(url.to_string()).dispatch().await;
    let status = r.status();
    (status, r.into_string().await.unwrap_or_default())
}

async fn register(client: &Client, name: &str) -> (Status, Value) {
    let body = json!({
        "username": name,
        "email": format!("{name}@example.com"),
        "password": test_password(1),
    });
    let r = client
        .post("/api/v1/auth/register")
        .header(ContentType::JSON)
        .body(body.to_string())
        .dispatch()
        .await;
    let status = r.status();
    let text = r.into_string().await.unwrap_or_default();
    (status, serde_json::from_str(&text).unwrap_or(Value::Null))
}

fn pool(client: &Client) -> &DbPool {
    client.rocket().state::<DbPool>().unwrap()
}

async fn quota_of(client: &Client, name: &str) -> i64 {
    sqlx::query_scalar("SELECT quota_bytes FROM users WHERE username = ?")
        .bind(name)
        .fetch_one(pool(client))
        .await
        .unwrap()
}

async fn limits(client: &Client) -> Value {
    let (_, body) = page(client, "/api/v1/capabilities").await;
    serde_json::from_str::<Value>(&body).unwrap()["limits"].clone()
}

#[tokio::test]
async fn sign_ups_can_be_closed_and_need_a_password_to_reopen() {
    let tmp = tempfile::tempdir().unwrap();
    let client = page_test_client(&tmp).await;
    let csrf = signed_in_with_library(&client).await;
    let url = "/admin/settings/signups";

    let status = form(&client, url, format!("csrf_token={csrf}&enabled=false")).await;
    assert_eq!(status, Status::SeeOther);
    assert_ne!(register(&client, "bob").await.0, Status::Ok);

    for body in [
        format!("csrf_token={csrf}&enabled=true"),
        format!("csrf_token={csrf}&enabled=true&password=wrong-password"),
    ] {
        assert_eq!(form(&client, url, body).await, Status::SeeOther);
        assert_ne!(register(&client, "bob").await.0, Status::Ok);
    }

    let pw = alice_password();
    let body = format!("csrf_token={csrf}&enabled=true&password={pw}");
    assert_eq!(form(&client, url, body).await, Status::SeeOther);
    assert_eq!(register(&client, "bob").await.0, Status::Ok);
}

#[tokio::test]
async fn a_stored_setting_wins_over_the_environment() {
    let tmp = tempfile::tempdir().unwrap();
    let client = page_test_client(&tmp).await;
    let config = client.rocket().state::<crate::config::AppConfig>().unwrap();
    assert!(config.registration_enabled);
    let now = settings::effective(pool(&client), config).await.unwrap();
    assert!(now.registration_enabled);

    // Closed before anyone exists: the first account can still be made.
    settings::write(pool(&client), settings::REGISTRATION_ENABLED, b"false")
        .await
        .unwrap();
    assert_eq!(register(&client, "alice").await.0, Status::Ok);
    assert_ne!(register(&client, "bob").await.0, Status::Ok);

    // A value that can't be read doesn't fall back to "open".
    settings::write(pool(&client), settings::REGISTRATION_ENABLED, b"maybe")
        .await
        .unwrap();
    assert_ne!(register(&client, "bob").await.0, Status::Ok);
}

#[tokio::test]
async fn the_default_quota_applies_to_new_accounts_only() {
    let tmp = tempfile::tempdir().unwrap();
    let client = page_test_client(&tmp).await;
    let csrf = signed_in_with_library(&client).await;
    let url = "/admin/settings/default-quota";
    let before = quota_of(&client, "alice").await;

    for bad in ["0", "lots", "2000000%20TB"] {
        let body = format!("csrf_token={csrf}&size={bad}");
        assert_eq!(form(&client, url, body).await, Status::SeeOther);
    }
    assert!(settings::overrides(pool(&client))
        .await
        .unwrap()
        .default_quota_bytes
        .is_none());

    let body = format!("csrf_token={csrf}&size=2%20GB");
    assert_eq!(form(&client, url, body).await, Status::SeeOther);
    assert_eq!(register(&client, "bob").await.0, Status::Ok);
    assert_eq!(quota_of(&client, "bob").await, 2 << 30);
    assert_eq!(quota_of(&client, "alice").await, before);
}

#[tokio::test]
async fn the_upload_limit_applies_without_a_restart() {
    let tmp = tempfile::tempdir().unwrap();
    let client = page_test_client(&tmp).await;
    let csrf = signed_in_with_library(&client).await;

    let body = format!("csrf_token={csrf}&size=1%20MB");
    let status = form(&client, "/admin/settings/max-upload", body).await;
    assert_eq!(status, Status::SeeOther);

    let advertised = limits(&client).await;
    assert_eq!(advertised["max_upload_bytes"], 1 << 20);
    assert_eq!(advertised["max_direct_upload_bytes"], 1 << 20);

    let upload = |size: usize| {
        client
            .post("/files/upload?path=a.bin")
            .header(rocket::http::Header::new("X-CSRF-Token", csrf.clone()))
            .body(vec![0u8; size])
            .dispatch()
    };
    assert_eq!(
        upload((1 << 20) + 1).await.status(),
        Status::PayloadTooLarge
    );
    assert_eq!(upload(1000).await.status(), Status::Ok);

    // Chunked uploads are refused at the start.
    let chunk = 8_388_608u64;
    let r = client
        .post("/files/chunked/init")
        .header(ContentType::JSON)
        .header(rocket::http::Header::new("X-CSRF-Token", csrf.clone()))
        .body(json!({ "path": "big.bin", "total_bytes": chunk + 1, "total_chunks": 2 }).to_string())
        .dispatch()
        .await;
    assert_eq!(r.status(), Status::UnprocessableEntity);
}

#[tokio::test]
async fn settings_need_an_admin_and_a_csrf_token() {
    let tmp = tempfile::tempdir().unwrap();
    let client = page_test_client(&tmp).await;
    let csrf = signed_in_with_library(&client).await;
    let pages = ["/admin/settings", "/admin/overview"];
    let posts = [
        ("/admin/settings/signups", "enabled=false"),
        ("/admin/settings/default-quota", "size=1%20GB"),
        ("/admin/settings/max-upload", "size=1%20GB"),
    ];

    for (url, fields) in posts {
        let body = format!("csrf_token=nope&{fields}");
        assert_eq!(form(&client, url, body).await, Status::SeeOther);
    }

    // Signed out.
    let logout = format!("csrf_token={csrf}");
    form(&client, "/logout", logout).await;
    for url in pages {
        assert_ne!(page(&client, url).await.0, Status::Ok);
    }

    // Signed in, but not an admin.
    assert_eq!(register(&client, "bob").await.0, Status::Ok);
    let csrf = get_csrf_token(&client, "/login").await;
    let pw = test_password(1);
    let body = format!("username=bob&password={pw}&csrf_token={csrf}");
    assert_eq!(form(&client, "/login", body).await, Status::SeeOther);
    let body = format!("csrf_token={csrf}");
    assert_eq!(form(&client, "/setup", body).await, Status::SeeOther);
    for url in pages {
        assert_eq!(page(&client, url).await.0, Status::Forbidden, "{url}");
    }
    for (url, fields) in posts {
        let body = format!("csrf_token={csrf}&{fields}");
        assert_eq!(form(&client, url, body).await, Status::Forbidden, "{url}");
    }

    let set = settings::overrides(pool(&client)).await.unwrap();
    assert!(set.registration_enabled.is_none());
    assert!(set.default_quota_bytes.is_none());
    assert!(set.max_upload_bytes.is_none());
}

#[tokio::test]
async fn the_pages_show_the_server_without_its_secrets() {
    let tmp = tempfile::tempdir().unwrap();
    let client = page_test_client(&tmp).await;
    signed_in_with_library(&client).await;
    let secret = client
        .rocket()
        .state::<crate::config::AppConfig>()
        .unwrap()
        .secret_key
        .clone();

    // One refused sign-in for an account, one for a name that isn't one.
    for name in ["alice", "not-an-account"] {
        let r = client
            .post("/api/v1/auth/login")
            .header(ContentType::JSON)
            .body(json!({ "username": name, "password": "wrong-password" }).to_string())
            .dispatch()
            .await;
        assert_eq!(r.status(), Status::Unauthorized);
    }
    let recent = crate::services::failed_logins::recent(pool(&client), 10)
        .await
        .unwrap();
    let names: Vec<_> = recent.iter().map(|f| f.username.as_deref()).collect();
    assert_eq!(names, [None, Some("alice")]);

    let (status, overview) = page(&client, "/admin/overview").await;
    assert_eq!(status, Status::Ok, "{overview}");
    assert!(overview.contains("2 in the last day"), "{overview}");
    assert!(overview.contains(env!("CARGO_PKG_VERSION")));
    assert!(overview.contains("Background jobs"));
    assert!(!overview.contains("not-an-account"));
    assert!(!overview.contains(&secret));

    let (status, settings_page) = page(&client, "/admin/settings").await;
    assert_eq!(status, Status::Ok, "{settings_page}");
    assert!(settings_page.contains("IRONDRIVE_SESSION_EXPIRY_HOURS"));
    assert!(!settings_page.contains(&secret));
}

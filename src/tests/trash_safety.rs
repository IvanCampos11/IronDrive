//! Moving to the trash must never leave a file without a record, or a record
//! that hides a file.

use rocket::http::{ContentType, Header, Status};
use rocket::local::asynchronous::Client;
use rocket::serde::json::serde_json::{self, json, Value};

use super::page_routes::page_test_client;

async fn token(client: &Client) -> String {
    let password = "alice-login-password-123";
    let r = client
        .post("/api/v1/auth/register")
        .header(ContentType::JSON)
        .body(
            json!({ "username": "alice", "email": "alice@example.com", "password": password })
                .to_string(),
        )
        .dispatch()
        .await;
    assert_eq!(r.status(), Status::Ok);
    let r = client
        .post("/api/v1/auth/login")
        .header(ContentType::JSON)
        .body(json!({ "username": "alice", "password": password }).to_string())
        .dispatch()
        .await;
    let v: Value = serde_json::from_str(&r.into_string().await.unwrap()).unwrap();
    let token = v["token"].as_str().unwrap().to_string();
    let r = client
        .post("/api/v1/auth/setup-library")
        .header(auth(&token))
        .header(ContentType::JSON)
        .body("{}")
        .dispatch()
        .await;
    assert_eq!(r.status(), Status::Ok);
    token
}

fn auth(token: &str) -> Header<'static> {
    Header::new("Authorization", format!("Bearer {token}"))
}

#[tokio::test]
async fn a_failed_move_to_trash_keeps_the_file_and_leaves_no_record() {
    let tmp = tempfile::tempdir().unwrap();
    let client = page_test_client(&tmp).await;
    let token = token(&client).await;
    let r = client
        .post("/api/v1/library/upload?path=a.txt")
        .header(auth(&token))
        .body("keep me")
        .dispatch()
        .await;
    assert_eq!(r.status(), Status::Ok);

    // A file where the trash folder belongs makes the move fail.
    let pool = client.rocket().state::<crate::db::DbPool>().unwrap();
    let lib: String = sqlx::query_scalar("SELECT id FROM personal_libraries")
        .fetch_one(pool)
        .await
        .unwrap();
    let root = tmp.path().join("data").join("libraries").join(&lib);
    std::fs::write(root.join(".trash"), b"").unwrap();

    let r = client
        .delete("/api/v1/library/delete?path=a.txt")
        .header(auth(&token))
        .dispatch()
        .await;
    assert_eq!(r.status(), Status::InternalServerError);

    let r = client
        .get("/api/v1/library/trash")
        .header(auth(&token))
        .dispatch()
        .await;
    let v: Value = serde_json::from_str(&r.into_string().await.unwrap()).unwrap();
    assert_eq!(v.as_array().map(Vec::len), Some(0), "{v}");
    let (n,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM trash_items")
        .fetch_one(pool)
        .await
        .unwrap();
    assert_eq!(n, 0);

    let r = client
        .get("/api/v1/library/download?path=a.txt")
        .header(auth(&token))
        .dispatch()
        .await;
    assert_eq!(r.status(), Status::Ok);
    assert_eq!(r.into_string().await.unwrap(), "keep me");
}

#[tokio::test]
async fn rename_never_replaces_an_existing_file() {
    let tmp = tempfile::tempdir().unwrap();
    let client = page_test_client(&tmp).await;
    let token = token(&client).await;
    for (path, body) in [("a.txt", "first"), ("b.txt", "second")] {
        let r = client
            .post(format!("/api/v1/library/upload?path={path}"))
            .header(auth(&token))
            .body(body)
            .dispatch()
            .await;
        assert_eq!(r.status(), Status::Ok);
    }
    let r = client
        .post("/api/v1/library/rename")
        .header(auth(&token))
        .header(ContentType::JSON)
        .body(json!({ "old_path": "a.txt", "new_path": "b.txt" }).to_string())
        .dispatch()
        .await;
    assert_eq!(r.status(), Status::Conflict);
    for (path, body) in [("a.txt", "first"), ("b.txt", "second")] {
        let r = client
            .get(format!("/api/v1/library/download?path={path}"))
            .header(auth(&token))
            .dispatch()
            .await;
        assert_eq!(r.into_string().await.unwrap(), body);
    }
}

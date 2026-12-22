//! Spaces owned by a group must stay reachable when the group goes away.

use rocket::http::{ContentType, Header, Status};
use rocket::local::asynchronous::Client;
use rocket::serde::json::serde_json::{self, json, Value};

use super::page_routes::page_test_client;

pub(super) async fn call(
    client: &Client,
    method: &str,
    url: &str,
    token: &str,
    body: Option<Value>,
) -> (Status, Value) {
    let mut req = match method {
        "GET" => client.get(url.to_string()),
        "POST" => client.post(url.to_string()),
        "DELETE" => client.delete(url.to_string()),
        "PUT" => client.put(url.to_string()),
        _ => unreachable!(),
    };
    req = req.header(Header::new("Authorization", format!("Bearer {token}")));
    if let Some(b) = body {
        req = req.header(ContentType::JSON).body(b.to_string());
    }
    let r = req.dispatch().await;
    let status = r.status();
    let text = r.into_string().await.unwrap_or_default();
    (status, serde_json::from_str(&text).unwrap_or(Value::Null))
}

/// Register, sign in and set up an account on the given tier.
pub(super) async fn user(client: &Client, name: &str, tier: &str) -> String {
    let password = format!("{name}-login-password-123");
    let r = client
        .post("/api/v1/auth/register")
        .header(ContentType::JSON)
        .body(json!({ "username": name, "email": format!("{name}@example.com"), "password": password }).to_string())
        .dispatch()
        .await;
    assert_eq!(r.status(), Status::Ok, "register {name}");
    let r = client
        .post("/api/v1/auth/login")
        .header(ContentType::JSON)
        .body(json!({ "username": name, "password": password }).to_string())
        .dispatch()
        .await;
    let v: Value = serde_json::from_str(&r.into_string().await.unwrap()).unwrap();
    let token = v["token"].as_str().unwrap().to_string();
    let setup = if tier == "server" {
        json!({})
    } else {
        json!({ "tier": tier, "password_mode": "single", "password": password })
    };
    let (s, v) = call(
        client,
        "POST",
        "/api/v1/auth/setup-library",
        &token,
        Some(setup),
    )
    .await;
    assert_eq!(s, Status::Ok, "setup {name}: {v}");
    token
}

pub(super) async fn upload(
    client: &Client,
    token: &str,
    space: &str,
    path: &str,
    body: &str,
) -> Status {
    client
        .post(format!("/api/v1/spaces/{space}/files/upload?path={path}"))
        .header(Header::new("Authorization", format!("Bearer {token}")))
        .body(body)
        .dispatch()
        .await
        .status()
}

pub(super) async fn download(
    client: &Client,
    token: &str,
    space: &str,
    path: &str,
) -> (Status, String) {
    let r = client
        .get(format!("/api/v1/spaces/{space}/files/download?path={path}"))
        .header(Header::new("Authorization", format!("Bearer {token}")))
        .dispatch()
        .await;
    let s = r.status();
    (s, r.into_string().await.unwrap_or_default())
}

pub(super) async fn group_with_space(
    client: &Client,
    owner: &str,
    member: &str,
) -> (String, String) {
    let (s, g) = call(
        client,
        "POST",
        "/api/v1/groups",
        owner,
        Some(json!({ "name": "team" })),
    )
    .await;
    assert_eq!(s, Status::Ok, "{g}");
    let group = g["id"].as_str().unwrap().to_string();
    let (s, v) = call(
        client,
        "POST",
        &format!("/api/v1/groups/{group}/members"),
        owner,
        Some(json!({ "username": member, "role": "member" })),
    )
    .await;
    assert_eq!(s, Status::Ok, "{v}");
    let (s, v) = call(
        client,
        "POST",
        "/api/v1/spaces",
        owner,
        Some(json!({ "name": "Team files", "owner_type": "group", "group_id": group })),
    )
    .await;
    assert_eq!(s, Status::Ok, "{v}");
    (group, v["id"].as_str().unwrap().to_string())
}

#[tokio::test]
async fn deleting_a_group_gives_its_spaces_to_the_owner() {
    for tier in ["server", "pure_user"] {
        let tmp = tempfile::tempdir().unwrap();
        let client = page_test_client(&tmp).await;
        let alice = user(&client, "alice", tier).await;
        let bob = user(&client, "bob", "server").await;
        let (group, space) = group_with_space(&client, &alice, "bob").await;
        assert_eq!(
            upload(&client, &bob, &space, "doc.txt", "team doc").await,
            Status::Ok,
            "{tier}"
        );

        let (s, v) = call(
            &client,
            "DELETE",
            &format!("/api/v1/groups/{group}"),
            &alice,
            None,
        )
        .await;
        assert_eq!(s, Status::Ok, "{tier}: {v}");
        assert!(v["message"].as_str().unwrap().contains("now yours"), "{v}");

        let (s, v) = call(
            &client,
            "GET",
            &format!("/api/v1/spaces/{space}"),
            &alice,
            None,
        )
        .await;
        assert_eq!(s, Status::Ok, "{tier}: {v}");
        assert_eq!(v["owner_type"], "user");
        assert_eq!(
            download(&client, &alice, &space, "doc.txt").await,
            (Status::Ok, "team doc".to_string()),
            "{tier}"
        );
        // Bob only had access through the group.
        assert_eq!(
            download(&client, &bob, &space, "doc.txt").await.0,
            Status::NotFound,
            "{tier}"
        );

        // For a members-only space, Alice's envelope still holds the key.
        let pool = client.rocket().state::<crate::db::DbPool>().unwrap();
        let (sealed,): (i64,) = sqlx::query_as(
            "SELECT COUNT(*) FROM space_key_envelopes
             WHERE space_id = ? AND sealed_key IS NOT NULL",
        )
        .bind(&space)
        .fetch_one(pool)
        .await
        .unwrap();
        let expected = if tier == "server" { 0 } else { 1 };
        assert_eq!(sealed, expected, "{tier}");
    }
}

#[tokio::test]
async fn deleting_an_empty_group_still_works() {
    let tmp = tempfile::tempdir().unwrap();
    let client = page_test_client(&tmp).await;
    let alice = user(&client, "alice", "server").await;
    let (s, g) = call(
        &client,
        "POST",
        "/api/v1/groups",
        &alice,
        Some(json!({ "name": "solo" })),
    )
    .await;
    assert_eq!(s, Status::Ok, "{g}");
    let group = g["id"].as_str().unwrap();
    let (s, v) = call(
        &client,
        "DELETE",
        &format!("/api/v1/groups/{group}"),
        &alice,
        None,
    )
    .await;
    assert_eq!(s, Status::Ok, "{v}");
    assert_eq!(v["message"], "Group deleted successfully.");
    let (s, _) = call(
        &client,
        "DELETE",
        &format!("/api/v1/groups/{group}"),
        &alice,
        None,
    )
    .await;
    assert_eq!(s, Status::NotFound);
}

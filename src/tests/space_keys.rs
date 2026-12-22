//! A `members` space keeps its key only in member envelopes. These tests make
//! sure there is always a stored copy, whatever happens to its members.

use rocket::http::Status;
use rocket::local::asynchronous::Client;
use rocket::serde::json::serde_json::json;

use super::encryption::{
    call, create_space, download, grant, lock, pure, pw, space_base, unlock, upload, user,
};
use super::page_routes::page_test_client;
use crate::db::DbPool;
use crate::services::key_service;
use crate::services::unlock_state::UnlockState;

fn pool(client: &Client) -> &DbPool {
    client.rocket().state::<DbPool>().unwrap()
}

async fn user_id(client: &Client, name: &str) -> String {
    sqlx::query_scalar("SELECT id FROM users WHERE username = ?")
        .bind(name)
        .fetch_one(pool(client))
        .await
        .unwrap()
}

/// `(user_id, sealed)` for every envelope of a space.
async fn envelopes(client: &Client, space: &str) -> Vec<(String, bool)> {
    let rows: Vec<(String, i64)> = sqlx::query_as(
        "SELECT user_id, sealed_key IS NOT NULL FROM space_key_envelopes
         WHERE space_id = ? ORDER BY user_id",
    )
    .bind(space)
    .fetch_all(pool(client))
    .await
    .unwrap();
    rows.into_iter().map(|(u, s)| (u, s != 0)).collect()
}

#[tokio::test]
async fn switching_to_members_only_survives_a_restart() {
    let tmp = tempfile::tempdir().unwrap();
    let client = page_test_client(&tmp).await;
    let alice = user(&client, "alice", json!({})).await;
    let carol = user(&client, "carol", pure("carol")).await;
    let space = create_space(&client, &alice, json!({ "name": "S" })).await;
    let base = space_base(&space);
    assert_eq!(
        upload(&client, &alice, &base, "doc.txt", "data").await,
        Status::Ok
    );
    grant(&client, &alice, &space, "carol").await;

    let (s, v) = call(
        &client,
        "PUT",
        &format!("/api/v1/spaces/{space}/protection"),
        Some(&alice),
        Some(json!({ "mode": "members" })),
    )
    .await;
    assert_eq!(s, Status::Ok, "{v}");
    let stored = envelopes(&client, &space).await;
    assert_eq!(stored.len(), 2, "{stored:?}");
    assert!(stored.iter().all(|(_, sealed)| *sealed), "{stored:?}");

    // A restart forgets every key in memory; Carol's envelope brings it back.
    drop(client);
    let client = page_test_client(&tmp).await;
    assert_eq!(unlock(&client, &carol, &pw("carol")).await, Status::Ok);
    assert_eq!(download(&client, &carol, &base, "doc.txt").await.1, "data");
}

#[tokio::test]
async fn the_last_sealed_envelope_is_never_dropped() {
    let tmp = tempfile::tempdir().unwrap();
    let client = page_test_client(&tmp).await;
    let alice = user(&client, "alice", pure("alice")).await;
    let bob = user(&client, "bob", pure("bob")).await;
    let (s, g) = call(
        &client,
        "POST",
        "/api/v1/groups",
        Some(&alice),
        Some(json!({ "name": "team" })),
    )
    .await;
    assert_eq!(s, Status::Ok, "{g}");
    let group = g["id"].as_str().unwrap().to_string();
    let space = create_space(
        &client,
        &alice,
        json!({ "name": "Team", "owner_type": "group", "group_id": group }),
    )
    .await;
    let base = space_base(&space);
    assert_eq!(
        upload(&client, &alice, &base, "doc.txt", "team doc").await,
        Status::Ok
    );
    let alice_id = user_id(&client, "alice").await;
    let bob_id = user_id(&client, "bob").await;

    // Everyone loses access at once (as if the group vanished): the only
    // stored copy of the key must stay.
    sqlx::query("DELETE FROM group_members WHERE group_id = ?")
        .bind(&group)
        .execute(pool(&client))
        .await
        .unwrap();
    let unlock_state = client.rocket().state::<UnlockState>().unwrap();
    key_service::sync_space_envelopes(pool(&client), unlock_state, &space)
        .await
        .unwrap();
    assert_eq!(
        envelopes(&client, &space).await,
        vec![(alice_id.clone(), true)]
    );

    // Someone with access again: they get the key, and only then does the
    // former member's envelope go.
    sqlx::query("INSERT INTO group_members (group_id, user_id, role) VALUES (?, ?, 'owner')")
        .bind(&group)
        .bind(&bob_id)
        .execute(pool(&client))
        .await
        .unwrap();
    key_service::sync_space_envelopes(pool(&client), unlock_state, &space)
        .await
        .unwrap();
    assert_eq!(envelopes(&client, &space).await, vec![(bob_id, true)]);

    lock(&client, &alice).await;
    lock(&client, &bob).await;
    assert_eq!(unlock(&client, &bob, &pw("bob")).await, Status::Ok);
    assert_eq!(
        download(&client, &bob, &base, "doc.txt").await.1,
        "team doc"
    );
}

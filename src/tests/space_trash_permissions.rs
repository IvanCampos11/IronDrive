//! In a shared space, writers can move things to the trash, but only admins
//! can remove data for good (except items a writer trashed themselves).

use rocket::http::Status;
use rocket::local::asynchronous::Client;
use rocket::serde::json::serde_json::{json, Value};

use super::group_spaces::{call, download, upload, user};
use super::page_routes::{page_test_client, signed_in_with_library, xhr_json};

async fn space_with(client: &Client, owner: &str, writers: &[&str]) -> String {
    let (s, v) = call(
        client,
        "POST",
        "/api/v1/spaces",
        owner,
        Some(json!({ "name": "Shared" })),
    )
    .await;
    assert_eq!(s, Status::Ok, "{v}");
    let space = v["id"].as_str().unwrap().to_string();
    for name in writers {
        let (s, v) = call(
            client,
            "POST",
            &format!("/api/v1/spaces/{space}/access/user"),
            owner,
            Some(json!({ "username": name, "permission": "write" })),
        )
        .await;
        assert_eq!(s, Status::Ok, "{v}");
    }
    space
}

async fn trash(client: &Client, token: &str, space: &str, path: &str) -> String {
    let (s, v) = call(
        client,
        "DELETE",
        &format!("/api/v1/spaces/{space}/files/delete?path={path}"),
        token,
        None,
    )
    .await;
    assert_eq!(s, Status::Ok, "{v}");
    v["trash_id"].as_str().unwrap().to_string()
}

async fn trash_count(client: &Client, token: &str, space: &str) -> usize {
    let (s, v) = call(
        client,
        "GET",
        &format!("/api/v1/spaces/{space}/trash"),
        token,
        None,
    )
    .await;
    assert_eq!(s, Status::Ok, "{v}");
    v.as_array().unwrap().len()
}

#[tokio::test]
async fn writers_trash_but_only_admins_delete_for_good() {
    let tmp = tempfile::tempdir().unwrap();
    let client = page_test_client(&tmp).await;
    let alice = user(&client, "alice", "server").await;
    let bob = user(&client, "bob", "server").await;
    let carol = user(&client, "carol", "server").await;
    let space = space_with(&client, &alice, &["bob", "carol"]).await;
    for (token, name) in [(&alice, "a.txt"), (&bob, "b.txt"), (&carol, "c.txt")] {
        assert_eq!(upload(&client, token, &space, name, name).await, Status::Ok);
    }

    // Skipping the trash is admin-only; the file is untouched.
    let (s, v) = call(
        &client,
        "DELETE",
        &format!("/api/v1/spaces/{space}/files/delete?path=a.txt&permanent=true"),
        &bob,
        None,
    )
    .await;
    assert_eq!(s, Status::Forbidden, "{v}");
    assert_eq!(v["error"]["code"], "forbidden");
    assert_eq!(
        download(&client, &alice, &space, "a.txt").await,
        (Status::Ok, "a.txt".to_string())
    );

    // Moving to the trash still works for writers.
    let bobs = trash(&client, &bob, &space, "b.txt").await;
    let carols = trash(&client, &carol, &space, "c.txt").await;

    // Bob can't delete Carol's item for good, or empty the trash.
    let (s, _) = call(
        &client,
        "DELETE",
        &format!("/api/v1/spaces/{space}/trash/{carols}"),
        &bob,
        None,
    )
    .await;
    assert_eq!(s, Status::Forbidden);
    let (s, _) = call(
        &client,
        "DELETE",
        &format!("/api/v1/spaces/{space}/trash"),
        &bob,
        None,
    )
    .await;
    assert_eq!(s, Status::Forbidden);
    assert_eq!(trash_count(&client, &alice, &space).await, 2);

    // His own item he can.
    let (s, _) = call(
        &client,
        "DELETE",
        &format!("/api/v1/spaces/{space}/trash/{bobs}"),
        &bob,
        None,
    )
    .await;
    assert_eq!(s, Status::NoContent);
    assert_eq!(trash_count(&client, &alice, &space).await, 1);

    // Carol can still restore what she trashed.
    let (s, v) = call(
        &client,
        "POST",
        &format!("/api/v1/spaces/{space}/trash/{carols}/restore"),
        &carol,
        None,
    )
    .await;
    assert_eq!(s, Status::Ok, "{v}");

    // The admin can do all of it.
    let (s, _) = call(
        &client,
        "DELETE",
        &format!("/api/v1/spaces/{space}/files/delete?path=a.txt&permanent=true"),
        &alice,
        None,
    )
    .await;
    assert_eq!(s, Status::Ok);
    trash(&client, &carol, &space, "c.txt").await;
    let (s, v) = call(
        &client,
        "DELETE",
        &format!("/api/v1/spaces/{space}/trash"),
        &alice,
        None,
    )
    .await;
    assert_eq!(s, Status::Ok, "{v}");
    assert_eq!(v["deleted"], 1);
}

#[tokio::test]
async fn the_trash_page_only_offers_what_a_writer_can_do() {
    let tmp = tempfile::tempdir().unwrap();
    let client = page_test_client(&tmp).await;
    // Alice is signed in through the browser and is a writer in Bob's space.
    let csrf = signed_in_with_library(&client).await;
    let bob = user(&client, "bob", "server").await;
    let space = space_with(&client, &bob, &["alice"]).await;
    assert_eq!(
        upload(&client, &bob, &space, "bob.txt", "b").await,
        Status::Ok
    );
    let bobs = trash(&client, &bob, &space, "bob.txt").await;

    let page = client
        .get(format!("/spaces/{space}/trash"))
        .dispatch()
        .await
        .into_string()
        .await
        .unwrap();
    assert!(page.contains("bob.txt"), "{page}");
    assert!(!page.contains("data-trash=\"empty\""));
    assert!(!page.contains("data-row=\"delete\""));
    assert!(page.contains("Only space admins can delete items someone else put in the trash."));

    let (s, _) = xhr_json(
        &client,
        &csrf,
        &format!("/spaces/{space}/trash/empty"),
        Value::Null,
    )
    .await;
    assert_eq!(s, Status::Forbidden);

    let (s, v) = xhr_json(
        &client,
        &csrf,
        &format!("/spaces/{space}/trash/delete"),
        json!({ "ids": [bobs] }),
    )
    .await;
    assert_eq!(s, Status::Ok, "{v}");
    assert_eq!(v["deleted"], 0);
    assert_eq!(v["errors"][0]["code"], "forbidden");

    assert_eq!(trash_count(&client, &bob, &space).await, 1);
}

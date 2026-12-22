//! Deleted spaces stay in the trash for the retention period and can be
//! restored; only the purge (or an explicit "delete forever") removes them.

use rocket::http::{ContentType, Status};
use rocket::local::asynchronous::Client;
use rocket::serde::json::serde_json::json;

use super::group_spaces::{call, download, group_with_space, upload, user};
use super::page_routes::{alice_password, page_test_client, signed_in_with_library};
use crate::config::AppConfig;
use crate::db::DbPool;
use crate::services::deleted_spaces;
use crate::services::unlock_state::UnlockState;

async fn own_space(client: &Client, owner: &str, name: &str) -> String {
    let (s, v) = call(
        client,
        "POST",
        "/api/v1/spaces",
        owner,
        Some(json!({ "name": name })),
    )
    .await;
    assert_eq!(s, Status::Ok, "{v}");
    v["id"].as_str().unwrap().to_string()
}

async fn grant(client: &Client, owner: &str, space: &str, username: &str, perm: &str) {
    let (s, v) = call(
        client,
        "POST",
        &format!("/api/v1/spaces/{space}/access/user"),
        owner,
        Some(json!({ "username": username, "permission": perm })),
    )
    .await;
    assert_eq!(s, Status::Ok, "{v}");
}

async fn listed(client: &Client, token: &str) -> usize {
    let (s, v) = call(client, "GET", "/api/v1/spaces", token, None).await;
    assert_eq!(s, Status::Ok, "{v}");
    v["spaces"].as_array().unwrap().len()
}

async fn in_trash(client: &Client, token: &str) -> Vec<String> {
    let (s, v) = call(client, "GET", "/api/v1/trash/spaces", token, None).await;
    assert_eq!(s, Status::Ok, "{v}");
    v.as_array()
        .unwrap()
        .iter()
        .map(|s| s["id"].as_str().unwrap().to_string())
        .collect()
}

fn space_dir(client: &Client, space: &str) -> std::path::PathBuf {
    let config = client.rocket().state::<AppConfig>().unwrap();
    std::path::Path::new(&config.data_dir)
        .join("spaces")
        .join(space)
}

async fn backdate(client: &Client, space: &str, days: i64) {
    let pool = client.rocket().state::<DbPool>().unwrap();
    sqlx::query("UPDATE spaces SET deleted_at = datetime('now', ?) WHERE id = ?")
        .bind(format!("-{days} days"))
        .bind(space)
        .execute(pool)
        .await
        .unwrap();
}

async fn purge(client: &Client, retention_days: u64) -> usize {
    let rocket = client.rocket();
    deleted_spaces::purge_expired(
        rocket.state::<DbPool>().unwrap(),
        rocket.state::<AppConfig>().unwrap(),
        rocket.state::<UnlockState>().unwrap(),
        retention_days,
    )
    .await
    .unwrap()
}

#[tokio::test]
async fn a_deleted_space_is_hidden_and_restores_with_its_files() {
    for tier in ["server", "pure_user"] {
        let tmp = tempfile::tempdir().unwrap();
        let client = page_test_client(&tmp).await;
        let alice = user(&client, "alice", tier).await;
        let bob = user(&client, "bob", "server").await;
        let space = own_space(&client, &alice, "Shared").await;
        grant(&client, &alice, &space, "bob", "admin").await;
        assert_eq!(
            upload(&client, &bob, &space, "doc.txt", "kept").await,
            Status::Ok
        );

        // Bob (a granted admin) deletes it.
        let (s, v) = call(
            &client,
            "DELETE",
            &format!("/api/v1/spaces/{space}"),
            &bob,
            None,
        )
        .await;
        assert_eq!(s, Status::Ok, "{tier}: {v}");

        // Gone from lists and every space route, for everyone.
        assert_eq!(listed(&client, &alice).await, 0, "{tier}");
        assert_eq!(listed(&client, &bob).await, 0, "{tier}");
        for token in [&alice, &bob] {
            let (s, _) = call(
                &client,
                "GET",
                &format!("/api/v1/spaces/{space}"),
                token,
                None,
            )
            .await;
            assert_eq!(s, Status::NotFound, "{tier}");
            assert_eq!(
                download(&client, token, &space, "doc.txt").await.0,
                Status::NotFound,
                "{tier}"
            );
            assert_eq!(
                upload(&client, token, &space, "new.txt", "x").await,
                Status::NotFound,
                "{tier}"
            );
        }
        // Nothing removed from disk.
        assert!(
            space_dir(&client, &space).join("doc.txt").exists(),
            "{tier}"
        );

        // The owner and the person who deleted it both see it in the trash.
        assert_eq!(in_trash(&client, &alice).await, vec![space.clone()]);
        assert_eq!(in_trash(&client, &bob).await, vec![space.clone()]);

        let (s, v) = call(
            &client,
            "POST",
            &format!("/api/v1/trash/spaces/{space}/restore"),
            &alice,
            None,
        )
        .await;
        assert_eq!(s, Status::Ok, "{tier}: {v}");
        assert_eq!(v["name"], "Shared");
        assert!(in_trash(&client, &alice).await.is_empty());

        // Files and members are back.
        for token in [&alice, &bob] {
            assert_eq!(
                download(&client, token, &space, "doc.txt").await,
                (Status::Ok, "kept".to_string()),
                "{tier}"
            );
        }
        assert_eq!(listed(&client, &bob).await, 1, "{tier}");
    }
}

#[tokio::test]
async fn only_people_who_could_restore_see_a_deleted_space() {
    let tmp = tempfile::tempdir().unwrap();
    let client = page_test_client(&tmp).await;
    let alice = user(&client, "alice", "server").await;
    let bob = user(&client, "bob", "server").await;
    let space = own_space(&client, &alice, "Mine").await;
    grant(&client, &alice, &space, "bob", "write").await;

    // A writer can't delete the space.
    let (s, _) = call(
        &client,
        "DELETE",
        &format!("/api/v1/spaces/{space}"),
        &bob,
        None,
    )
    .await;
    assert_eq!(s, Status::Forbidden);

    let (s, _) = call(
        &client,
        "DELETE",
        &format!("/api/v1/spaces/{space}"),
        &alice,
        None,
    )
    .await;
    assert_eq!(s, Status::Ok);

    // Bob was a member but neither owns nor deleted it.
    assert!(in_trash(&client, &bob).await.is_empty());
    for (method, url) in [
        ("POST", format!("/api/v1/trash/spaces/{space}/restore")),
        ("DELETE", format!("/api/v1/trash/spaces/{space}")),
    ] {
        let (s, _) = call(&client, method, &url, &bob, None).await;
        assert_eq!(s, Status::NotFound, "{method} {url}");
    }
    assert!(space_dir(&client, &space).exists());

    // Deleting twice is a 404, not a second deletion.
    let (s, _) = call(
        &client,
        "DELETE",
        &format!("/api/v1/spaces/{space}"),
        &alice,
        None,
    )
    .await;
    assert_eq!(s, Status::NotFound);
}

#[tokio::test]
async fn group_spaces_need_the_group_owner_or_a_manager_to_delete() {
    let tmp = tempfile::tempdir().unwrap();
    let client = page_test_client(&tmp).await;
    let alice = user(&client, "alice", "server").await;
    let bob = user(&client, "bob", "server").await;
    let (group, space) = group_with_space(&client, &alice, "bob").await;

    // Bob is a plain group member: admin on the space, but can't delete it.
    let (s, _) = call(
        &client,
        "DELETE",
        &format!("/api/v1/spaces/{space}"),
        &bob,
        None,
    )
    .await;
    assert_eq!(s, Status::Forbidden);

    // As a manager he can, and then sees it in the trash.
    let pool = client.rocket().state::<DbPool>().unwrap();
    sqlx::query("UPDATE group_members SET role = 'manager' WHERE group_id = ? AND role = 'member'")
        .bind(&group)
        .execute(pool)
        .await
        .unwrap();
    let (s, v) = call(
        &client,
        "DELETE",
        &format!("/api/v1/spaces/{space}"),
        &bob,
        None,
    )
    .await;
    assert_eq!(s, Status::Ok, "{v}");
    assert_eq!(in_trash(&client, &bob).await, vec![space.clone()]);
    assert_eq!(in_trash(&client, &alice).await, vec![space.clone()]);
}

#[tokio::test]
async fn the_purge_waits_for_the_retention_period_and_skips_restored_spaces() {
    let tmp = tempfile::tempdir().unwrap();
    let client = page_test_client(&tmp).await;
    let alice = user(&client, "alice", "server").await;
    let old = own_space(&client, &alice, "Old").await;
    let back = own_space(&client, &alice, "Back").await;
    let fresh = own_space(&client, &alice, "Fresh").await;
    for space in [&old, &back, &fresh] {
        assert_eq!(
            upload(&client, &alice, space, "f.txt", "data").await,
            Status::Ok
        );
        let (s, _) = call(
            &client,
            "DELETE",
            &format!("/api/v1/spaces/{space}"),
            &alice,
            None,
        )
        .await;
        assert_eq!(s, Status::Ok);
    }

    // Nothing is old enough yet; 0 means "keep until deleted forever".
    assert_eq!(purge(&client, 30).await, 0);
    backdate(&client, &old, 31).await;
    backdate(&client, &back, 31).await;
    assert_eq!(purge(&client, 0).await, 0);

    // Restored after the period ran out but before the job: left alone.
    let (s, _) = call(
        &client,
        "POST",
        &format!("/api/v1/trash/spaces/{back}/restore"),
        &alice,
        None,
    )
    .await;
    assert_eq!(s, Status::Ok);

    assert_eq!(purge(&client, 30).await, 1);
    assert!(!space_dir(&client, &old).exists());
    assert!(space_dir(&client, &fresh).join("f.txt").exists());
    assert_eq!(
        download(&client, &alice, &back, "f.txt").await,
        (Status::Ok, "data".to_string())
    );
    assert_eq!(in_trash(&client, &alice).await, vec![fresh.clone()]);

    let pool = client.rocket().state::<DbPool>().unwrap();
    let (rows,): (i64,) = sqlx::query_as(
        "SELECT (SELECT COUNT(*) FROM spaces WHERE id = ?1)
              + (SELECT COUNT(*) FROM space_access WHERE space_id = ?1)
              + (SELECT COUNT(*) FROM entry_ids WHERE target_id = ?1)",
    )
    .bind(&old)
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(rows, 0);

    // Deleting forever doesn't wait.
    let (s, _) = call(
        &client,
        "DELETE",
        &format!("/api/v1/trash/spaces/{fresh}"),
        &alice,
        None,
    )
    .await;
    assert_eq!(s, Status::NoContent);
    assert!(!space_dir(&client, &fresh).exists());
    assert!(in_trash(&client, &alice).await.is_empty());
}

#[tokio::test]
async fn trash_page_lists_and_restores_a_deleted_space() {
    let tmp = tempfile::tempdir().unwrap();
    let client = page_test_client(&tmp).await;
    let csrf = signed_in_with_library(&client).await;
    let r = client
        .post("/api/v1/auth/login")
        .header(ContentType::JSON)
        .body(json!({ "username": "alice", "password": alice_password() }).to_string())
        .dispatch()
        .await;
    let v: rocket::serde::json::Value =
        rocket::serde::json::serde_json::from_str(&r.into_string().await.unwrap()).unwrap();
    let token = v["token"].as_str().unwrap().to_string();
    let space = own_space(&client, &token, "Holiday plans").await;

    let r = client
        .post(format!("/spaces/{space}/settings/delete"))
        .header(ContentType::Form)
        .body(format!("csrf_token={csrf}"))
        .dispatch()
        .await;
    assert_eq!(r.status(), Status::SeeOther);

    let page = client
        .get("/trash")
        .dispatch()
        .await
        .into_string()
        .await
        .unwrap();
    assert!(page.contains("Deleted spaces"), "{page}");
    assert!(page.contains("Holiday plans"));
    assert!(page.contains("30 days left"));

    let r = client
        .post(format!("/trash/spaces/{space}/restore"))
        .header(ContentType::Form)
        .body(format!("csrf_token={csrf}"))
        .dispatch()
        .await;
    assert_eq!(r.status(), Status::SeeOther);
    assert_eq!(
        r.headers().get_one("Location"),
        Some(format!("/spaces/{space}").as_str())
    );
    assert_eq!(listed(&client, &token).await, 1);
}

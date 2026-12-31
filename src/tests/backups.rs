//! The admin page's backup card and "Back up now".

use rocket::http::{Accept, Status};
use rocket::local::asynchronous::Client;

use super::page_routes::{page_test_client, signed_in_with_library, xhr_json};

async fn page(client: &Client) -> String {
    client
        .get("/admin")
        .header(Accept::HTML)
        .dispatch()
        .await
        .into_string()
        .await
        .unwrap_or_default()
}

#[tokio::test]
async fn admin_can_back_up_from_the_admin_page() {
    let tmp = tempfile::tempdir().unwrap();
    let client = page_test_client(&tmp).await;
    // The first account is the admin.
    let csrf = signed_in_with_library(&client).await;

    // The button reads "Backing up…" while any test's backup is running.
    let _turn = crate::backup::tests::RUN_LOCK.lock().await;
    let html = page(&client).await;
    assert!(html.contains("Back up now"));
    assert!(html.contains("No backup yet."));

    let (status, body) = xhr_json(&client, &csrf, "/admin/backup", serde_json::json!({})).await;
    assert_eq!(status, Status::Ok);
    assert_eq!(body["ok"], true, "{body}");

    let archives = crate::backup::list_archives(&tmp.path().join("db/backups"))
        .await
        .unwrap();
    assert_eq!(archives.len(), 1);

    let html = page(&client).await;
    assert!(html.contains("Last backup"));
    assert!(!html.contains("No backup yet."));
}

#[tokio::test]
async fn backup_needs_csrf() {
    let tmp = tempfile::tempdir().unwrap();
    let client = page_test_client(&tmp).await;
    let _csrf = signed_in_with_library(&client).await;
    let r = client.post("/admin/backup").dispatch().await;
    assert_ne!(r.status(), Status::Ok);
}

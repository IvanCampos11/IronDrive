//! Settings › Devices (#100).

use rocket::http::{ContentType, Status};
use rocket::local::asynchronous::Client;

use super::id_routes::call;
use super::page_routes::{alice_password, page_test_client, signed_in_with_library};
use crate::db::DbPool;

async fn settings(client: &Client) -> String {
    let r = client.get("/settings").dispatch().await;
    assert_eq!(r.status(), Status::Ok);
    r.into_string().await.unwrap()
}

async fn post_form<'c>(
    client: &'c Client,
    url: &str,
    body: String,
) -> rocket::local::asynchronous::LocalResponse<'c> {
    client
        .post(url.to_string())
        .header(ContentType::Form)
        .body(body)
        .dispatch()
        .await
}

async fn device_count(client: &Client) -> i64 {
    let pool = client.rocket().state::<DbPool>().unwrap();
    let (n,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM devices")
        .fetch_one(pool)
        .await
        .unwrap();
    n
}

#[tokio::test]
async fn devices_are_added_and_signed_out_from_settings() {
    let tmp = tempfile::tempdir().unwrap();
    let client = page_test_client(&tmp).await;
    let csrf = signed_in_with_library(&client).await;
    let pw = alice_password();

    let page = settings(&client).await;
    assert!(page.contains("id=\"devices\""), "{page}");
    assert!(page.contains("No devices yet"));

    // Wrong password, bad name or a stale form: nothing is made.
    for body in [
        format!("csrf_token={csrf}&name=Laptop&current_password=wrong"),
        format!("csrf_token={csrf}&name=%20&current_password={pw}"),
        format!("csrf_token=nope&name=Laptop&current_password={pw}"),
    ] {
        let r = post_form(&client, "/settings/devices", body).await;
        assert_eq!(r.status(), Status::SeeOther);
        assert_eq!(r.headers().get_one("Location"), Some("/settings#devices"));
    }
    assert_eq!(device_count(&client).await, 0);

    let r = post_form(
        &client,
        "/settings/devices",
        format!("csrf_token={csrf}&name=Work%20laptop&current_password={pw}"),
    )
    .await;
    assert_eq!(r.status(), Status::Ok);
    assert!(r
        .headers()
        .get_one("Cache-Control")
        .is_some_and(|v| v.contains("no-store")));
    let shown = r.into_string().await.unwrap();
    assert!(shown.contains("Work laptop"));
    let start = shown.find("idv1_").expect("token on the page");
    let token: String = shown[start..]
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
        .collect();
    assert_eq!(
        call(&client, &token, "GET", "/api/v1/library/list", None)
            .await
            .0,
        Status::Ok
    );

    let page = settings(&client).await;
    assert!(page.contains("Work laptop"), "{page}");
    assert!(!page.contains("No devices yet"));
    assert!(!page.contains(&token), "the token is only shown once");

    let pool = client.rocket().state::<DbPool>().unwrap();
    let (id,): (String,) = sqlx::query_as("SELECT id FROM devices")
        .fetch_one(pool)
        .await
        .unwrap();
    // Someone else's or a made-up ID changes nothing.
    let r = post_form(
        &client,
        "/settings/devices/not-a-device/revoke",
        format!("csrf_token={csrf}"),
    )
    .await;
    assert_eq!(r.status(), Status::SeeOther);
    assert_eq!(device_count(&client).await, 1);

    let r = post_form(
        &client,
        &format!("/settings/devices/{id}/revoke"),
        format!("csrf_token={csrf}"),
    )
    .await;
    assert_eq!(r.status(), Status::SeeOther);
    assert_eq!(device_count(&client).await, 0);
    let (s, v) = call(&client, &token, "GET", "/api/v1/library/list", None).await;
    assert_eq!(s, Status::Unauthorized);
    assert_eq!(v["error"]["code"], "token_revoked");
}

//! Password changes keep other sign-ins unless asked, and "sign out
//! everywhere else".

use rocket::http::{ContentType, Status};
use rocket::local::asynchronous::Client;
use rocket::serde::json::serde_json::{self, json, Value};

use super::id_routes::call;
use super::library_fs::{create_ready_user, test_client};
use super::page_routes::{alice_password, page_test_client, signed_in_with_library};

const FIRST: &str = "first login password 123";
const SECOND: &str = "second login password 456";
const THIRD: &str = "third login password 789";

async fn login(client: &Client, password: &str, device: Option<&str>) -> String {
    let mut body = json!({ "username": "alice", "password": password });
    if let Some(name) = device {
        body["device_name"] = json!(name);
    }
    let r = client
        .post("/api/v1/auth/login")
        .header(ContentType::JSON)
        .body(body.to_string())
        .dispatch()
        .await;
    assert_eq!(r.status(), Status::Ok);
    let v: Value = serde_json::from_str(&r.into_string().await.unwrap()).unwrap();
    v["token"].as_str().unwrap().to_string()
}

async fn works(client: &Client, token: &str) -> bool {
    let (s, _) = call(client, token, "GET", "/api/v1/library/list", None).await;
    s == Status::Ok
}

async fn revoked(client: &Client, token: &str) -> bool {
    let (s, v) = call(client, token, "GET", "/api/v1/library/list", None).await;
    s == Status::Unauthorized && v["error"]["code"] == "token_revoked"
}

async fn change(client: &Client, token: &str, from: &str, to: &str, others: Option<bool>) -> Value {
    let mut body = json!({ "current_password": from, "new_password": to });
    if let Some(flag) = others {
        body["sign_out_others"] = json!(flag);
    }
    let (s, v) = call(client, token, "POST", "/api/v1/auth/password", Some(body)).await;
    assert_eq!(s, Status::Ok, "{v}");
    v
}

#[tokio::test]
async fn password_change_keeps_sign_ins_unless_asked() {
    let tmp = tempfile::tempdir().unwrap();
    let client = test_client(&tmp).await;
    let a = create_ready_user(&client, "alice", "alice@example.com", FIRST).await;
    let b = login(&client, FIRST, None).await;
    let laptop = login(&client, FIRST, Some("Laptop")).await;

    // Default: everything stays signed in.
    let v = change(&client, &a, FIRST, SECOND, None).await;
    assert_eq!(v["message"], "Password changed.");
    assert_eq!(v["signed_out"], json!({ "sessions": 0, "devices": 0 }));
    assert!(works(&client, &b).await);
    assert!(works(&client, &laptop).await);

    // Asked: only the session making the request stays.
    let v = change(&client, &a, SECOND, THIRD, Some(true)).await;
    assert_eq!(v["signed_out"], json!({ "sessions": 1, "devices": 1 }));
    assert!(works(&client, &a).await);
    assert!(!works(&client, &b).await);
    assert!(revoked(&client, &laptop).await);

    // From a device token, that device is the one kept.
    let phone = login(&client, THIRD, Some("Phone")).await;
    let tablet = login(&client, THIRD, Some("Tablet")).await;
    let v = change(&client, &phone, THIRD, FIRST, Some(true)).await;
    assert_eq!(v["signed_out"], json!({ "sessions": 1, "devices": 1 }));
    assert!(works(&client, &phone).await);
    assert!(revoked(&client, &tablet).await);
    assert!(!works(&client, &a).await);
}

#[tokio::test]
async fn wrong_password_signs_nobody_out() {
    let tmp = tempfile::tempdir().unwrap();
    let client = test_client(&tmp).await;
    let a = create_ready_user(&client, "alice", "alice@example.com", FIRST).await;
    let laptop = login(&client, FIRST, Some("Laptop")).await;
    let body =
        json!({ "current_password": "wrong", "new_password": SECOND, "sign_out_others": true });
    let (s, _) = call(&client, &a, "POST", "/api/v1/auth/password", Some(body)).await;
    assert_ne!(s, Status::Ok);
    assert!(works(&client, &laptop).await);
}

#[tokio::test]
async fn sign_out_everywhere_else_by_api() {
    let tmp = tempfile::tempdir().unwrap();
    let client = test_client(&tmp).await;
    let a = create_ready_user(&client, "alice", "alice@example.com", FIRST).await;
    let b = login(&client, FIRST, None).await;
    let laptop = login(&client, FIRST, Some("Laptop")).await;
    let url = "/api/v1/devices/sign-out-others";

    // A device token can't sign out everything else.
    let (s, _) = call(&client, &laptop, "POST", url, None).await;
    assert_eq!(s, Status::Forbidden);
    assert!(works(&client, &b).await);

    let (s, v) = call(&client, &a, "POST", url, None).await;
    assert_eq!(s, Status::Ok, "{v}");
    assert_eq!(v, json!({ "sessions": 1, "devices": 1 }));
    assert!(works(&client, &a).await);
    assert!(!works(&client, &b).await);
    assert!(revoked(&client, &laptop).await);

    let (s, v) = call(&client, &a, "POST", url, None).await;
    assert_eq!(s, Status::Ok, "{v}");
    assert_eq!(v, json!({ "sessions": 0, "devices": 0 }));
}

async fn post_form(client: &Client, url: &str, body: String) -> Option<String> {
    let r = client
        .post(url.to_string())
        .header(ContentType::Form)
        .body(body)
        .dispatch()
        .await;
    assert_eq!(r.status(), Status::SeeOther);
    r.headers().get_one("Location").map(str::to_string)
}

async fn settings_ok(client: &Client) -> String {
    let r = client.get("/settings").dispatch().await;
    assert_eq!(r.status(), Status::Ok, "this browser stays signed in");
    r.into_string().await.unwrap()
}

#[tokio::test]
async fn settings_page_signs_out_everywhere_else() {
    let tmp = tempfile::tempdir().unwrap();
    let client = page_test_client(&tmp).await;
    let csrf = signed_in_with_library(&client).await;
    let pw = alice_password();
    let page = settings_ok(&client).await;
    assert!(page.contains("/settings/devices/sign-out-others"), "{page}");
    assert!(page.contains("name=\"sign_out_others\""), "{page}");

    let other = login(&client, &pw, None).await;
    let laptop = login(&client, &pw, Some("Laptop")).await;
    let to = post_form(
        &client,
        "/settings/devices/sign-out-others",
        format!("csrf_token={csrf}"),
    )
    .await;
    assert_eq!(to.as_deref(), Some("/settings#devices"));
    settings_ok(&client).await;
    assert!(!works(&client, &other).await);
    assert!(revoked(&client, &laptop).await);

    // A stale form does nothing.
    let laptop = login(&client, &pw, Some("Laptop")).await;
    post_form(
        &client,
        "/settings/devices/sign-out-others",
        "csrf_token=nope".into(),
    )
    .await;
    assert!(works(&client, &laptop).await);
}

#[tokio::test]
async fn password_form_option() {
    let tmp = tempfile::tempdir().unwrap();
    let client = page_test_client(&tmp).await;
    let csrf = signed_in_with_library(&client).await;
    let pw = alice_password();
    let laptop = login(&client, &pw, Some("Laptop")).await;

    // Without the box ticked, the device stays signed in.
    let new = "a new login password 2468";
    let form = format!(
        "csrf_token={csrf}&current_password={pw}&new_password={new}&new_password_confirm={new}"
    )
    .replace(' ', "+");
    post_form(&client, "/settings/password", form).await;
    assert!(works(&client, &laptop).await);

    let newer = "another login password 1357";
    let form = format!(
        "csrf_token={csrf}&current_password={new}&new_password={newer}\
         &new_password_confirm={newer}&sign_out_others=true"
    )
    .replace(' ', "+");
    post_form(&client, "/settings/password", form).await;
    assert!(revoked(&client, &laptop).await);
    settings_ok(&client).await;
    // The password did change.
    login(&client, newer, None).await;
}

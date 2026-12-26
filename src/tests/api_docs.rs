//! docs/API.md must have a `### `METHOD /path`` heading for every mounted
//! `/api/v1` route, and no heading for a route that doesn't exist.

use std::collections::BTreeSet;

const API_DOC: &str = include_str!("../../docs/API.md");

/// `METHOD /api/v1/...` for every heading in docs/API.md.
fn documented() -> BTreeSet<String> {
    API_DOC
        .lines()
        .filter_map(|l| l.strip_prefix("### `")?.strip_suffix('`'))
        .filter(|h| {
            h.split_once(' ')
                .is_some_and(|(_, p)| p.starts_with("/api/v1"))
        })
        .map(str::to_string)
        .collect()
}

/// `METHOD /api/v1/...` for every mounted route, as written in the code.
fn mounted() -> BTreeSet<String> {
    crate::routes::all_routes()
        .iter()
        .filter(|r| r.uri.as_str().starts_with("/api/v1"))
        .map(|r| format!("{} {}", r.method, r.uri.as_str()))
        .collect()
}

#[test]
fn api_doc_lists_every_route() {
    let documented = documented();
    let missing: Vec<_> = mounted().difference(&documented).cloned().collect();
    assert!(
        missing.is_empty(),
        "Routes missing from docs/API.md (add a `### `METHOD /path`` heading):\n{}",
        missing.join("\n")
    );
}

#[test]
fn api_doc_has_no_stale_routes() {
    let mounted = mounted();
    assert!(mounted.len() > 50, "found only {} routes", mounted.len());
    let stale: Vec<_> = documented().difference(&mounted).cloned().collect();
    assert!(
        stale.is_empty(),
        "docs/API.md documents routes that don't exist:\n{}",
        stale.join("\n")
    );
}

#[test]
fn api_doc_lists_every_error_code() {
    for code in [
        "invalid_request",
        "validation",
        "unauthorized",
        "bad_passphrase",
        "precondition_failed",
        "forbidden",
        "registration_closed",
        "not_found",
        "conflict",
        "payload_too_large",
        "recovery_not_available",
        "locked",
        "rate_limited",
        "internal",
        "quota_exceeded",
        "client_error",
        "cursor_expired",
        "token_revoked",
        "e2ee_client_required",
        "e2ee_not_set_up",
        "last_slot",
        "recovery_path_required",
        "device_required",
        "bad_signature",
        "clock_skew",
        "bad_commitment",
    ] {
        assert!(
            API_DOC.contains(&format!("`{code}`")),
            "error code {code} missing from docs/API.md"
        );
    }
}

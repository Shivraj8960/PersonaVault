use super::*;

const PASSWORD: &str = "Synthetic sharing account password!";
const PRIVATE_MARKER: &str = "SYNTHETIC_SHARE_PRIVATE_MARKER";

async fn create_account(app: &TestApplication, username: &str) -> String {
    let registration = app
        .send(api_request(
            Method::POST,
            "/api/register",
            &json!({"username":username,"password":PASSWORD}).to_string(),
        ))
        .await;
    assert_eq!(registration.status(), StatusCode::CREATED);

    let login = app
        .send(api_request(
            Method::POST,
            "/api/login",
            &json!({"username":username,"password":PASSWORD}).to_string(),
        ))
        .await;
    assert_eq!(login.status(), StatusCode::OK);
    login.headers()[header::SET_COOKIE]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned()
}

async fn unlock(app: &TestApplication, cookie: &str) {
    let response = app
        .send(authenticated_api_request(
            Method::POST,
            "/api/vault/unlock",
            &json!({"password":PASSWORD}).to_string(),
            cookie,
        ))
        .await;
    assert_eq!(response.status(), StatusCode::OK);
}

async fn create_profile(app: &TestApplication, cookie: &str) -> String {
    let response = app
        .send(authenticated_api_request(
            Method::POST,
            "/api/profiles",
            &json!({
                "profile": {
                    "basic": {"full_name":"Synthetic Share Owner"},
                    "contact": {
                        "email_addresses":["synthetic-owner@example.test"],
                        "current_city":"Synthetic City"
                    },
                    "personal":{"notes":PRIVATE_MARKER}
                }
            })
            .to_string(),
            cookie,
        ))
        .await;
    assert_eq!(response.status(), StatusCode::CREATED);
    response_json(response).await["profile"]["profile_id"]
        .as_str()
        .unwrap()
        .to_owned()
}

fn share_request(path: &str, body: &str, cookie: &str) -> Request<Body> {
    authenticated_api_request(Method::POST, path, body, cookie)
}

#[tokio::test]
async fn sharing_is_previewed_selected_read_only_and_revocable() {
    let app = TestApplication::new(64 * 1024).await;
    let owner = create_account(&app, "synthetic-owner").await;
    let recipient = create_account(&app, "synthetic-recipient").await;
    let outsider = create_account(&app, "synthetic-outsider").await;
    unlock(&app, &owner).await;
    let profile_id = create_profile(&app, &owner).await;

    let selected = json!({"basic":true});
    let preview = app
        .send(share_request(
            &format!("/api/profiles/{profile_id}/shares/preview"),
            &json!({
                "recipient_username":"synthetic-recipient",
                "selection":selected
            })
            .to_string(),
            &owner,
        ))
        .await;
    assert_eq!(preview.status(), StatusCode::OK);
    let preview_body = response_json(preview).await;
    assert_eq!(
        preview_body["preview"]["fields"]["basic"]["full_name"],
        "Synthetic Share Owner"
    );
    assert!(preview_body["preview"]["fields"].get("contact").is_none());
    assert!(
        preview_body["preview"]["fields"]
            .get("personal_notes")
            .is_none()
    );

    let created = app
        .send(share_request(
            &format!("/api/profiles/{profile_id}/shares"),
            &json!({"recipient_username":"synthetic-recipient","selection":selected}).to_string(),
            &owner,
        ))
        .await;
    assert_eq!(created.status(), StatusCode::CREATED);
    let created_body = response_json(created).await;
    let share_id = created_body["share_id"].as_str().unwrap();
    let wrapped_rows: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM profile_share_grants
         WHERE share_id = ? AND length(wrapped_share_key) = 85
           AND payload_ciphertext IS NOT NULL",
    )
    .bind(share_id)
    .fetch_one(&app.pool)
    .await
    .unwrap();
    assert_eq!(wrapped_rows, 1);

    let incoming = app
        .send(authenticated_api_request(
            Method::GET,
            "/api/shares/incoming",
            "",
            &recipient,
        ))
        .await;
    assert_eq!(incoming.status(), StatusCode::OK);
    let incoming_body = response_json(incoming).await;
    let metadata = incoming_body.to_string();
    assert!(metadata.contains("synthetic-owner"));
    assert!(metadata.contains("pending"));
    assert!(!metadata.contains(PRIVATE_MARKER));
    assert!(!metadata.contains("payload_ciphertext"));

    let pending_read = app
        .send(authenticated_api_request(
            Method::GET,
            &format!("/api/shares/{share_id}/snapshot"),
            "",
            &recipient,
        ))
        .await;
    assert_eq!(pending_read.status(), StatusCode::NOT_FOUND);

    let other_accept = app
        .send(share_request(
            &format!("/api/shares/{share_id}/accept"),
            "{}",
            &outsider,
        ))
        .await;
    assert_eq!(other_accept.status(), StatusCode::NOT_FOUND);
    let accepted = app
        .send(share_request(
            &format!("/api/shares/{share_id}/accept"),
            "{}",
            &recipient,
        ))
        .await;
    assert_eq!(accepted.status(), StatusCode::OK);

    let locked_read = app
        .send(authenticated_api_request(
            Method::GET,
            &format!("/api/shares/{share_id}/snapshot"),
            "",
            &recipient,
        ))
        .await;
    assert_eq!(locked_read.status(), StatusCode::LOCKED);
    unlock(&app, &recipient).await;
    let shared = app
        .send(authenticated_api_request(
            Method::GET,
            &format!("/api/shares/{share_id}/snapshot"),
            "",
            &recipient,
        ))
        .await;
    assert_eq!(shared.status(), StatusCode::OK);
    assert_eq!(shared.headers()[header::CACHE_CONTROL], "no-store");
    let shared_body = response_json(shared).await;
    assert_eq!(
        shared_body["snapshot"]["fields"]["basic"]["full_name"],
        "Synthetic Share Owner"
    );
    assert!(shared_body["snapshot"]["fields"].get("contact").is_none());
    assert!(
        shared_body["snapshot"]["fields"]
            .get("personal_notes")
            .is_none()
    );

    let owner_snapshot_read = app
        .send(authenticated_api_request(
            Method::GET,
            &format!("/api/shares/{share_id}/snapshot"),
            "",
            &owner,
        ))
        .await;
    assert_eq!(owner_snapshot_read.status(), StatusCode::NOT_FOUND);
    let recipient_cannot_revoke = app
        .send(share_request(
            &format!("/api/shares/{share_id}/revoke"),
            "{}",
            &recipient,
        ))
        .await;
    assert_eq!(recipient_cannot_revoke.status(), StatusCode::NOT_FOUND);
    let revoked = app
        .send(share_request(
            &format!("/api/shares/{share_id}/revoke"),
            "{}",
            &owner,
        ))
        .await;
    assert_eq!(revoked.status(), StatusCode::OK);

    let inaccessible = app
        .send(authenticated_api_request(
            Method::GET,
            &format!("/api/shares/{share_id}/snapshot"),
            "",
            &recipient,
        ))
        .await;
    assert_eq!(inaccessible.status(), StatusCode::NOT_FOUND);
    let cleared: (Option<Vec<u8>>, Option<Vec<u8>>) = sqlx::query_as(
        "SELECT wrapped_share_key, payload_ciphertext
         FROM profile_share_grants WHERE share_id = ?",
    )
    .bind(share_id)
    .fetch_one(&app.pool)
    .await
    .unwrap();
    assert!(cleared.0.is_none());
    assert!(cleared.1.is_none());

    app.cleanup().await;
}

#[tokio::test]
async fn sharing_refresh_keeps_original_selection_and_recipient_removal_clears_payload() {
    let app = TestApplication::new(64 * 1024).await;
    let owner = create_account(&app, "refresh-owner").await;
    let recipient = create_account(&app, "refresh-recipient").await;
    unlock(&app, &owner).await;
    let profile_id = create_profile(&app, &owner).await;
    let created = app
        .send(share_request(
            &format!("/api/profiles/{profile_id}/shares"),
            &json!({
                "recipient_username":"refresh-recipient",
                "selection":{"basic":true}
            })
            .to_string(),
            &owner,
        ))
        .await;
    assert_eq!(created.status(), StatusCode::CREATED);
    let created_body = response_json(created).await;
    let share_id = created_body["share_id"].as_str().unwrap();
    let original_revision = created_body["snapshot_revision"].as_str().unwrap();

    let source = app
        .send(authenticated_api_request(
            Method::GET,
            &format!("/api/profiles/{profile_id}"),
            "",
            &owner,
        ))
        .await;
    assert_eq!(source.status(), StatusCode::OK);
    let source_body = response_json(source).await;
    let mut profile = json!({
        "basic":source_body["profile"]["basic"].clone(),
        "contact":source_body["profile"]["contact"].clone(),
        "professional":source_body["profile"]["professional"].clone(),
        "social":source_body["profile"]["social"].clone(),
        "personal":source_body["profile"]["personal"].clone()
    });
    profile["basic"]["full_name"] = json!("Updated Synthetic Owner");
    let update = app
        .send(authenticated_api_request(
            Method::PUT,
            &format!("/api/profiles/{profile_id}"),
            &json!({
                "expected_revision":source_body["profile"]["revision"],
                "profile":profile
            })
            .to_string(),
            &owner,
        ))
        .await;
    assert_eq!(update.status(), StatusCode::OK);

    let refresh = app
        .send(share_request(
            &format!("/api/shares/{share_id}/refresh"),
            &json!({"expected_snapshot_revision":original_revision}).to_string(),
            &owner,
        ))
        .await;
    assert_eq!(refresh.status(), StatusCode::OK);
    let refreshed_body = response_json(refresh).await;
    assert_ne!(refreshed_body["snapshot_revision"], original_revision);
    let selected_fields: i64 =
        sqlx::query_scalar("SELECT selected_fields FROM profile_share_grants WHERE share_id = ?")
            .bind(share_id)
            .fetch_one(&app.pool)
            .await
            .unwrap();
    assert_eq!(selected_fields, 1, "refresh must retain basic-only consent");

    let accepted = app
        .send(share_request(
            &format!("/api/shares/{share_id}/accept"),
            "{}",
            &recipient,
        ))
        .await;
    assert_eq!(accepted.status(), StatusCode::OK);
    unlock(&app, &recipient).await;
    let shared = app
        .send(authenticated_api_request(
            Method::GET,
            &format!("/api/shares/{share_id}/snapshot"),
            "",
            &recipient,
        ))
        .await;
    assert_eq!(shared.status(), StatusCode::OK);
    let snapshot = response_json(shared).await;
    assert_eq!(
        snapshot["snapshot"]["fields"]["basic"]["full_name"],
        "Updated Synthetic Owner"
    );
    assert!(snapshot["snapshot"]["fields"].get("contact").is_none());
    assert!(
        snapshot["snapshot"]["fields"]
            .get("personal_notes")
            .is_none()
    );

    let removed = app
        .send(share_request(
            &format!("/api/shares/{share_id}/remove"),
            "{}",
            &recipient,
        ))
        .await;
    assert_eq!(removed.status(), StatusCode::OK);
    let hidden: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM profile_share_grants
         WHERE share_id = ? AND recipient_removed_at IS NOT NULL
           AND wrapped_share_key IS NULL AND payload_ciphertext IS NULL",
    )
    .bind(share_id)
    .fetch_one(&app.pool)
    .await
    .unwrap();
    assert_eq!(hidden, 1);
    let read_after_remove = app
        .send(authenticated_api_request(
            Method::GET,
            &format!("/api/shares/{share_id}/snapshot"),
            "",
            &recipient,
        ))
        .await;
    assert_eq!(read_after_remove.status(), StatusCode::NOT_FOUND);

    app.cleanup().await;
}

#[tokio::test]
async fn sharing_rejects_empty_selection_bad_recipients_and_requires_csrf() {
    let app = TestApplication::new(64 * 1024).await;
    let owner = create_account(&app, "validation-owner").await;
    let recipient = create_account(&app, "validation-recipient").await;
    unlock(&app, &owner).await;
    let profile_id = create_profile(&app, &owner).await;
    let empty_selection = app
        .send(share_request(
            &format!("/api/profiles/{profile_id}/shares/preview"),
            &json!({"recipient_username":"validation-recipient","selection":{}}).to_string(),
            &owner,
        ))
        .await;
    assert_eq!(empty_selection.status(), StatusCode::BAD_REQUEST);

    for username in ["missing-user", "validation-owner"] {
        let response = app
            .send(share_request(
                &format!("/api/profiles/{profile_id}/shares/preview"),
                &json!({"recipient_username":username,"selection":{"basic":true}}).to_string(),
                &owner,
            ))
            .await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        let error = response_json(response).await;
        assert_eq!(error["error"]["code"], "recipient_unavailable");
    }

    let no_csrf = app
        .send_without_csrf(share_request(
            &format!("/api/profiles/{profile_id}/shares"),
            &json!({"recipient_username":"validation-recipient","selection":{"basic":true}})
                .to_string(),
            &owner,
        ))
        .await;
    assert_eq!(no_csrf.status(), StatusCode::FORBIDDEN);
    assert!(
        app.send(authenticated_api_request(
            Method::GET,
            "/api/shares/incoming",
            "",
            &recipient,
        ))
        .await
        .headers()
        .contains_key(header::CACHE_CONTROL)
    );

    app.cleanup().await;
}

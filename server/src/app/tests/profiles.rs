use super::*;
use crate::security::session::token_digest;
use axum::http::{HeaderMap, HeaderValue};
use base64::{Engine, engine::general_purpose::STANDARD};
use image::{DynamicImage, ImageBuffer, ImageFormat, Rgb};
use std::io::Cursor;

const PASSWORD: &str = "Synthetic profile account password";

async fn create_account(app: &TestApplication, name: &str) -> (String, String) {
    let response = app
        .send(api_request(
            Method::POST,
            "/api/register",
            &json!({"username":name,"password":PASSWORD}).to_string(),
        ))
        .await;
    assert_eq!(response.status(), StatusCode::CREATED);
    let account_id = response_json(response).await["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let login = app
        .send(api_request(
            Method::POST,
            "/api/login",
            &json!({"username":name,"password":PASSWORD}).to_string(),
        ))
        .await;
    assert_eq!(login.status(), StatusCode::OK);
    let cookie = login.headers()[header::SET_COOKIE]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    (account_id, cookie)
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

fn profile(name: &str, marker: &str) -> Value {
    json!({
        "basic": {
            "full_name": name,
            "preferred_name": "Sunny",
            "date_of_birth": "1990-02-28",
            "birthplace": "Wellington",
            "pronouns": "they/them",
            "nationality": "New Zealand"
        },
        "contact": {
            "phone_numbers": ["+64 21 555 0101"],
            "email_addresses": ["synthetic@example.test"],
            "current_city": "Auckland",
            "address": "123 Fictional Road",
            "country": "New Zealand",
            "personal_website": "https://example.test/person"
        },
        "professional": {
            "occupation": "Synthetic designer",
            "organization": "Example Studio",
            "job_title": "Illustrator",
            "educational_institution": "Fictional University",
            "education": "Synthetic design degree",
            "skills": ["Drawing", "Typography"],
            "professional_interests": ["Accessible design"]
        },
        "social": {
            "linkedin": "https://www.linkedin.com/in/synthetic-person",
            "github": "https://github.com/synthetic-person",
            "other": [{"label": "Portfolio", "url": "https://example.test/portfolio"}]
        },
        "personal": {
            "relationship_category": "Friend",
            "interests": ["Gardening"],
            "hobbies": ["Sewing"],
            "important_dates": [{"label": "Met", "date": "2020-05-12"}],
            "tags": ["synthetic", "fictional"],
            "favorite": true,
            "notes": marker
        }
    })
}

async fn post_profile(app: &TestApplication, cookie: &str, value: Value) -> Response {
    app.send(authenticated_api_request(
        Method::POST,
        "/api/profiles",
        &value.to_string(),
        cookie,
    ))
    .await
}

fn synthetic_png() -> Vec<u8> {
    let image = DynamicImage::ImageRgb8(ImageBuffer::from_pixel(16, 16, Rgb([80, 120, 160])));
    let mut output = Cursor::new(Vec::new());
    image.write_to(&mut output, ImageFormat::Png).unwrap();
    output.into_inner()
}

fn assert_marker_absent(path: &std::path::Path, marker: &[u8]) {
    if !path.exists() {
        return;
    }
    let bytes = fs::read(path).unwrap();
    assert!(
        !bytes.windows(marker.len()).any(|window| window == marker),
        "profile plaintext marker must not be persisted"
    );
}

#[tokio::test]
async fn owner_can_create_list_read_update_and_delete_encrypted_profiles() {
    let app = TestApplication::new(256 * 1024).await;
    let (owner_id, cookie) = create_account(&app, "profile-owner").await;
    let (_, other_cookie) = create_account(&app, "profile-other").await;
    unlock(&app, &cookie).await;
    unlock(&app, &other_cookie).await;

    let empty = app
        .send(authenticated_api_request(
            Method::GET,
            "/api/profiles",
            "",
            &cookie,
        ))
        .await;
    assert_eq!(empty.status(), StatusCode::OK);
    assert_eq!(empty.headers()[CACHE_CONTROL], "no-store");
    assert!(
        response_json(empty).await["items"]
            .as_array()
            .unwrap()
            .is_empty()
    );

    let marker = "PrivateSyntheticMarker-7a831b1f";
    let created = post_profile(
        &app,
        &cookie,
        json!({"profile":profile("Zoë Fictional", marker)}),
    )
    .await;
    assert_eq!(created.status(), StatusCode::CREATED);
    assert_eq!(created.headers()[CACHE_CONTROL], "no-store");
    let created_json = response_json(created).await;
    let profile_id = created_json["profile"]["profile_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let revision = created_json["profile"]["revision"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(created_json["profile"]["owner_account_id"], owner_id);
    assert_eq!(created_json["profile"]["schema_version"], 1);
    assert_eq!(created_json["profile"]["crypto_version"], 1);
    assert_eq!(
        created_json["profile"]["basic"]["full_name"],
        "Zoë Fictional"
    );
    assert_eq!(created_json["profile"]["personal"]["notes"], marker);
    assert!(uuid::Uuid::parse_str(&profile_id).is_ok());
    assert_ne!(revision, uuid::Uuid::nil().to_string());

    let row: (Vec<u8>, Vec<u8>, i64) =
        sqlx::query_as("SELECT ciphertext, nonce, crypto_version FROM profiles WHERE id = ?")
            .bind(&profile_id)
            .fetch_one(&app.pool)
            .await
            .unwrap();
    assert_eq!(
        row.0.len(),
        serde_json::to_vec(&created_json["profile"]).unwrap().len() + 16
    );
    assert_eq!(row.1.len(), 12);
    assert_eq!(row.2, 1);
    assert!(
        !row.0
            .windows(marker.len())
            .any(|window| window == marker.as_bytes())
    );
    let mut wal = app.database_path.as_os_str().to_owned();
    wal.push("-wal");
    assert_marker_absent(&app.database_path, marker.as_bytes());
    assert_marker_absent(std::path::Path::new(&wal), marker.as_bytes());

    let other_list = app
        .send(authenticated_api_request(
            Method::GET,
            "/api/profiles",
            "",
            &other_cookie,
        ))
        .await;
    assert!(
        response_json(other_list).await["items"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    let cross_account = app
        .send(authenticated_api_request(
            Method::GET,
            &format!("/api/profiles/{profile_id}"),
            "",
            &other_cookie,
        ))
        .await;
    assert_eq!(cross_account.status(), StatusCode::NOT_FOUND);

    let detail = app
        .send(authenticated_api_request(
            Method::GET,
            &format!("/api/profiles/{profile_id}"),
            "",
            &cookie,
        ))
        .await;
    assert_eq!(detail.status(), StatusCode::OK);
    assert_eq!(
        response_json(detail).await["profile"]["basic"]["full_name"],
        "Zoë Fictional"
    );

    let mut second = profile("Second Fictional", "SecondSyntheticMarker");
    second["personal"]["favorite"] = json!(false);
    let second_response = post_profile(&app, &cookie, json!({"profile":second})).await;
    assert_eq!(second_response.status(), StatusCode::CREATED);
    let page_one = response_json(
        app.send(authenticated_api_request(
            Method::GET,
            "/api/profiles?page=1&page_size=1",
            "",
            &cookie,
        ))
        .await,
    )
    .await;
    assert_eq!(page_one["items"].as_array().unwrap().len(), 1);
    assert_eq!(page_one["has_more"], true);
    let page_two = response_json(
        app.send(authenticated_api_request(
            Method::GET,
            "/api/profiles?page=2&page_size=1",
            "",
            &cookie,
        ))
        .await,
    )
    .await;
    assert_eq!(page_two["items"].as_array().unwrap().len(), 1);
    assert_eq!(page_two["has_more"], false);
    assert_eq!(
        app.send(authenticated_api_request(
            Method::GET,
            "/api/profiles?page=0&page_size=1",
            "",
            &cookie,
        ))
        .await
        .status(),
        StatusCode::BAD_REQUEST
    );

    let mut updated_fields = profile("Zoë Fictional Updated", "UpdatedSyntheticMarker");
    updated_fields["basic"]["preferred_name"] = json!("Z");
    let updated = app
        .send(authenticated_api_request(
            Method::PUT,
            &format!("/api/profiles/{profile_id}"),
            &json!({"expected_revision":revision,"profile":updated_fields}).to_string(),
            &cookie,
        ))
        .await;
    assert_eq!(updated.status(), StatusCode::OK);
    let updated_json = response_json(updated).await;
    let new_revision = updated_json["profile"]["revision"].as_str().unwrap();
    assert_ne!(new_revision, revision);
    assert_eq!(
        updated_json["profile"]["basic"]["full_name"],
        "Zoë Fictional Updated"
    );
    assert_marker_absent(&app.database_path, b"UpdatedSyntheticMarker");
    assert_marker_absent(std::path::Path::new(&wal), b"UpdatedSyntheticMarker");

    let stale = app
        .send(authenticated_api_request(
            Method::PUT,
            &format!("/api/profiles/{profile_id}"),
            &json!({"expected_revision":revision,"profile":profile("Lost Update", "stale")})
                .to_string(),
            &cookie,
        ))
        .await;
    assert_eq!(stale.status(), StatusCode::CONFLICT);

    let deleted = app
        .send(authenticated_api_request(
            Method::DELETE,
            &format!("/api/profiles/{profile_id}"),
            &json!({"expected_revision":new_revision}).to_string(),
            &cookie,
        ))
        .await;
    assert_eq!(deleted.status(), StatusCode::OK);
    assert_eq!(
        app.send(authenticated_api_request(
            Method::GET,
            &format!("/api/profiles/{profile_id}"),
            "",
            &cookie
        ))
        .await
        .status(),
        StatusCode::NOT_FOUND
    );
    assert!(
        app.vault_keys
            .key_for_session(
                &token_digest(cookie.strip_prefix("persona_session=").unwrap()),
                &owner_id
            )
            .is_ok()
    );
    app.cleanup().await;
}

#[tokio::test]
async fn locked_revoked_and_csrfless_sessions_cannot_access_profiles() {
    let app = TestApplication::new(256 * 1024).await;
    let (_, cookie) = create_account(&app, "profile-locked").await;
    let locked = app
        .send(authenticated_api_request(
            Method::GET,
            "/api/profiles",
            "",
            &cookie,
        ))
        .await;
    assert_eq!(locked.status(), StatusCode::LOCKED);

    let invalid_while_locked = app
        .send(authenticated_api_request(
            Method::POST,
            "/api/profiles",
            &json!({"profile":{"basic":{"full_name":""}}}).to_string(),
            &cookie,
        ))
        .await;
    assert_eq!(invalid_while_locked.status(), StatusCode::LOCKED);

    let no_csrf = app
        .send_without_csrf(authenticated_api_request(
            Method::POST,
            "/api/profiles",
            &json!({"profile":profile("No CSRF", "no-csrf")}).to_string(),
            &cookie,
        ))
        .await;
    assert_eq!(no_csrf.status(), StatusCode::FORBIDDEN);

    unlock(&app, &cookie).await;
    let logout = app
        .send(authenticated_api_request(
            Method::POST,
            "/api/logout",
            "{}",
            &cookie,
        ))
        .await;
    assert_eq!(logout.status(), StatusCode::NO_CONTENT);
    assert_eq!(
        app.send(authenticated_api_request(
            Method::GET,
            "/api/profiles",
            "",
            &cookie
        ))
        .await
        .status(),
        StatusCode::UNAUTHORIZED
    );
    app.cleanup().await;
}

#[tokio::test]
async fn concurrent_updates_use_ciphertext_compare_and_swap() {
    let app = TestApplication::new(256 * 1024).await;
    let (_, cookie) = create_account(&app, "profile-race").await;
    unlock(&app, &cookie).await;
    let response = post_profile(
        &app,
        &cookie,
        json!({"profile":profile("Race Original", "RaceOriginalMarker")}),
    )
    .await;
    let body = response_json(response).await;
    let profile_id = body["profile"]["profile_id"].as_str().unwrap().to_owned();
    let revision = body["profile"]["revision"].as_str().unwrap().to_owned();
    let first = authenticated_api_request(
        Method::PUT,
        &format!("/api/profiles/{profile_id}"),
        &json!({"expected_revision":revision,"profile":profile("Race One", "RaceOne")}).to_string(),
        &cookie,
    );
    let second = authenticated_api_request(
        Method::PUT,
        &format!("/api/profiles/{profile_id}"),
        &json!({"expected_revision":revision,"profile":profile("Race Two", "RaceTwo")}).to_string(),
        &cookie,
    );
    let (first, second) = tokio::join!(app.send(first), app.send(second));
    let statuses = [first.status(), second.status()];
    assert_eq!(
        statuses
            .iter()
            .filter(|status| **status == StatusCode::OK)
            .count(),
        1
    );
    assert_eq!(
        statuses
            .iter()
            .filter(|status| **status == StatusCode::CONFLICT)
            .count(),
        1
    );
    app.cleanup().await;
}

#[tokio::test]
async fn ciphertext_tampering_and_cross_profile_substitution_fail_closed() {
    let app = TestApplication::new(256 * 1024).await;
    let (_, cookie) = create_account(&app, "profile-integrity").await;
    unlock(&app, &cookie).await;
    let first = response_json(
        post_profile(
            &app,
            &cookie,
            json!({"profile":profile("Cipher One", "CipherOneMarker")}),
        )
        .await,
    )
    .await;
    let second = response_json(
        post_profile(
            &app,
            &cookie,
            json!({"profile":profile("Cipher Two", "CipherTwoMarker")}),
        )
        .await,
    )
    .await;
    let first_id = first["profile"]["profile_id"].as_str().unwrap();
    let second_id = second["profile"]["profile_id"].as_str().unwrap();
    sqlx::query(
        "UPDATE profiles SET ciphertext = (SELECT ciphertext FROM profiles WHERE id = ?),
             nonce = (SELECT nonce FROM profiles WHERE id = ?)
         WHERE id = ?",
    )
    .bind(first_id)
    .bind(first_id)
    .bind(second_id)
    .execute(&app.pool)
    .await
    .unwrap();
    let substituted = app
        .send(authenticated_api_request(
            Method::GET,
            &format!("/api/profiles/{second_id}"),
            "",
            &cookie,
        ))
        .await;
    assert_eq!(substituted.status(), StatusCode::CONFLICT);

    sqlx::query(
        "UPDATE profiles SET ciphertext = (SELECT ciphertext FROM profiles WHERE id = ?),
             nonce = (SELECT nonce FROM profiles WHERE id = ?)
         WHERE id = ?",
    )
    .bind(first_id)
    .bind(first_id)
    .bind(first_id)
    .execute(&app.pool)
    .await
    .unwrap();
    sqlx::query("UPDATE profiles SET ciphertext = zeroblob(32) WHERE id = ?")
        .bind(first_id)
        .execute(&app.pool)
        .await
        .unwrap();
    let tampered = app
        .send(authenticated_api_request(
            Method::GET,
            &format!("/api/profiles/{first_id}"),
            "",
            &cookie,
        ))
        .await;
    assert_eq!(tampered.status(), StatusCode::CONFLICT);
    app.cleanup().await;
}

#[tokio::test]
async fn profile_validation_rejects_unsafe_urls_invalid_dates_and_oversized_payloads() {
    let app = TestApplication::new(256 * 1024).await;
    let (_, cookie) = create_account(&app, "profile-validation").await;
    unlock(&app, &cookie).await;
    let mut invalid_url = profile("Safe Name", "safe");
    invalid_url["social"]["linkedin"] = json!("javascript:alert(1)");
    assert_eq!(
        post_profile(&app, &cookie, json!({"profile":invalid_url}))
            .await
            .status(),
        StatusCode::BAD_REQUEST
    );
    let mut invalid_date = profile("Safe Name", "safe");
    invalid_date["basic"]["date_of_birth"] = json!("2023-02-29");
    assert_eq!(
        post_profile(&app, &cookie, json!({"profile":invalid_date}))
            .await
            .status(),
        StatusCode::BAD_REQUEST
    );
    let mut oversized = profile("Safe Name", "safe");
    oversized["personal"]["notes"] = json!("x".repeat(17 * 1024));
    assert_eq!(
        post_profile(&app, &cookie, json!({"profile":oversized}))
            .await
            .status(),
        StatusCode::PAYLOAD_TOO_LARGE
    );
    assert_eq!(
        app.send(authenticated_api_request(
            Method::GET,
            "/api/profiles/not-a-uuid",
            "",
            &cookie,
        ))
        .await
        .status(),
        StatusCode::BAD_REQUEST
    );
    let mut too_many_socials = profile("Safe Name", "safe");
    too_many_socials["social"] = json!({
        "linkedin": "https://example.test/linkedin",
        "github": "https://example.test/github",
        "instagram": "https://example.test/instagram",
        "facebook": "https://example.test/facebook",
        "other": [
            {"label":"One","url":"https://example.test/1"},
            {"label":"Two","url":"https://example.test/2"},
            {"label":"Three","url":"https://example.test/3"},
            {"label":"Four","url":"https://example.test/4"},
            {"label":"Five","url":"https://example.test/5"},
            {"label":"Six","url":"https://example.test/6"},
            {"label":"Seven","url":"https://example.test/7"}
        ]
    });
    assert_eq!(
        post_profile(&app, &cookie, json!({"profile":too_many_socials}))
            .await
            .status(),
        StatusCode::BAD_REQUEST
    );
    app.cleanup().await;
}

#[tokio::test]
async fn photographs_are_validated_normalized_encrypted_and_owner_scoped() {
    let app = TestApplication::new(256 * 1024).await;
    let (_, owner_cookie) = create_account(&app, "profile-photo-owner").await;
    let (_, other_cookie) = create_account(&app, "profile-photo-other").await;
    unlock(&app, &owner_cookie).await;
    unlock(&app, &other_cookie).await;

    let mut with_photo = profile("Synthetic Photo Person", "NoPhotoPlaintext");
    with_photo["basic"]["photo"] = json!({
        "data_base64": STANDARD.encode(synthetic_png())
    });
    let response = post_profile(&app, &owner_cookie, json!({"profile":with_photo})).await;
    assert_eq!(response.status(), StatusCode::CREATED);
    let result = response_json(response).await;
    let id = result["profile"]["profile_id"].as_str().unwrap();
    let stored_photo = &result["profile"]["basic"]["photo"];
    assert_eq!(stored_photo["mime_type"], "image/jpeg");
    let normalized = STANDARD
        .decode(stored_photo["data_base64"].as_str().unwrap())
        .unwrap();
    assert!(normalized.starts_with(&[0xff, 0xd8]));
    assert!(normalized.len() <= 96 * 1024);

    let list = response_json(
        app.send(authenticated_api_request(
            Method::GET,
            "/api/profiles",
            "",
            &owner_cookie,
        ))
        .await,
    )
    .await;
    assert_eq!(
        list["items"][0]["photo_url"],
        format!("/api/profiles/{id}/photo")
    );
    let bytes = app
        .send(authenticated_api_request(
            Method::GET,
            &format!("/api/profiles/{id}/photo"),
            "",
            &owner_cookie,
        ))
        .await;
    assert_eq!(bytes.status(), StatusCode::OK);
    assert_eq!(bytes.headers()[header::CONTENT_TYPE], "image/jpeg");
    assert_eq!(
        to_bytes(bytes.into_body(), 100 * 1024).await.unwrap(),
        normalized
    );
    assert_eq!(
        app.send(authenticated_api_request(
            Method::GET,
            &format!("/api/profiles/{id}/photo"),
            "",
            &other_cookie,
        ))
        .await
        .status(),
        StatusCode::NOT_FOUND
    );

    let mut invalid = profile("No SVG", "NoSvgPlaintext");
    invalid["basic"]["photo"] = json!({
        "data_base64": STANDARD.encode(b"<svg xmlns='http://www.w3.org/2000/svg'></svg>")
    });
    assert_eq!(
        post_profile(&app, &owner_cookie, json!({"profile":invalid}))
            .await
            .status(),
        StatusCode::BAD_REQUEST
    );
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM profiles")
        .fetch_one(&app.pool)
        .await
        .unwrap();
    assert_eq!(count, 1);
    app.cleanup().await;
}

#[tokio::test]
async fn failed_profile_update_is_atomic_and_expired_sessions_are_rejected() {
    let app = TestApplication::new(256 * 1024).await;
    let (_, cookie) = create_account(&app, "profile-atomic").await;
    unlock(&app, &cookie).await;
    let created = response_json(
        post_profile(
            &app,
            &cookie,
            json!({"profile":profile("Atomic Original", "AtomicOriginalMarker")}),
        )
        .await,
    )
    .await;
    let id = created["profile"]["profile_id"].as_str().unwrap();
    let revision = created["profile"]["revision"].as_str().unwrap();
    let before: (Vec<u8>, Vec<u8>, String) =
        sqlx::query_as("SELECT ciphertext, nonce, updated_at FROM profiles WHERE id = ?")
            .bind(id)
            .fetch_one(&app.pool)
            .await
            .unwrap();
    sqlx::query(
        "CREATE TRIGGER synthetic_profile_update_failure
         BEFORE UPDATE ON profiles
         BEGIN SELECT RAISE(ABORT, 'synthetic failure'); END",
    )
    .execute(&app.pool)
    .await
    .unwrap();
    let failed = app
        .send(authenticated_api_request(
            Method::PUT,
            &format!("/api/profiles/{id}"),
            &json!({
                "expected_revision":revision,
                "profile":profile("Must Not Persist", "MustNotPersistMarker")
            })
            .to_string(),
            &cookie,
        ))
        .await;
    assert_eq!(failed.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let after: (Vec<u8>, Vec<u8>, String) =
        sqlx::query_as("SELECT ciphertext, nonce, updated_at FROM profiles WHERE id = ?")
            .bind(id)
            .fetch_one(&app.pool)
            .await
            .unwrap();
    assert_eq!(after, before);
    sqlx::query("DROP TRIGGER synthetic_profile_update_failure")
        .execute(&app.pool)
        .await
        .unwrap();

    sqlx::query("UPDATE sessions SET expires_at = '2000-01-01T00:00:00.000Z'")
        .execute(&app.pool)
        .await
        .unwrap();
    let expired = app
        .send(authenticated_api_request(
            Method::GET,
            "/api/profiles",
            "",
            &cookie,
        ))
        .await;
    assert_eq!(expired.status(), StatusCode::UNAUTHORIZED);
    app.cleanup().await;
}

#[tokio::test]
async fn private_search_uses_bounded_owner_bound_continuations_and_encrypted_fields() {
    let app = TestApplication::new(256 * 1024).await;
    let (_, owner_cookie) = create_account(&app, "search-owner").await;
    let (_, other_cookie) = create_account(&app, "search-other").await;
    unlock(&app, &owner_cookie).await;
    let locked_search = app
        .send(authenticated_api_request(
            Method::POST,
            "/api/profiles/search",
            r#"{"query":"Synthetic"}"#,
            &other_cookie,
        ))
        .await;
    assert_eq!(locked_search.status(), StatusCode::LOCKED);
    unlock(&app, &other_cookie).await;

    let marker = "PrivateSearchMarker-2e75";
    let mut target = profile("Zoë Search Target", marker);
    target["professional"]["occupation"] = json!("Énterprise Architect");
    target["personal"]["relationship_category"] = json!("Colleagues");
    target["personal"]["tags"] = json!(["Research", "Synthetic"]);
    target["personal"]["favorite"] = json!(false);
    target["contact"]["current_city"] = json!("Māori Bay");
    let target_response = post_profile(&app, &owner_cookie, json!({"profile":target})).await;
    assert_eq!(target_response.status(), StatusCode::CREATED);
    let target_id = response_json(target_response).await["profile"]["profile_id"]
        .as_str()
        .unwrap()
        .to_owned();
    for index in 0..51 {
        let mut item = profile(
            &format!("Synthetic Search Person {index:02}"),
            "Synthetic notes",
        );
        item["personal"]["favorite"] = json!(index % 2 == 0);
        item["personal"]["tags"] = json!(["Other"]);
        post_profile(&app, &owner_cookie, json!({"profile":item})).await;
    }

    let criteria = json!({
        "query": "ZOË SEARCH",
        "sort": "name_asc",
        "filters": {}
    });
    let first = app
        .send(authenticated_api_request(
            Method::POST,
            "/api/profiles/search",
            &criteria.to_string(),
            &owner_cookie,
        ))
        .await;
    assert_eq!(first.status(), StatusCode::OK);
    assert_eq!(first.headers()[CACHE_CONTROL], "no-store");
    let first_page = response_json(first).await;
    assert_eq!(first_page["complete"], false);
    assert_eq!(first_page["scanned_count"], 50);
    let cursor = first_page["next_cursor"].as_str().unwrap();

    let cross_session_cursor = app
        .send(authenticated_api_request(
            Method::POST,
            "/api/profiles/search",
            &json!({"query":"ZOË SEARCH","sort":"name_asc","cursor":cursor}).to_string(),
            &other_cookie,
        ))
        .await;
    assert_eq!(cross_session_cursor.status(), StatusCode::BAD_REQUEST);

    let mut continuation = criteria;
    continuation["cursor"] = json!(cursor);
    let final_page = response_json(
        app.send(authenticated_api_request(
            Method::POST,
            "/api/profiles/search",
            &continuation.to_string(),
            &owner_cookie,
        ))
        .await,
    )
    .await;
    assert_eq!(final_page["complete"], true);
    assert_eq!(final_page["scanned_count"], 52);
    let mut results = first_page["items"].as_array().unwrap().clone();
    results.extend(final_page["items"].as_array().unwrap().iter().cloned());
    assert_eq!(results.len(), 1);
    assert_eq!(results[0]["profile_id"], target_id);
    assert_eq!(results[0]["organization"], "Example Studio");
    assert_eq!(results[0]["city"], "Māori Bay");

    let filtered = json!({
        "query": "architect",
        "sort": "favorites_first",
        "filters": {
            "relationship_category": "colleague",
            "favorite": false,
            "tags": ["research", "SYNTHETIC"],
            "occupation": "architect",
            "organization": "example",
            "city": "māori",
            "has_photo": false,
            "created_after": "1800-01-01",
            "modified_before": "2100-12-31"
        }
    });
    let filtered_results = run_all_search_pages(&app, &owner_cookie, filtered).await;
    assert_eq!(filtered_results.len(), 1);
    assert_eq!(filtered_results[0]["profile_id"], target_id);

    let no_csrf = app
        .send_without_csrf(authenticated_api_request(
            Method::POST,
            "/api/profiles/search",
            r#"{"query":"Māori"}"#,
            &owner_cookie,
        ))
        .await;
    assert_eq!(no_csrf.status(), StatusCode::FORBIDDEN);
    let too_long = app
        .send(authenticated_api_request(
            Method::POST,
            "/api/profiles/search",
            &json!({"query":"x".repeat(129)}).to_string(),
            &owner_cookie,
        ))
        .await;
    assert_eq!(too_long.status(), StatusCode::PAYLOAD_TOO_LARGE);

    let other_items =
        run_all_search_pages(&app, &other_cookie, json!({"query":"Zoë Search Target"})).await;
    assert!(other_items.is_empty());
    assert_marker_absent(&app.database_path, marker.as_bytes());
    let mut wal = app.database_path.as_os_str().to_owned();
    wal.push("-wal");
    assert_marker_absent(std::path::Path::new(&wal), marker.as_bytes());
    app.cleanup().await;
}

#[tokio::test]
async fn private_search_does_not_issue_a_continuation_beyond_the_scan_cap() {
    let app = TestApplication::new(256 * 1024).await;
    let (owner_id, cookie) = create_account(&app, "search-limit-owner").await;
    unlock(&app, &cookie).await;
    let mut headers = HeaderMap::new();
    headers.insert(
        header::COOKIE,
        HeaderValue::from_str(&cookie).expect("synthetic session cookie should be valid"),
    );
    let token = crate::security::session::session_token(&headers).unwrap();
    let cursor = crate::security::profile_search::encode_cursor(
        &app.csrf_secret[..],
        &owner_id,
        &token_digest(&token),
        &crate::security::profile_search::normalize_request(
            crate::security::profile_search::ProfileSearchRequest::default(),
        )
        .unwrap()
        .0,
        &crate::security::profile_search::SearchCursor {
            after_id: Uuid::new_v4().to_string(),
            scanned_count: crate::security::profile_search::MAX_PROFILE_SEARCH_SCAN,
            scanned_bytes: 0,
        },
    )
    .unwrap();
    let response = app
        .send(authenticated_api_request(
            Method::POST,
            "/api/profiles/search",
            &json!({"cursor":cursor}).to_string(),
            &cookie,
        ))
        .await;
    assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(
        response_json(response).await["error"]["code"],
        "profile_search_scan_limit"
    );
    app.cleanup().await;
}

async fn run_all_search_pages(
    app: &TestApplication,
    cookie: &str,
    mut request: Value,
) -> Vec<Value> {
    let mut all = Vec::new();
    loop {
        let response = app
            .send(authenticated_api_request(
                Method::POST,
                "/api/profiles/search",
                &request.to_string(),
                cookie,
            ))
            .await;
        assert_eq!(response.status(), StatusCode::OK);
        let page = response_json(response).await;
        all.extend(page["items"].as_array().unwrap().iter().cloned());
        if page["complete"] == true {
            break;
        }
        request["cursor"] = page["next_cursor"].clone();
    }
    all
}

#[tokio::test]
async fn dashboard_statistics_and_favorite_toggle_are_owner_scoped_and_revision_safe() {
    let app = TestApplication::new(256 * 1024).await;
    let (_, owner_cookie) = create_account(&app, "dashboard-owner").await;
    let (_, other_cookie) = create_account(&app, "dashboard-other").await;
    unlock(&app, &owner_cookie).await;
    let locked_dashboard = app
        .send(authenticated_api_request(
            Method::GET,
            "/api/profiles/dashboard",
            "",
            &other_cookie,
        ))
        .await;
    assert_eq!(locked_dashboard.status(), StatusCode::LOCKED);
    unlock(&app, &other_cookie).await;

    let mut first = profile("Dashboard One", "DashboardSyntheticOne");
    first["personal"]["favorite"] = json!(true);
    first["personal"]["relationship_category"] = json!("Family");
    first["personal"]["tags"] = json!(["home", "important"]);
    let first =
        response_json(post_profile(&app, &owner_cookie, json!({"profile":first})).await).await;
    let first_id = first["profile"]["profile_id"].as_str().unwrap();
    let revision = first["profile"]["revision"].as_str().unwrap();
    let mut second = profile("Dashboard Two", "DashboardSyntheticTwo");
    second["personal"]["favorite"] = json!(false);
    second["personal"]["relationship_category"] = Value::Null;
    second["personal"]["tags"] = json!([]);
    post_profile(&app, &owner_cookie, json!({"profile":second})).await;

    let dashboard_response = app
        .send(authenticated_api_request(
            Method::GET,
            "/api/profiles/dashboard",
            "",
            &owner_cookie,
        ))
        .await;
    assert_eq!(dashboard_response.status(), StatusCode::OK);
    assert_eq!(dashboard_response.headers()[CACHE_CONTROL], "no-store");
    let dashboard = response_json(dashboard_response).await;
    assert_eq!(dashboard["statistics"]["total_profiles"], 2);
    assert_eq!(dashboard["statistics"]["favorite_profiles"], 1);
    assert_eq!(dashboard["statistics"]["categories"], 1);
    assert_eq!(dashboard["statistics"]["tags"], 2);
    assert_eq!(dashboard["recently_created"].as_array().unwrap().len(), 2);
    assert_eq!(dashboard["category_counts"][0]["name"], "Family");

    let favorite = app
        .send(authenticated_api_request(
            Method::PATCH,
            &format!("/api/profiles/{first_id}/favorite"),
            &json!({"expected_revision":revision,"favorite":false}).to_string(),
            &owner_cookie,
        ))
        .await;
    assert_eq!(favorite.status(), StatusCode::OK);
    let changed = response_json(favorite).await;
    assert_eq!(changed["profile"]["personal"]["favorite"], false);
    assert_ne!(changed["profile"]["revision"], revision);
    let stale = app
        .send(authenticated_api_request(
            Method::PATCH,
            &format!("/api/profiles/{first_id}/favorite"),
            &json!({"expected_revision":revision,"favorite":true}).to_string(),
            &owner_cookie,
        ))
        .await;
    assert_eq!(stale.status(), StatusCode::CONFLICT);
    assert_eq!(
        app.send(authenticated_api_request(
            Method::PATCH,
            &format!("/api/profiles/{first_id}/favorite"),
            &json!({
                "expected_revision":changed["profile"]["revision"],
                "favorite":true
            })
            .to_string(),
            &other_cookie,
        ))
        .await
        .status(),
        StatusCode::NOT_FOUND
    );
    app.cleanup().await;
}

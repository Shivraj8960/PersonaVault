use super::*;
use crate::{
    repositories::{recovery as records, sessions},
    security::{key_envelope, profile_encryption},
};

const OLD: &str = "Original synthetic account password";
const NEW: &str = "Recovered synthetic account password";
const RESET: &str = "/api/recovery/reset-password";
const ROTATE: &str = "/api/recovery/rotate-key";
const STATUS: &str = "/api/recovery/status";

fn assert_key_not_persisted(app: &TestApplication, key: &str) {
    let decoded = hex::decode(key).unwrap();
    for path in [
        &app.database_path,
        &app.database_path.with_extension("sqlite3-wal"),
    ] {
        if !path.exists() {
            continue;
        }
        let bytes = fs::read(path).unwrap();
        for representation in [key.as_bytes(), decoded.as_slice()] {
            assert!(
                !bytes
                    .windows(representation.len())
                    .any(|window| window == representation),
                "synthetic recovery key must not be persisted in plaintext"
            );
        }
    }
}

impl TestApplication {
    async fn post(&self, path: &str, body: Value, cookie: Option<&str>) -> Response {
        let request = match cookie {
            Some(cookie) => {
                authenticated_api_request(Method::POST, path, &body.to_string(), cookie)
            }
            None => api_request(Method::POST, path, &body.to_string()),
        };
        self.send(request).await
    }

    async fn get_as(&self, path: &str, cookie: &str) -> Response {
        self.send(authenticated_api_request(Method::GET, path, "", cookie))
            .await
    }

    async fn register_fixture(&self, name: &str) -> (String, String) {
        let response = self
            .post(
                "/api/register",
                json!({"username":name,"password":OLD}),
                None,
            )
            .await;
        assert_eq!(response.status(), StatusCode::CREATED);
        let body = response_json(response).await;
        (
            body["id"].as_str().unwrap().into(),
            body["recovery_key"].as_str().unwrap().into(),
        )
    }

    async fn sign_in(&self, name: &str, password: &str) -> String {
        let response = self
            .post(
                "/api/login",
                json!({"username":name,"password":password}),
                None,
            )
            .await;
        assert_eq!(response.status(), StatusCode::OK);
        response.headers()[header::SET_COOKIE]
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .into()
    }

    async fn reset(&self, name: &str, key: &str, password: &str) -> Response {
        self.post(
            RESET,
            json!({"username":name,"recovery_key":key,"new_password":password}),
            None,
        )
        .await
    }

    async fn snapshot(&self, name: &str) -> records::Snapshot {
        records::find(&self.pool, name).await.unwrap().unwrap()
    }
}

#[tokio::test]
async fn reset_and_legacy_migration_preserve_ciphertext_and_require_new_login() {
    let app = TestApplication::new(4096).await;
    for legacy in [false, true] {
        let name = if legacy {
            "legacy-reset"
        } else {
            "current-reset"
        };
        let (id, key_text) = app.register_fixture(name).await;
        assert_key_not_persisted(&app, &key_text);
        if legacy {
            sqlx::query("DELETE FROM password_key_envelopes WHERE account_id = ?")
                .bind(&id)
                .execute(&app.pool)
                .await
                .unwrap();
        }
        let before = app.snapshot(name).await;
        let key = Zeroizing::new(hex::decode(key_text.to_ascii_uppercase()).unwrap());
        let dek =
            encryption::unwrap_key_from_recovery(&before.recovery_envelope, &key, &id).unwrap();
        let profile = profile_encryption::encrypt_profile(
            &dek[..],
            &id,
            name,
            b"synthetic retained information",
        )
        .unwrap();
        sqlx::query("INSERT INTO profiles (id,owner_id,nonce,ciphertext) VALUES (?,?,?,?)")
            .bind(name)
            .bind(&id)
            .bind(profile.nonce.as_slice())
            .bind(&profile.ciphertext)
            .execute(&app.pool)
            .await
            .unwrap();

        let session = app.sign_in(name, OLD).await;
        let other = app.sign_in(name, OLD).await;
        let status = response_json(app.get_as(STATUS, &session).await).await;
        assert_eq!(
            status,
            json!({"crypto_version":1,"envelope_available":true,
            "migration_required":legacy,"rotation_available":!legacy})
        );
        if !legacy {
            assert_eq!(
                app.post("/api/vault/unlock", json!({"password":OLD}), Some(&session))
                    .await
                    .status(),
                StatusCode::OK
            );
        } else {
            assert_eq!(
                app.post(ROTATE, json!({"current_password":OLD}), Some(&session))
                    .await
                    .status(),
                StatusCode::UNAUTHORIZED
            );
            assert_eq!(
                app.reset(name, &"00".repeat(32), NEW).await.status(),
                StatusCode::UNAUTHORIZED
            );
            assert!(app.snapshot(name).await.password_envelope.is_none());
        }
        let result = app
            .reset(&name.to_uppercase(), &key_text.to_uppercase(), NEW)
            .await;
        assert_eq!(result.status(), StatusCode::OK);
        assert_eq!(result.headers()[CACHE_CONTROL], "no-store");
        assert!(result.headers().get(header::SET_COOKIE).is_none());
        assert!(
            response_json(result)
                .await
                .as_object()
                .is_some_and(|o| o.len() == 1 && o.contains_key("message"))
        );
        assert!(app.vault_keys.is_empty().unwrap());
        for cookie in [&session, &other] {
            assert_eq!(
                app.get_as("/api/me", cookie).await.status(),
                StatusCode::UNAUTHORIZED
            );
        }
        assert_eq!(
            app.post("/api/login", json!({"username":name,"password":OLD}), None)
                .await
                .status(),
            StatusCode::UNAUTHORIZED
        );
        let fresh = app.sign_in(name, NEW).await;
        assert_eq!(
            response_json(app.get_as("/api/vault/status", &fresh).await).await["vault_state"],
            "locked"
        );
        assert_eq!(
            app.post("/api/vault/unlock", json!({"password":NEW}), Some(&fresh))
                .await
                .status(),
            StatusCode::OK
        );
        let digest = token_digest(fresh.strip_prefix("persona_session=").unwrap());
        let recovered = app.vault_keys.key_for_session(&digest, &id).unwrap();
        assert!(*dek == *recovered);
        let after = app.snapshot(name).await;
        assert!(after.recovery_envelope == before.recovery_envelope);
        let current = after.password_envelope.as_ref().unwrap();
        let phc = argon2::password_hash::PasswordHash::new(&after.password_hash).unwrap();
        let mut salt_buffer = [0u8; 64];
        let verifier_salt = phc.salt.unwrap().decode_b64(&mut salt_buffer).unwrap();
        assert_ne!(verifier_salt, &current[6..22]);
        if let Some(previous) = &before.password_envelope {
            assert_ne!(&previous[6..22], &current[6..22]);
        }
        assert!(
            after.password_envelope != before.password_envelope
                && after.password_hash != before.password_hash
        );
        let (nonce, bytes): (Vec<u8>, Vec<u8>) =
            sqlx::query_as("SELECT nonce,ciphertext FROM profiles WHERE id = ?")
                .bind(name)
                .fetch_one(&app.pool)
                .await
                .unwrap();
        assert!(nonce == profile.nonce && bytes == profile.ciphertext);
        assert!(
            &profile_encryption::decrypt_profile(&recovered[..], &id, name, 1, &nonce, &bytes)
                .unwrap()[..]
                == b"synthetic retained information"
        );
        assert_eq!(
            app.post("/api/logout", json!({}), Some(&fresh))
                .await
                .status(),
            StatusCode::NO_CONTENT
        );
    }
    app.cleanup().await;
}

async fn generic_failure(response: Response) -> Value {
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(response.headers()[CACHE_CONTROL], "no-store");
    response_json(response).await
}

#[tokio::test]
async fn anonymous_failures_do_not_distinguish_missing_modified_or_foreign_records() {
    let app = TestApplication::new(4096).await;
    let (_, key_a) = app.register_fixture("first-account").await;
    let (b, key_b) = app.register_fixture("second-account").await;
    let first = app.snapshot("first-account").await;
    let original = app.snapshot("second-account").await;
    let expected = generic_failure(app.reset("missing-account", &key_a, NEW).await).await;
    assert!(generic_failure(app.reset("second-account", &key_a, NEW).await).await == expected);
    let mut tampered = original.recovery_envelope.clone();
    *tampered.last_mut().unwrap() ^= 1;
    let mut unsupported = original.recovery_envelope.clone();
    unsupported[4] = 2;
    for (blob, version, input) in [
        (&tampered, 1, &key_b),
        (&unsupported, 1, &key_b),
        (&original.recovery_envelope, 2, &key_b),
        (&first.recovery_envelope, 1, &key_a),
    ] {
        sqlx::query(
            "UPDATE recovery_envelopes SET wrapped_key=?,crypto_version=? WHERE account_id=?",
        )
        .bind(blob)
        .bind(version)
        .bind(&b)
        .execute(&app.pool)
        .await
        .unwrap();
        assert!(generic_failure(app.reset("second-account", input, NEW).await).await == expected);
    }
    sqlx::query("DELETE FROM recovery_envelopes WHERE account_id=?")
        .bind(&b)
        .execute(&app.pool)
        .await
        .unwrap();
    assert!(generic_failure(app.reset("second-account", &key_b, NEW).await).await == expected);
    assert!(
        accounts::find_by_id(&app.pool, &b)
            .await
            .unwrap()
            .unwrap()
            .password_hash
            == original.password_hash
    );
    app.cleanup().await;
}

#[tokio::test]
async fn recovery_enforces_request_policy_throttles_and_csrf_scope() {
    let app = TestApplication::new(16384).await;
    let (_, key) = app.register_fixture("policy-user").await;
    let cookie = app.sign_in("policy-user", OLD).await;
    let body = json!({"username":"policy-user","recovery_key":key,"new_password":NEW}).to_string();
    let digest = token_digest(cookie.strip_prefix("persona_session=").unwrap());
    for (path, binding) in [
        (RESET, format!("session:{digest}")),
        (ROTATE, "anonymous".into()),
    ] {
        let mut request = authenticated_api_request(Method::POST, path, &body, &cookie);
        let token = csrf::issue_token(&app.csrf_secret[..], binding.as_bytes());
        request.headers_mut().append(
            header::COOKIE,
            format!("persona_csrf={token}").parse().unwrap(),
        );
        request
            .headers_mut()
            .insert("x-csrf-token", token.parse().unwrap());
        assert_eq!(
            app.send_without_csrf(request).await.status(),
            StatusCode::FORBIDDEN
        );
    }
    assert_eq!(
        app.send_without_csrf(api_request(Method::POST, RESET, &body))
            .await
            .status(),
        StatusCode::FORBIDDEN
    );
    for origin in [
        None,
        Some("http://elsewhere.invalid"),
        Some("https://127.0.0.1:8001"),
    ] {
        let mut request = api_request(Method::POST, RESET, &body);
        request.headers_mut().remove(header::ORIGIN);
        if let Some(value) = origin {
            request
                .headers_mut()
                .insert(header::ORIGIN, value.parse().unwrap());
        }
        assert_eq!(app.send(request).await.status(), StatusCode::FORBIDDEN);
    }
    assert_eq!(
        app.send(api_request(Method::POST, RESET, &" ".repeat(8193)))
            .await
            .status(),
        StatusCode::PAYLOAD_TOO_LARGE
    );
    assert_eq!(
        app.send(api_request(
            Method::POST,
            &format!("{RESET}?unexpected=1"),
            &body
        ))
        .await
        .status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        app.get_as(STATUS, "").await.status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        app.post(ROTATE, json!({"current_password":OLD}), None)
            .await
            .status(),
        StatusCode::UNAUTHORIZED
    );
    for name in ["absent-user", "Policy-User"] {
        for attempt in 0..6 {
            let key = if attempt % 2 == 0 {
                "x".repeat(64)
            } else {
                "0".repeat(63)
            };
            assert_eq!(
                app.reset(name, &key, NEW).await.status(),
                StatusCode::UNAUTHORIZED
            );
        }
        let limited = app.reset(&name.to_lowercase(), &key, NEW).await;
        assert_eq!(limited.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(limited.headers()[header::RETRY_AFTER], "60");
    }
    app.cleanup().await;
}

#[tokio::test]
async fn rotation_reauthorizes_and_replaces_only_the_current_recovery_wrapper() {
    let app = TestApplication::new(4096).await;
    let (id, old_key) = app.register_fixture("rotate-user").await;
    assert_key_not_persisted(&app, &old_key);
    let cookie = app.sign_in("rotate-user", OLD).await;
    let before = app.snapshot("rotate-user").await;
    assert_eq!(
        app.post(
            ROTATE,
            json!({"current_password":"incorrect"}),
            Some(&cookie)
        )
        .await
        .status(),
        StatusCode::UNAUTHORIZED
    );
    assert!(app.snapshot("rotate-user").await.recovery_envelope == before.recovery_envelope);
    let rotated = app
        .post(ROTATE, json!({"current_password":OLD}), Some(&cookie))
        .await;
    assert_eq!(rotated.status(), StatusCode::OK);
    assert_eq!(rotated.headers()[CACHE_CONTROL], "no-store");
    let json = response_json(rotated).await;
    let new_key = json["recovery_key"].as_str().unwrap();
    assert!(json.as_object().unwrap().len() == 1 && new_key.len() == 64 && new_key != old_key);
    let after = app.snapshot("rotate-user").await;
    assert_key_not_persisted(&app, new_key);
    assert!(
        after.password_envelope == before.password_envelope
            && after.password_hash == before.password_hash
    );
    let dek = key_envelope::unwrap_data_key_with_password(
        before.password_envelope.as_ref().unwrap(),
        OLD,
        &id,
    )
    .unwrap();
    assert!(
        *dek == *encryption::unwrap_key_from_recovery(
            &after.recovery_envelope,
            &hex::decode(new_key).unwrap(),
            &id
        )
        .unwrap()
    );
    assert_eq!(
        app.reset("rotate-user", &old_key, NEW).await.status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        app.reset("rotate-user", new_key, NEW).await.status(),
        StatusCode::OK
    );
    assert_key_not_persisted(&app, &old_key);
    app.cleanup().await;
}

#[tokio::test]
async fn database_failures_roll_back_both_credentials_sessions_and_key_rotation() {
    let app = TestApplication::new(4096).await;
    let (_, key) = app.register_fixture("rollback-user").await;
    let cookie = app.sign_in("rollback-user", OLD).await;
    assert_eq!(
        app.post("/api/vault/unlock", json!({"password":OLD}), Some(&cookie))
            .await
            .status(),
        StatusCode::OK
    );
    let before = app.snapshot("rollback-user").await;
    sqlx::raw_sql("CREATE TRIGGER fail_reset BEFORE DELETE ON sessions BEGIN SELECT RAISE(ABORT,'fixture'); END;
        CREATE TRIGGER fail_rotation AFTER UPDATE ON recovery_envelopes BEGIN SELECT RAISE(ABORT,'fixture'); END;")
        .execute(&app.pool).await.unwrap();
    for response in [
        app.reset("rollback-user", &key, NEW).await,
        app.post(ROTATE, json!({"current_password":OLD}), Some(&cookie))
            .await,
    ] {
        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert!(response_json(response).await.get("recovery_key").is_none());
    }
    let after = app.snapshot("rollback-user").await;
    assert!(
        after.password_hash == before.password_hash
            && after.password_envelope == before.password_envelope
            && after.recovery_envelope == before.recovery_envelope
    );
    assert_eq!(
        response_json(app.get_as("/api/vault/status", &cookie).await).await["vault_state"],
        "unlocked"
    );
    app.cleanup().await;
}

#[tokio::test]
async fn concurrent_prepared_resets_and_password_changes_cannot_replace_a_newer_verifier() {
    let app = TestApplication::new(4096).await;
    for other_is_recovery in [true, false] {
        let name = if other_is_recovery {
            "two-resets"
        } else {
            "change-reset"
        };
        let (id, key) = app.register_fixture(name).await;
        let before = app.snapshot(name).await;
        let dek = encryption::unwrap_key_from_recovery(
            &before.recovery_envelope,
            &hex::decode(key).unwrap(),
            &id,
        )
        .unwrap();
        let other_password = "Another synthetic replacement passphrase";
        let first = key_envelope::wrap_data_key_with_password(&dek[..], NEW, &id).unwrap();
        let second =
            key_envelope::wrap_data_key_with_password(&dek[..], other_password, &id).unwrap();
        let first_hash = password::hash_password(NEW).unwrap();
        let second_hash = password::hash_password(other_password).unwrap();
        // Both KDF jobs have finished from precisely the same observed credentials.
        let (left, right) = tokio::join!(
            accounts::reset_password_and_revoke_sessions(&app.pool, &before, &first_hash, &first),
            async {
                if other_is_recovery {
                    accounts::reset_password_and_revoke_sessions(
                        &app.pool,
                        &before,
                        &second_hash,
                        &second,
                    )
                    .await
                } else {
                    accounts::change_password_and_revoke_sessions(
                        &app.pool,
                        &id,
                        &before.password_hash,
                        &second_hash,
                        before.password_envelope.as_ref().unwrap(),
                        &second,
                    )
                    .await
                }
            },
        );
        let won = left.unwrap();
        assert_ne!(won, right.unwrap());
        let final_record = app.snapshot(name).await;
        let (hash, wrapper) = if won {
            (first_hash, first)
        } else {
            (second_hash, second)
        };
        assert!(
            final_record.password_hash == hash && final_record.password_envelope == Some(wrapper)
        );
        assert!(final_record.recovery_envelope == before.recovery_envelope);
    }
    app.cleanup().await;
}

#[tokio::test]
async fn overlapping_rotation_and_reset_reject_stale_snapshots_in_both_orders() {
    let app = TestApplication::new(4096).await;
    let (id, _) = app.register_fixture("rotate-race").await;
    let cookie = app.sign_in("rotate-race", OLD).await;
    let stale = app.snapshot("rotate-race").await;
    let rotated = app
        .post(ROTATE, json!({"current_password":OLD}), Some(&cookie))
        .await;
    assert_eq!(rotated.status(), StatusCode::OK);
    let result = response_json(rotated).await;
    // Pause after the reset's read and schedule rotation before its write. Only PVRE changed.
    assert!(
        !accounts::reset_password_and_revoke_sessions(
            &app.pool,
            &stale,
            &stale.password_hash,
            stale.password_envelope.as_ref().unwrap(),
        )
        .await
        .unwrap()
    );
    let before_reset = app.snapshot("rotate-race").await;
    let login_account = accounts::find_by_id(&app.pool, &id).await.unwrap().unwrap();
    assert_eq!(
        app.reset("rotate-race", result["recovery_key"].as_str().unwrap(), NEW)
            .await
            .status(),
        StatusCode::OK
    );
    let digest = token_digest(cookie.strip_prefix("persona_session=").unwrap());
    // Reverse the order: a previously authorized rotation and login arrive after reset.
    assert!(
        !records::rotate(
            &app.pool,
            &before_reset,
            &stale.recovery_envelope,
            &digest,
            3600
        )
        .await
        .unwrap()
    );
    assert!(
        !sessions::create_rotating(
            &app.pool,
            None,
            &"1".repeat(64),
            &login_account,
            None,
            3600,
            1800
        )
        .await
        .unwrap()
    );
    assert!(app.snapshot("rotate-race").await.recovery_envelope == before_reset.recovery_envelope);
    app.cleanup().await;
}

#[tokio::test]
async fn concurrent_http_unlock_never_survives_successful_recovery() {
    let app = TestApplication::new(4096).await;
    let (_, key) = app.register_fixture("unlock-race").await;
    let cookie = app.sign_in("unlock-race", OLD).await;
    let (unlock, reset) = tokio::join!(
        app.post("/api/vault/unlock", json!({"password":OLD}), Some(&cookie)),
        app.reset("unlock-race", &key, NEW)
    );
    assert_eq!(reset.status(), StatusCode::OK);
    assert!(matches!(
        unlock.status(),
        StatusCode::OK | StatusCode::UNAUTHORIZED | StatusCode::CONFLICT
    ));
    assert!(app.vault_keys.is_empty().unwrap());
    assert_eq!(
        app.get_as("/api/vault/status", &cookie).await.status(),
        StatusCode::UNAUTHORIZED
    );
    app.cleanup().await;
}

#[tokio::test]
async fn bounded_recovery_workers_reject_saturation_without_changing_credentials() {
    let app = TestApplication::new(4096).await;
    let (_, key) = app.register_fixture("busy-user").await;
    let cookie = app.sign_in("busy-user", OLD).await;
    let before = app.snapshot("busy-user").await;
    let permits = app.kdf_slots.acquire_many(2).await.unwrap();
    for response in [
        app.reset("busy-user", &key, NEW).await,
        app.post(ROTATE, json!({"current_password":OLD}), Some(&cookie))
            .await,
    ] {
        assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(response.headers()[header::RETRY_AFTER], "1");
    }
    assert_eq!(
        app.reset("busy-user", &key, "short").await.status(),
        StatusCode::BAD_REQUEST
    );
    assert!(app.snapshot("busy-user").await.password_hash == before.password_hash);
    drop(permits);
    assert_eq!(
        app.reset("busy-user", &key, NEW).await.status(),
        StatusCode::OK
    );
    app.cleanup().await;
}

#[tokio::test]
async fn recovery_peer_limit_ignores_forwarded_addresses() {
    let app = TestApplication::new(4096).await;
    for attempt in 0..=20 {
        let body = json!({"username":format!("peer-{attempt}"),"new_password":NEW,"recovery_key":"invalid"});
        let mut request = api_request(Method::POST, RESET, &body.to_string());
        request.headers_mut().insert(
            "x-forwarded-for",
            format!("192.0.2.{attempt}").parse().unwrap(),
        );
        let response = app.send(request).await;
        if attempt < 20 {
            assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        } else {
            assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
            assert_eq!(response.headers()[header::RETRY_AFTER], "60");
        }
    }
    app.cleanup().await;
}

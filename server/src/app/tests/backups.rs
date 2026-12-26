use super::*;
use crate::security::backups::MAX_PORTABLE_BACKUP_FILE_BYTES;
use base64::{Engine, engine::general_purpose::STANDARD};

const PASSWORD: &str = "Synthetic profile backup account password";
const BACKUP_PASSPHRASE: &str = "Synthetic portable backup passphrase";

async fn create_account(app: &TestApplication, username: &str) -> (String, String) {
    let registration = app
        .send(api_request(
            Method::POST,
            "/api/register",
            &json!({"username":username,"password":PASSWORD}).to_string(),
        ))
        .await;
    assert_eq!(registration.status(), StatusCode::CREATED);
    let account_id = response_json(registration).await["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let login = app
        .send(api_request(
            Method::POST,
            "/api/login",
            &json!({"username":username,"password":PASSWORD}).to_string(),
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
        "basic": {"full_name": name},
        "contact": {"email_addresses": ["backup-fixture@example.test"]},
        "professional": {"occupation": "Synthetic archivist"},
        "personal": {"notes": marker, "tags": ["synthetic-backup"]}
    })
}

async fn post_profile(app: &TestApplication, cookie: &str, value: Value) -> Response {
    app.send(authenticated_api_request(
        Method::POST,
        "/api/profiles",
        &json!({"profile":value}).to_string(),
        cookie,
    ))
    .await
}

fn synthetic_png() -> Vec<u8> {
    use image::{DynamicImage, ImageBuffer, ImageFormat, Rgb};
    use std::io::Cursor;
    let image = DynamicImage::ImageRgb8(ImageBuffer::from_pixel(16, 16, Rgb([90, 130, 170])));
    let mut output = Cursor::new(Vec::new());
    image.write_to(&mut output, ImageFormat::Png).unwrap();
    output.into_inner()
}

async fn response_bytes(response: Response, limit: usize) -> Vec<u8> {
    to_bytes(response.into_body(), limit)
        .await
        .expect("response body should remain within the explicit test bound")
        .to_vec()
}

#[tokio::test]
async fn portable_backup_is_owner_scoped_previewed_and_imported_as_new_encrypted_profiles() {
    let app = TestApplication::new(1024).await;
    let (source_owner_id, source_cookie) = create_account(&app, "portable-source").await;
    let (destination_owner_id, destination_cookie) =
        create_account(&app, "portable-destination").await;
    unlock(&app, &source_cookie).await;
    unlock(&app, &destination_cookie).await;

    let marker = "PortableBackupSyntheticPrivateMarker";
    let mut source_fields = profile("Synthetic Backup Person", marker);
    source_fields["basic"]["photo"] = json!({
        "data_base64": STANDARD.encode(synthetic_png())
    });
    let created = post_profile(&app, &source_cookie, source_fields).await;
    assert_eq!(created.status(), StatusCode::CREATED);
    let source_profile = response_json(created).await["profile"].clone();
    let source_profile_id = source_profile["profile_id"].as_str().unwrap();
    assert_eq!(source_profile["owner_account_id"], source_owner_id);

    let destination_profile = post_profile(
        &app,
        &destination_cookie,
        profile(
            "Synthetic Existing Destination",
            "ExistingDestinationMarker",
        ),
    )
    .await;
    assert_eq!(destination_profile.status(), StatusCode::CREATED);

    let export = app
        .send(authenticated_api_request(
            Method::POST,
            "/api/backups/export",
            &json!({
                "account_password": PASSWORD,
                "backup_passphrase": BACKUP_PASSPHRASE,
                "include_photographs": true
            })
            .to_string(),
            &source_cookie,
        ))
        .await;
    assert_eq!(export.status(), StatusCode::OK);
    assert_eq!(export.headers()[header::CACHE_CONTROL], "no-store");
    assert_eq!(
        export.headers()[header::CONTENT_TYPE],
        "application/octet-stream"
    );
    assert_eq!(
        export.headers()[header::CONTENT_DISPOSITION],
        "attachment; filename=\"persona-vault-profiles.pvbackup\""
    );
    let encrypted = response_bytes(export, MAX_PORTABLE_BACKUP_FILE_BYTES + 1).await;
    assert_eq!(&encrypted[..8], b"PVBACKUP");
    assert!(
        !encrypted
            .windows(marker.len())
            .any(|window| window == marker.as_bytes())
    );
    let backup_base64 = STANDARD.encode(&encrypted);

    let inspect = app
        .send(authenticated_api_request(
            Method::POST,
            "/api/backups/inspect",
            &json!({
                "backup_base64": backup_base64,
                "backup_passphrase": BACKUP_PASSPHRASE
            })
            .to_string(),
            &destination_cookie,
        ))
        .await;
    assert_eq!(inspect.status(), StatusCode::OK);
    let preview = response_json(inspect).await;
    assert_eq!(preview["profile_count"], 1);
    assert_eq!(preview["photograph_count"], 1);
    assert_eq!(preview["duplicate_count"], 0);
    assert_eq!(preview["duplicate_scan_complete"], true);
    assert!(
        !preview.to_string().contains("Synthetic Backup Person"),
        "preview response should expose counts and warnings, not personal profile fields"
    );

    let import_body = json!({
        "backup_base64": STANDARD.encode(&encrypted),
        "backup_passphrase": BACKUP_PASSPHRASE,
        "duplicate_handling": "import_as_new"
    })
    .to_string();
    let imported = app
        .send(authenticated_api_request(
            Method::POST,
            "/api/backups/import",
            &import_body,
            &destination_cookie,
        ))
        .await;
    assert_eq!(imported.status(), StatusCode::OK);
    let imported_json = response_json(imported).await;
    assert_eq!(imported_json["imported_count"], 1);
    assert_eq!(imported_json["skipped_duplicate_count"], 0);
    assert_eq!(imported_json["imported_photograph_count"], 1);

    let destination_list = response_json(
        app.send(authenticated_api_request(
            Method::GET,
            "/api/profiles",
            "",
            &destination_cookie,
        ))
        .await,
    )
    .await;
    let imported_summary = destination_list["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["full_name"] == "Synthetic Backup Person")
        .unwrap();
    let imported_profile_id = imported_summary["profile_id"].as_str().unwrap();
    assert_ne!(imported_profile_id, source_profile_id);
    let imported_detail = response_json(
        app.send(authenticated_api_request(
            Method::GET,
            &format!("/api/profiles/{imported_profile_id}"),
            "",
            &destination_cookie,
        ))
        .await,
    )
    .await;
    assert_eq!(
        imported_detail["profile"]["owner_account_id"],
        destination_owner_id
    );
    assert_eq!(imported_detail["profile"]["personal"]["notes"], marker);
    assert_eq!(
        imported_detail["profile"]["basic"]["photo"]["mime_type"],
        "image/jpeg"
    );

    let skipped = app
        .send(authenticated_api_request(
            Method::POST,
            "/api/backups/import",
            &json!({
                "backup_base64": STANDARD.encode(&encrypted),
                "backup_passphrase": BACKUP_PASSPHRASE,
                "duplicate_handling": "skip_exact_matches"
            })
            .to_string(),
            &destination_cookie,
        ))
        .await;
    assert_eq!(skipped.status(), StatusCode::OK);
    assert_eq!(response_json(skipped).await["imported_count"], 0);
    assert_eq!(
        response_json(
            app.send(authenticated_api_request(
                Method::GET,
                "/api/profiles",
                "",
                &destination_cookie,
            ))
            .await,
        )
        .await["items"]
            .as_array()
            .unwrap()
            .len(),
        2
    );

    app.cleanup().await;
}

#[tokio::test]
async fn portable_backup_rejects_wrong_passphrases_tampering_and_oversized_bodies_without_writes() {
    let app = TestApplication::new(1024).await;
    let (_, owner_cookie) = create_account(&app, "portable-guard").await;
    unlock(&app, &owner_cookie).await;
    let created = post_profile(
        &app,
        &owner_cookie,
        profile("Synthetic Guard Person", "NoPartialImportMarker"),
    )
    .await;
    assert_eq!(created.status(), StatusCode::CREATED);
    let wrong_password = app
        .send(authenticated_api_request(
            Method::POST,
            "/api/backups/export",
            &json!({
                "account_password": "Incorrect synthetic account password",
                "backup_passphrase": BACKUP_PASSPHRASE,
                "include_photographs": false
            })
            .to_string(),
            &owner_cookie,
        ))
        .await;
    assert_eq!(wrong_password.status(), StatusCode::UNAUTHORIZED);
    let export = app
        .send(authenticated_api_request(
            Method::POST,
            "/api/backups/export",
            &json!({
                "account_password": PASSWORD,
                "backup_passphrase": BACKUP_PASSPHRASE,
                "include_photographs": false
            })
            .to_string(),
            &owner_cookie,
        ))
        .await;
    assert_eq!(export.status(), StatusCode::OK);
    let mut encrypted = response_bytes(export, MAX_PORTABLE_BACKUP_FILE_BYTES + 1).await;

    for (passphrase, bytes) in [
        ("incorrect synthetic backup passphrase", encrypted.clone()),
        (BACKUP_PASSPHRASE, {
            let mut corrupt = encrypted.clone();
            let last = corrupt.len() - 1;
            corrupt[last] ^= 0x40;
            corrupt
        }),
    ] {
        let response = app
            .send(authenticated_api_request(
                Method::POST,
                "/api/backups/import",
                &json!({
                    "backup_base64": STANDARD.encode(bytes),
                    "backup_passphrase": passphrase,
                    "duplicate_handling": "import_as_new"
                })
                .to_string(),
                &owner_cookie,
            ))
            .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    encrypted[8] = 2;
    let unsupported = app
        .send(authenticated_api_request(
            Method::POST,
            "/api/backups/inspect",
            &json!({
                "backup_base64": STANDARD.encode(&encrypted),
                "backup_passphrase": BACKUP_PASSPHRASE
            })
            .to_string(),
            &owner_cookie,
        ))
        .await;
    assert_eq!(unsupported.status(), StatusCode::BAD_REQUEST);

    let too_large = app
        .send(authenticated_api_request(
            Method::POST,
            "/api/backups/inspect",
            &format!("{{\"backup_base64\":\"{}\"}}", "A".repeat(12 * 1024 * 1024)),
            &owner_cookie,
        ))
        .await;
    assert_eq!(too_large.status(), StatusCode::PAYLOAD_TOO_LARGE);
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
    assert_eq!(list["items"].as_array().unwrap().len(), 1);
    app.cleanup().await;
}

#[tokio::test]
async fn portable_import_rolls_back_the_whole_batch_when_a_late_insert_fails() {
    let app = TestApplication::new(1024).await;
    let (_, source_cookie) = create_account(&app, "portable-batch-source").await;
    let (destination_id, destination_cookie) =
        create_account(&app, "portable-batch-destination").await;
    unlock(&app, &source_cookie).await;
    unlock(&app, &destination_cookie).await;
    for index in 0..2 {
        let created = post_profile(
            &app,
            &source_cookie,
            profile(
                &format!("Synthetic Batch Person {index}"),
                &format!("BatchMarker{index}"),
            ),
        )
        .await;
        assert_eq!(created.status(), StatusCode::CREATED);
    }
    let existing = post_profile(
        &app,
        &destination_cookie,
        profile("Synthetic Existing Record", "ExistingBatchMarker"),
    )
    .await;
    assert_eq!(existing.status(), StatusCode::CREATED);
    let export = app
        .send(authenticated_api_request(
            Method::POST,
            "/api/backups/export",
            &json!({
                "account_password": PASSWORD,
                "backup_passphrase": BACKUP_PASSPHRASE,
                "include_photographs": false
            })
            .to_string(),
            &source_cookie,
        ))
        .await;
    assert_eq!(export.status(), StatusCode::OK);
    let encrypted = response_bytes(export, MAX_PORTABLE_BACKUP_FILE_BYTES + 1).await;

    sqlx::query("CREATE TABLE synthetic_backup_insert_count (value INTEGER NOT NULL)")
        .execute(&app.pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO synthetic_backup_insert_count (value) VALUES (0)")
        .execute(&app.pool)
        .await
        .unwrap();
    let trigger = format!(
        "CREATE TRIGGER fail_second_synthetic_backup_insert BEFORE INSERT ON profiles
         WHEN NEW.owner_id = '{destination_id}'
         BEGIN
           UPDATE synthetic_backup_insert_count SET value = value + 1;
           SELECT CASE WHEN (SELECT value FROM synthetic_backup_insert_count) = 2
             THEN RAISE(ABORT, 'synthetic second insert failure') END;
         END"
    );
    sqlx::query(sqlx::AssertSqlSafe(trigger))
        .execute(&app.pool)
        .await
        .unwrap();
    let response = app
        .send(authenticated_api_request(
            Method::POST,
            "/api/backups/import",
            &json!({
                "backup_base64": STANDARD.encode(encrypted),
                "backup_passphrase": BACKUP_PASSPHRASE,
                "duplicate_handling": "import_as_new"
            })
            .to_string(),
            &destination_cookie,
        ))
        .await;
    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let list = response_json(
        app.send(authenticated_api_request(
            Method::GET,
            "/api/profiles",
            "",
            &destination_cookie,
        ))
        .await,
    )
    .await;
    let profiles = list["items"].as_array().unwrap();
    assert_eq!(profiles.len(), 1);
    assert_eq!(profiles[0]["full_name"], "Synthetic Existing Record");
    let insert_count: i64 = sqlx::query_scalar("SELECT value FROM synthetic_backup_insert_count")
        .fetch_one(&app.pool)
        .await
        .unwrap();
    assert_eq!(
        insert_count, 0,
        "trigger updates should roll back with profile writes"
    );
    app.cleanup().await;
}

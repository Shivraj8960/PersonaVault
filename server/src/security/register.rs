use crate::AppState;
use axum::{
    extract::State,
    http::StatusCode,
    Json,
};
use serde::{Deserialize, Serialize};
use sqlx::Error as SqlxError;
use uuid::Uuid;

#[derive(Deserialize)]
pub struct RegisterRequest {
    username: String,
    password: String,
}

#[derive(Serialize)]
pub struct RegisterResponse {
    id: String,
    username: String,
    message: &'static str,
}

pub async fn register(
    State(state): State<AppState>,
    Json(input): Json<RegisterRequest>,
) -> Result<(StatusCode, Json<RegisterResponse>), StatusCode> {
    let username = input.username.trim().to_ascii_lowercase();

    let valid_username = (3..=32).contains(&username.len())
        && username
            .bytes()
            .all(|b| b.is_ascii_lowercase()
                || b.is_ascii_digit()
                || b == b'_'
                || b == b'-');

    let password_length = input.password.chars().count();

    if !valid_username
        || !(12..=128).contains(&password_length)
        || input.password.len() > 1024
    {
        return Err(StatusCode::BAD_REQUEST);
    }

    let password = input.password;

    let password_hash = tokio::task::spawn_blocking(move || {
        crate::security::password::hash_password(&password)
    })
    .await
    .map_err(|error| {
        tracing::error!("Password hashing worker failed: {error}");
        StatusCode::INTERNAL_SERVER_ERROR
    })?
    .map_err(|error| {
        tracing::error!("Password hashing failed: {error}");
        StatusCode::INTERNAL_SERVER_ERROR
    })?;

    let id = Uuid::new_v4().to_string();

    let result = sqlx::query(
        "INSERT INTO accounts (id, username, password_hash)
         VALUES (?, ?, ?)"
    )
    .bind(&id)
    .bind(&username)
    .bind(&password_hash)
    .execute(&state.db)
    .await;

    if let Err(error) = result {
        if let SqlxError::Database(ref database_error) = error {
            if database_error.is_unique_violation() {
                return Err(StatusCode::CONFLICT);
            }
        }

        tracing::error!("Account registration failed: {error}");
        return Err(StatusCode::INTERNAL_SERVER_ERROR);
    }

    Ok((
        StatusCode::CREATED,
        Json(RegisterResponse {
            id,
            username,
            message: "Account created",
        }),
    ))
}

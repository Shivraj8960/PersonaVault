use crate::{error::ApiError, health, security, state::AppState};
use axum::{
    Json, Router,
    body::{Body, to_bytes},
    extract::{ConnectInfo, DefaultBodyLimit, Request, State},
    http::{
        HeaderValue, Method, StatusCode, Uri,
        header::{self, CACHE_CONTROL, CONTENT_TYPE},
    },
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, patch, post},
};
use serde::Serialize;
use std::net::SocketAddr;

pub fn build_router(state: AppState) -> Router {
    let api = Router::new()
        .route("/health", get(health::health))
        .route("/csrf", get(security::csrf::get_csrf_token))
        .route("/register", post(security::register::register))
        .route("/login", post(security::login::login))
        .route(
            "/recovery/reset-password",
            post(security::recovery::reset_password),
        )
        .merge(
            Router::new()
                .route("/recovery/status", get(security::recovery::status))
                .route("/recovery/rotate-key", post(security::recovery::rotate_key))
                .route_layer(middleware::from_fn_with_state(
                    state.clone(),
                    security::authentication::require_authenticated,
                )),
        )
        .merge(
            Router::new()
                .route("/backups/export", post(security::backups::export))
                .route("/backups/inspect", post(security::backups::inspect))
                .route("/backups/import", post(security::backups::import))
                .layer(DefaultBodyLimit::max(
                    security::backups::MAX_PORTABLE_BACKUP_REQUEST_BYTES,
                ))
                .route_layer(middleware::from_fn_with_state(
                    state.clone(),
                    security::authentication::require_authenticated,
                )),
        )
        .merge(
            Router::new()
                .route(
                    "/profiles",
                    get(security::profiles::list).post(security::profiles::create),
                )
                .route("/profiles/dashboard", get(security::profiles::dashboard))
                .route("/profiles/search", post(security::profiles::search))
                .route(
                    "/profiles/{profile_id}",
                    get(security::profiles::get)
                        .put(security::profiles::update)
                        .delete(security::profiles::delete),
                )
                .route(
                    "/profiles/{profile_id}/favorite",
                    patch(security::profiles::set_favorite),
                )
                .route(
                    "/profiles/{profile_id}/photo",
                    get(security::profiles::photo),
                )
                .route_layer(middleware::from_fn_with_state(
                    state.clone(),
                    security::authentication::require_authenticated,
                )),
        )
        .merge(
            Router::new()
                .route(
                    "/profiles/{profile_id}/shares/preview",
                    post(security::shares::preview),
                )
                .route(
                    "/profiles/{profile_id}/shares",
                    post(security::shares::create),
                )
                .route("/shares/outgoing", get(security::shares::outgoing))
                .route("/shares/incoming", get(security::shares::incoming))
                .route(
                    "/shares/{share_id}/snapshot",
                    get(security::shares::read_snapshot),
                )
                .route("/shares/{share_id}/accept", post(security::shares::accept))
                .route(
                    "/shares/{share_id}/decline",
                    post(security::shares::decline),
                )
                .route("/shares/{share_id}/revoke", post(security::shares::revoke))
                .route(
                    "/shares/{share_id}/remove",
                    post(security::shares::remove_received),
                )
                .route(
                    "/shares/{share_id}/refresh",
                    post(security::shares::refresh),
                )
                .route_layer(middleware::from_fn_with_state(
                    state.clone(),
                    security::authentication::require_authenticated,
                )),
        )
        .route(
            "/me",
            get(security::session::me).route_layer(middleware::from_fn_with_state(
                state.clone(),
                security::authentication::require_authenticated,
            )),
        )
        .route("/logout", post(security::session::logout))
        .route(
            "/logout-all",
            post(security::session::logout_all).route_layer(middleware::from_fn_with_state(
                state.clone(),
                security::authentication::require_authenticated,
            )),
        )
        .route(
            "/vault/status",
            get(security::vault::status).route_layer(middleware::from_fn_with_state(
                state.clone(),
                security::authentication::require_authenticated,
            )),
        )
        .route(
            "/vault/unlock",
            post(security::vault::unlock).route_layer(middleware::from_fn_with_state(
                state.clone(),
                security::authentication::require_authenticated,
            )),
        )
        .route(
            "/vault/lock",
            post(security::vault::lock).route_layer(middleware::from_fn_with_state(
                state.clone(),
                security::authentication::require_authenticated,
            )),
        )
        .route(
            "/password/change",
            post(security::vault::change_password).route_layer(middleware::from_fn_with_state(
                state.clone(),
                security::authentication::require_authenticated,
            )),
        )
        .fallback(api_not_found)
        .method_not_allowed_fallback(api_method_not_allowed)
        .with_state(state.clone());

    crate::frontend::routes()
        .nest("/api", api)
        .layer(DefaultBodyLimit::max(state.config.max_request_body_bytes()))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            request_policy,
        ))
        .layer(middleware::from_fn_with_state(
            state.config.clone(),
            security_headers,
        ))
        .layer(middleware::from_fn(attach_client_address))
}

async fn attach_client_address(mut request: Request<Body>, next: Next) -> Response {
    let address = request
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ConnectInfo(address)| address.ip().to_string())
        .unwrap_or_else(|| "unknown-client".to_owned());
    request
        .extensions_mut()
        .insert(crate::security::abuse::ClientAddress(address));
    next.run(request).await
}

#[derive(Serialize)]
struct NotFoundResponse {
    error: NotFoundDetail,
}

#[derive(Serialize)]
struct NotFoundDetail {
    code: &'static str,
    message: &'static str,
}

async fn api_not_found() -> impl IntoResponse {
    (
        StatusCode::NOT_FOUND,
        Json(NotFoundResponse {
            error: NotFoundDetail {
                code: "not_found",
                message: "The requested API endpoint was not found.",
            },
        }),
    )
}

async fn api_method_not_allowed() -> ApiError {
    ApiError::new(
        StatusCode::METHOD_NOT_ALLOWED,
        "method_not_allowed",
        "The HTTP method is not supported for this endpoint.",
    )
}

async fn request_policy(
    State(state): State<AppState>,
    request: Request<Body>,
    next: Next,
) -> Response {
    let path = request.uri().path().to_owned();
    let is_api = path == "/api" || path.starts_with("/api/");
    let is_recovery = path.starts_with("/api/recovery/");
    let is_backup = path.starts_with("/api/backups/");
    if is_recovery && request.uri().query().is_some() {
        return ApiError::bad_request().into_response();
    }
    if is_backup && request.uri().query().is_some() {
        return ApiError::bad_request().into_response();
    }
    let is_mutation = !matches!(
        *request.method(),
        Method::GET | Method::HEAD | Method::OPTIONS
    );

    if is_api && is_mutation {
        if request
            .headers()
            .get("sec-fetch-site")
            .and_then(|value| value.to_str().ok())
            .is_some_and(|site| site.eq_ignore_ascii_case("cross-site"))
        {
            return ApiError::forbidden().into_response();
        }

        if is_recovery {
            let scheme = if state.config.cookie_secure() {
                "https://"
            } else {
                "http://"
            };
            let headers = request.headers();
            if headers.get_all(header::ORIGIN).iter().count() != 1
                || headers.get_all(header::HOST).iter().count() != 1
                || !headers
                    .get(header::ORIGIN)
                    .and_then(|v| v.to_str().ok())
                    .is_some_and(|origin| origin.starts_with(scheme))
            {
                return ApiError::forbidden().into_response();
            }
        }
        if let Some(origin) = request.headers().get(header::ORIGIN) {
            let Some(origin) = origin.to_str().ok() else {
                return ApiError::forbidden().into_response();
            };
            let host = request.headers().get(header::HOST);
            if !host
                .and_then(|value| value.to_str().ok())
                .is_some_and(|host| same_origin_host(origin, host))
            {
                return ApiError::forbidden().into_response();
            }
        }

        let binding = security::csrf::binding_for_mutation(&path, request.headers());
        if !security::csrf::validate_request(request.headers(), &state.csrf_secret[..], &binding) {
            return ApiError::forbidden().into_response();
        }
    }

    let (parts, body) = request.into_parts();
    let mut body_limit = state.config.max_request_body_bytes();
    if is_recovery {
        body_limit = body_limit.min(8192);
    } else if path == "/api/backups/inspect" || path == "/api/backups/import" {
        body_limit = security::backups::MAX_PORTABLE_BACKUP_REQUEST_BYTES;
    }
    let body = match to_bytes(body, body_limit).await {
        Ok(body) => body,
        Err(_) => return ApiError::payload_too_large().into_response(),
    };
    if is_api
        && is_mutation
        && !body.is_empty()
        && !parts
            .headers
            .get(CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .is_some_and(is_json_content_type)
    {
        return ApiError::unsupported_media_type().into_response();
    }

    next.run(Request::from_parts(parts, Body::from(body))).await
}

fn is_json_content_type(value: &str) -> bool {
    value
        .split(';')
        .next()
        .is_some_and(|media_type| media_type.trim().eq_ignore_ascii_case("application/json"))
}

fn same_origin_host(origin: &str, host: &str) -> bool {
    let Ok(uri) = origin.parse::<Uri>() else {
        return false;
    };
    let Some(scheme) = uri.scheme_str() else {
        return false;
    };
    if !matches!(scheme, "http" | "https")
        || uri.authority().is_none()
        || !matches!(uri.path(), "" | "/")
        || uri.query().is_some()
    {
        return false;
    }

    let Some(authority) = uri.authority() else {
        return false;
    };
    normalized_authority(authority.as_str(), scheme)
        .zip(normalized_authority(host, scheme))
        .is_some_and(|(origin_host, request_host)| origin_host == request_host)
}

fn normalized_authority(authority: &str, scheme: &str) -> Option<String> {
    if authority.is_empty()
        || authority.contains('@')
        || authority.contains('/')
        || authority.contains('?')
        || authority.contains('#')
    {
        return None;
    }

    let authority = authority.to_ascii_lowercase();
    let default_port = if scheme == "https" { ":443" } else { ":80" };
    Some(
        authority
            .strip_suffix(default_port)
            .unwrap_or(&authority)
            .to_owned(),
    )
}

async fn security_headers(
    state: axum::extract::State<crate::config::Config>,
    request: Request<Body>,
    next: Next,
) -> Response {
    let is_api = request.uri().path() == "/api" || request.uri().path().starts_with("/api/");
    let mut response = next.run(request).await;
    let is_html = response
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|content_type| content_type.starts_with("text/html"));
    let headers = response.headers_mut();

    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'; object-src 'none'",
        ),
    );
    headers.insert(
        header::HeaderName::from_static("permissions-policy"),
        HeaderValue::from_static("camera=(), microphone=(), geolocation=()"),
    );
    headers.insert(
        header::HeaderName::from_static("cross-origin-opener-policy"),
        HeaderValue::from_static("same-origin"),
    );

    if is_api || is_html {
        headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }

    if state.cookie_secure() {
        headers.insert(
            header::HeaderName::from_static("strict-transport-security"),
            HeaderValue::from_static("max-age=31536000; includeSubDomains"),
        );
    }

    response
}

#[cfg(test)]
mod tests {
    mod backups;
    mod profiles;
    mod recovery;
    mod shares;
    use super::*;
    use crate::{
        config::Config,
        db,
        repositories::accounts,
        security::csrf,
        security::vault_keys::{VaultKeyError, VaultKeyStore},
        security::{encryption, password, session::token_digest},
        state::AppState,
    };
    use argon2::{
        Algorithm, Argon2, Params, Version,
        password_hash::{PasswordHasher, SaltString, rand_core::OsRng},
    };
    use axum::{
        body::{Body, to_bytes},
        http::{Request, header},
    };
    use serde_json::{Value, json};
    use sqlx::SqlitePool;
    use std::{collections::HashMap, fs, path::PathBuf};
    use tower::ServiceExt;
    use uuid::Uuid;
    use zeroize::Zeroizing;

    struct TestApplication {
        router: Router,
        pool: SqlitePool,
        database_path: PathBuf,
        csrf_secret: std::sync::Arc<zeroize::Zeroizing<[u8; 32]>>,
        kdf_slots: std::sync::Arc<tokio::sync::Semaphore>,
        vault_keys: std::sync::Arc<VaultKeyStore>,
    }

    impl TestApplication {
        async fn new(max_body_bytes: usize) -> Self {
            let directory =
                std::env::temp_dir().join(format!("personavault-http-test-{}", Uuid::new_v4()));
            let database_path = directory.join("synthetic.sqlite3");
            let values = HashMap::from([
                (
                    "PERSONAVAULT_DATABASE_PATH".to_owned(),
                    database_path.to_string_lossy().into_owned(),
                ),
                (
                    "PERSONAVAULT_MAX_REQUEST_BODY_BYTES".to_owned(),
                    max_body_bytes.to_string(),
                ),
            ]);
            let config =
                Config::from_values(&values).expect("isolated test configuration should be valid");
            let pool = db::initialize(&config)
                .await
                .expect("isolated synthetic database should initialize");
            let state = AppState::new(pool.clone(), config);
            let csrf_secret = state.csrf_secret.clone();
            let kdf_slots = state.kdf_slots.clone();
            let vault_keys = state.vault_keys.clone();
            let router = build_router(state);

            Self {
                router,
                pool,
                database_path,
                csrf_secret,
                kdf_slots,
                vault_keys,
            }
        }

        async fn cleanup(&self) {
            self.pool.close().await;
            for suffix in ["", "-wal", "-shm"] {
                let mut path = self.database_path.as_os_str().to_owned();
                path.push(suffix);
                let _ = fs::remove_file(path);
            }
            if let Some(directory) = self.database_path.parent() {
                let _ = fs::remove_dir(directory);
            }
        }

        async fn send(&self, request: Request<Body>) -> Response {
            self.send_with_csrf(request, true).await
        }

        async fn send_without_csrf(&self, request: Request<Body>) -> Response {
            self.send_with_csrf(request, false).await
        }

        async fn send_with_csrf(&self, mut request: Request<Body>, attach: bool) -> Response {
            if attach
                && request.uri().path().starts_with("/api/")
                && !matches!(
                    *request.method(),
                    Method::GET | Method::HEAD | Method::OPTIONS
                )
            {
                let binding = csrf::binding_for_mutation(request.uri().path(), request.headers());
                let token = csrf::issue_token(&self.csrf_secret[..], &binding);
                request.headers_mut().append(
                    header::COOKIE,
                    format!("persona_csrf={token}")
                        .parse()
                        .expect("test CSRF cookie should be valid"),
                );
                request.headers_mut().insert(
                    "x-csrf-token",
                    token.parse().expect("test CSRF header should be valid"),
                );
            }
            self.router
                .clone()
                .oneshot(request)
                .await
                .expect("router should return a response")
        }
    }

    fn api_request(method: Method, path: &str, body: &str) -> Request<Body> {
        Request::builder()
            .method(method)
            .uri(path)
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::HOST, "127.0.0.1:8001")
            .header(header::ORIGIN, "http://127.0.0.1:8001")
            .body(Body::from(body.to_owned()))
            .expect("synthetic request should build")
    }

    fn authenticated_api_request(
        method: Method,
        path: &str,
        body: &str,
        cookie: &str,
    ) -> Request<Body> {
        Request::builder()
            .method(method)
            .uri(path)
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::HOST, "127.0.0.1:8001")
            .header(header::ORIGIN, "http://127.0.0.1:8001")
            .header(header::COOKIE, cookie)
            .body(Body::from(body.to_owned()))
            .expect("authenticated synthetic request should build")
    }

    async fn response_json(response: Response) -> Value {
        let bytes = to_bytes(response.into_body(), 1024 * 1024)
            .await
            .expect("response body should be bounded and readable");
        serde_json::from_slice(&bytes).expect("response should contain JSON")
    }

    #[test]
    fn origin_comparison_accepts_only_matching_http_origins() {
        assert!(same_origin_host("http://127.0.0.1:8001", "127.0.0.1:8001"));
        assert!(same_origin_host("http://localhost", "localhost:80"));
        assert!(same_origin_host(
            "https://vault.example:443",
            "vault.example"
        ));
        assert!(!same_origin_host(
            "https://attacker.example",
            "127.0.0.1:8001"
        ));
        assert!(!same_origin_host("null", "127.0.0.1:8001"));
        assert!(!same_origin_host(
            "http://127.0.0.1:8001/path",
            "127.0.0.1:8001"
        ));
    }

    #[test]
    fn content_type_validation_is_case_insensitive_and_rejects_other_types() {
        assert!(is_json_content_type("application/json"));
        assert!(is_json_content_type("Application/JSON; charset=utf-8"));
        assert!(!is_json_content_type("text/plain"));
        assert!(!is_json_content_type("application/x-www-form-urlencoded"));
    }

    #[tokio::test]
    async fn health_endpoint_and_security_headers_are_present() {
        let test_app = TestApplication::new(1024).await;
        let response = test_app
            .send(
                Request::builder()
                    .uri("/api/health")
                    .body(Body::empty())
                    .expect("health request should build"),
            )
            .await;

        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.headers()[header::CONTENT_SECURITY_POLICY],
            "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'; object-src 'none'"
        );
        assert_eq!(
            response.headers()[header::X_CONTENT_TYPE_OPTIONS],
            "nosniff"
        );
        assert_eq!(response.headers()[header::X_FRAME_OPTIONS], "DENY");
        assert_eq!(response.headers()[header::REFERRER_POLICY], "no-referrer");
        assert_eq!(response.headers()[CACHE_CONTROL], "no-store");
        let json = response_json(response).await;
        assert_eq!(json["status"], "ok");
        assert_eq!(json["database"], "connected");

        test_app.cleanup().await;
    }

    #[tokio::test]
    async fn csrf_tokens_are_required_for_mutations_and_issued_with_secure_cookie_attributes() {
        let test_app = TestApplication::new(4096).await;
        let csrf_response = test_app
            .send(
                Request::builder()
                    .uri("/api/csrf?scope=anonymous")
                    .body(Body::empty())
                    .expect("CSRF token request should build"),
            )
            .await;
        assert_eq!(csrf_response.status(), StatusCode::OK);
        let csrf_cookie = csrf_response.headers()[header::SET_COOKIE]
            .to_str()
            .expect("CSRF cookie should be valid");
        assert!(csrf_cookie.contains("persona_csrf="));
        assert!(csrf_cookie.contains("HttpOnly"));
        assert!(csrf_cookie.contains("SameSite=Strict"));
        assert_eq!(csrf_response.headers()[CACHE_CONTROL], "no-store");
        let csrf_json = response_json(csrf_response).await;
        assert!(csrf_json["csrf_token"].as_str().is_some());

        let response = test_app
            .send_without_csrf(api_request(
                Method::POST,
                "/api/register",
                &json!({
                    "username": "csrf_user",
                    "password": "synthetic-password-long-enough"
                })
                .to_string(),
            ))
            .await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        let account_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM accounts")
            .fetch_one(&test_app.pool)
            .await
            .unwrap();
        assert_eq!(account_count, 0);

        test_app.cleanup().await;
    }

    #[tokio::test]
    async fn api_validation_errors_are_structured_and_body_limits_apply() {
        let test_app = TestApplication::new(1024).await;

        let invalid = test_app
            .send(api_request(
                Method::POST,
                "/api/register",
                r#"{"username":"x","password":"short"}"#,
            ))
            .await;
        assert_eq!(invalid.status(), StatusCode::BAD_REQUEST);
        let invalid_json = response_json(invalid).await;
        assert_eq!(invalid_json["error"]["code"], "invalid_request");
        assert!(!invalid_json.to_string().contains("password"));

        let unsupported = test_app
            .send(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/register")
                    .header(header::CONTENT_TYPE, "text/plain")
                    .header(header::HOST, "127.0.0.1:8001")
                    .body(Body::from("not-json"))
                    .expect("invalid-content-type request should build"),
            )
            .await;
        assert_eq!(unsupported.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
        assert_eq!(
            response_json(unsupported).await["error"]["code"],
            "unsupported_media_type"
        );

        let large_body = json!({
            "username": "a".repeat(1200),
            "password": "synthetic-password-long-enough"
        })
        .to_string();
        let oversized = test_app
            .send(api_request(Method::POST, "/api/register", &large_body))
            .await;
        assert_eq!(oversized.status(), StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(
            response_json(oversized).await["error"]["code"],
            "payload_too_large"
        );

        test_app.cleanup().await;
    }

    #[tokio::test]
    async fn api_unknown_routes_and_methods_have_structured_errors() {
        let test_app = TestApplication::new(1024).await;
        let missing = test_app
            .send(
                Request::builder()
                    .uri("/api/not-a-route")
                    .body(Body::empty())
                    .expect("missing route request should build"),
            )
            .await;
        assert_eq!(missing.status(), StatusCode::NOT_FOUND);
        assert_eq!(response_json(missing).await["error"]["code"], "not_found");

        let wrong_method = test_app
            .send(
                Request::builder()
                    .method(Method::DELETE)
                    .uri("/api/health")
                    .body(Body::empty())
                    .expect("unsupported method request should build"),
            )
            .await;
        assert_eq!(wrong_method.status(), StatusCode::METHOD_NOT_ALLOWED);
        assert_eq!(
            response_json(wrong_method).await["error"]["code"],
            "method_not_allowed"
        );

        test_app.cleanup().await;
    }

    #[tokio::test]
    async fn cross_origin_mutations_are_rejected_before_account_creation() {
        let test_app = TestApplication::new(1024).await;
        let request = Request::builder()
            .method(Method::POST)
            .uri("/api/register")
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::HOST, "127.0.0.1:8001")
            .header(header::ORIGIN, "https://attacker.invalid")
            .body(Body::from(
                json!({
                    "username": "synthetic-user",
                    "password": "synthetic-password-long-enough"
                })
                .to_string(),
            ))
            .expect("cross-origin request should build");
        let response = test_app.send(request).await;

        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert_eq!(response_json(response).await["error"]["code"], "forbidden");
        let account_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM accounts")
            .fetch_one(&test_app.pool)
            .await
            .expect("synthetic account table should be queryable");
        assert_eq!(account_count, 0);

        test_app.cleanup().await;
    }

    #[tokio::test]
    async fn registration_login_session_and_logout_regression() {
        let test_app = TestApplication::new(4096).await;
        let credentials = json!({
            "username": "Foundation_User",
            "password": "synthetic-password-long-enough"
        })
        .to_string();

        let registration = test_app
            .send(api_request(Method::POST, "/api/register", &credentials))
            .await;
        assert_eq!(registration.status(), StatusCode::CREATED);
        let registration_json = response_json(registration).await;
        assert_eq!(registration_json["username"], "foundation_user");
        let recovery_key = registration_json["recovery_key"]
            .as_str()
            .expect("registration must deliver its one-time recovery key");
        assert_eq!(recovery_key.len(), 64);
        assert!(recovery_key.bytes().all(|byte| byte.is_ascii_hexdigit()));
        let account_id = registration_json["id"]
            .as_str()
            .expect("synthetic account id should be returned");
        let password_envelope = accounts::find_password_key_envelope(&test_app.pool, account_id)
            .await
            .unwrap()
            .expect("new accounts must receive a password-wrapped DEK");
        let recovery_envelope: Vec<u8> =
            sqlx::query_scalar("SELECT wrapped_key FROM recovery_envelopes WHERE account_id = ?")
                .bind(account_id)
                .fetch_one(&test_app.pool)
                .await
                .unwrap();
        assert_eq!(password_envelope.crypto_version, 1);
        assert_eq!(password_envelope.kdf_profile, 1);
        let recovery_key = Zeroizing::new(
            recovery_key
                .as_bytes()
                .as_chunks::<2>()
                .0
                .iter()
                .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
                .collect::<Vec<_>>(),
        );
        let from_password = crate::security::key_envelope::unwrap_data_key_with_password(
            &password_envelope.wrapped_key,
            "synthetic-password-long-enough",
            account_id,
        )
        .unwrap();
        let from_recovery =
            encryption::unwrap_key_from_recovery(&recovery_envelope, &recovery_key, account_id)
                .unwrap();
        assert_eq!(&from_password[..], &from_recovery[..]);

        let login = test_app
            .send(api_request(Method::POST, "/api/login", &credentials))
            .await;
        assert_eq!(login.status(), StatusCode::OK);
        assert_eq!(login.headers()[CACHE_CONTROL], "no-store");
        let set_cookie = login.headers()[header::SET_COOKIE]
            .to_str()
            .expect("session cookie should be valid");
        assert!(set_cookie.contains("HttpOnly"));
        assert!(set_cookie.contains("SameSite=Strict"));
        let cookie = set_cookie
            .split(';')
            .next()
            .expect("cookie pair should be present")
            .to_owned();
        let raw_token = cookie
            .strip_prefix("persona_session=")
            .expect("cookie should use the expected name")
            .to_owned();
        assert_eq!(raw_token.len(), 64);

        let stored_hash: String = sqlx::query_scalar("SELECT token_hash FROM sessions")
            .fetch_one(&test_app.pool)
            .await
            .expect("session digest should be stored");
        assert_ne!(stored_hash, raw_token);
        assert_eq!(stored_hash, token_digest(&raw_token));
        test_app
            .vault_keys
            .unlock(
                &stored_hash,
                account_id,
                &[0x42; 32],
                std::time::Duration::from_secs(3600),
                std::time::Duration::from_secs(1800),
            )
            .unwrap();

        let me = test_app
            .send(
                Request::builder()
                    .uri("/api/me")
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .expect("session request should build"),
            )
            .await;
        assert_eq!(me.status(), StatusCode::OK);
        assert_eq!(response_json(me).await["username"], "foundation_user");

        sqlx::query(
            "CREATE TRIGGER reject_synthetic_session_insert
             BEFORE INSERT ON sessions
             BEGIN SELECT RAISE(ABORT, 'synthetic session failure'); END",
        )
        .execute(&test_app.pool)
        .await
        .unwrap();
        let failed_rotation = test_app
            .send(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/login")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::HOST, "127.0.0.1:8001")
                    .header(header::ORIGIN, "http://127.0.0.1:8001")
                    .header(header::COOKIE, &cookie)
                    .body(Body::from(credentials.clone()))
                    .expect("synthetic failed rotation request should build"),
            )
            .await;
        assert_eq!(failed_rotation.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(
            response_json(failed_rotation).await["error"]["code"],
            "internal_error"
        );
        let old_session_after_rollback = test_app
            .send(
                Request::builder()
                    .uri("/api/me")
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .expect("old session rollback request should build"),
            )
            .await;
        assert_eq!(old_session_after_rollback.status(), StatusCode::OK);
        sqlx::query("DROP TRIGGER reject_synthetic_session_insert")
            .execute(&test_app.pool)
            .await
            .unwrap();

        let rotation = test_app
            .send(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/login")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::HOST, "127.0.0.1:8001")
                    .header(header::ORIGIN, "http://127.0.0.1:8001")
                    .header(header::COOKIE, &cookie)
                    .body(Body::from(credentials.clone()))
                    .expect("session rotation request should build"),
            )
            .await;
        assert_eq!(rotation.status(), StatusCode::OK);
        let rotated_cookie = rotation.headers()[header::SET_COOKIE]
            .to_str()
            .expect("rotated cookie should be valid")
            .split(';')
            .next()
            .expect("rotated cookie pair should be present")
            .to_owned();
        assert_ne!(rotated_cookie, cookie, "login must issue a fresh token");
        let rotated_token_hash = token_digest(
            rotated_cookie
                .strip_prefix("persona_session=")
                .expect("rotated cookie should have the expected name"),
        );
        assert_eq!(
            test_app
                .vault_keys
                .key_for_session(&stored_hash, account_id),
            Err(VaultKeyError::Locked),
            "session rotation must discard the old session's in-memory DEK"
        );
        let session_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM sessions")
            .fetch_one(&test_app.pool)
            .await
            .expect("rotated session count should be readable");
        assert_eq!(session_count, 1, "the prior session is revoked atomically");
        test_app
            .vault_keys
            .unlock(
                &rotated_token_hash,
                account_id,
                &[0x24; 32],
                std::time::Duration::from_secs(3600),
                std::time::Duration::from_secs(1800),
            )
            .unwrap();

        let old_session = test_app
            .send(
                Request::builder()
                    .uri("/api/me")
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .expect("old session request should build"),
            )
            .await;
        assert_eq!(old_session.status(), StatusCode::UNAUTHORIZED);

        let logout = test_app
            .send(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/logout")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::HOST, "127.0.0.1:8001")
                    .header(header::ORIGIN, "http://127.0.0.1:8001")
                    .header(header::COOKIE, &rotated_cookie)
                    .body(Body::from("{}"))
                    .expect("logout request should build"),
            )
            .await;
        assert_eq!(logout.status(), StatusCode::NO_CONTENT);
        assert_eq!(
            test_app
                .vault_keys
                .key_for_session(&rotated_token_hash, account_id),
            Err(VaultKeyError::Locked),
            "per-session logout must discard that session's in-memory DEK"
        );
        assert!(
            logout.headers()[header::SET_COOKIE]
                .to_str()
                .expect("logout cookie should be valid")
                .contains("Max-Age=0")
        );

        let unauthorized = test_app
            .send(
                Request::builder()
                    .uri("/api/me")
                    .header(header::COOKIE, &rotated_cookie)
                    .body(Body::empty())
                    .expect("expired-session request should build"),
            )
            .await;
        assert_eq!(unauthorized.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            response_json(unauthorized).await["error"]["code"],
            "unauthorized"
        );

        test_app.cleanup().await;
    }

    #[tokio::test]
    async fn vault_lifecycle_and_password_change_preserve_the_account_dek() {
        const OLD_PASSWORD: &str = "synthetic old account passphrase";
        const NEW_PASSWORD: &str = "synthetic replacement account passphrase";
        let test_app = TestApplication::new(4096).await;
        let registration = test_app
            .send(api_request(
                Method::POST,
                "/api/register",
                &json!({
                    "username": "vault-lifecycle-user",
                    "password": OLD_PASSWORD
                })
                .to_string(),
            ))
            .await;
        assert_eq!(registration.status(), StatusCode::CREATED);
        let registration_json = response_json(registration).await;
        let account_id = registration_json["id"].as_str().unwrap().to_owned();
        let recovery_key_text = registration_json["recovery_key"].as_str().unwrap();
        let recovery_key = Zeroizing::new(
            recovery_key_text
                .as_bytes()
                .as_chunks::<2>()
                .0
                .iter()
                .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
                .collect::<Vec<_>>(),
        );
        let recovery_envelope_before: Vec<u8> =
            sqlx::query_scalar("SELECT wrapped_key FROM recovery_envelopes WHERE account_id = ?")
                .bind(&account_id)
                .fetch_one(&test_app.pool)
                .await
                .unwrap();
        let data_key = encryption::unwrap_key_from_recovery(
            &recovery_envelope_before,
            &recovery_key,
            &account_id,
        )
        .unwrap();
        let encrypted_profile = crate::security::profile_encryption::encrypt_profile(
            &data_key[..],
            &account_id,
            "synthetic-existing-profile",
            b"synthetic profile bytes before password change",
        )
        .unwrap();
        sqlx::query(
            "INSERT INTO profiles (id, owner_id, ciphertext, nonce, crypto_version)
             VALUES (?, ?, ?, ?, ?)",
        )
        .bind("synthetic-existing-profile")
        .bind(&account_id)
        .bind(&encrypted_profile.ciphertext)
        .bind(encrypted_profile.nonce.as_slice())
        .bind(encrypted_profile.crypto_version)
        .execute(&test_app.pool)
        .await
        .unwrap();

        let login = test_app
            .send(api_request(
                Method::POST,
                "/api/login",
                &json!({
                    "username": "vault-lifecycle-user",
                    "password": OLD_PASSWORD
                })
                .to_string(),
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

        let status = test_app
            .send(authenticated_api_request(
                Method::GET,
                "/api/vault/status",
                "",
                &cookie,
            ))
            .await;
        assert_eq!(status.status(), StatusCode::OK);
        assert_eq!(response_json(status).await["vault_state"], "locked");

        let no_csrf = test_app
            .send_without_csrf(authenticated_api_request(
                Method::POST,
                "/api/vault/unlock",
                &json!({"password": OLD_PASSWORD}).to_string(),
                &cookie,
            ))
            .await;
        assert_eq!(no_csrf.status(), StatusCode::FORBIDDEN);

        let incorrect = test_app
            .send(authenticated_api_request(
                Method::POST,
                "/api/vault/unlock",
                r#"{"password":"incorrect synthetic password"}"#,
                &cookie,
            ))
            .await;
        assert_eq!(incorrect.status(), StatusCode::UNAUTHORIZED);
        let still_locked = test_app
            .send(authenticated_api_request(
                Method::GET,
                "/api/vault/status",
                "",
                &cookie,
            ))
            .await;
        assert_eq!(response_json(still_locked).await["vault_state"], "locked");

        let unlocked = test_app
            .send(authenticated_api_request(
                Method::POST,
                "/api/vault/unlock",
                &json!({"password": OLD_PASSWORD}).to_string(),
                &cookie,
            ))
            .await;
        assert_eq!(unlocked.status(), StatusCode::OK);
        let unlocked_json = response_json(unlocked).await;
        assert_eq!(unlocked_json["vault_state"], "unlocked");
        assert!(
            !unlocked_json.to_string().contains(
                &data_key[..]
                    .iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect::<String>()
            )
        );
        let unlocked_status = test_app
            .send(authenticated_api_request(
                Method::GET,
                "/api/vault/status",
                "",
                &cookie,
            ))
            .await;
        assert_eq!(
            response_json(unlocked_status).await["vault_state"],
            "unlocked"
        );

        let locked = test_app
            .send(authenticated_api_request(
                Method::POST,
                "/api/vault/lock",
                "{}",
                &cookie,
            ))
            .await;
        assert_eq!(locked.status(), StatusCode::OK);
        assert!(matches!(
            test_app.vault_keys.key_for_session(
                &token_digest(cookie.strip_prefix("persona_session=").unwrap()),
                &account_id
            ),
            Err(VaultKeyError::Locked)
        ));
        let relocked_status = test_app
            .send(authenticated_api_request(
                Method::GET,
                "/api/vault/status",
                "",
                &cookie,
            ))
            .await;
        assert_eq!(
            response_json(relocked_status).await["vault_state"],
            "locked"
        );

        let unlock_again = test_app
            .send(authenticated_api_request(
                Method::POST,
                "/api/vault/unlock",
                &json!({"password": OLD_PASSWORD}).to_string(),
                &cookie,
            ))
            .await;
        assert_eq!(unlock_again.status(), StatusCode::OK);

        let envelope_before_change =
            accounts::find_password_key_envelope(&test_app.pool, &account_id)
                .await
                .unwrap()
                .unwrap();
        let wrong_current = test_app
            .send(authenticated_api_request(
                Method::POST,
                "/api/password/change",
                &json!({
                    "current_password": "incorrect synthetic password",
                    "new_password": NEW_PASSWORD
                })
                .to_string(),
                &cookie,
            ))
            .await;
        assert_eq!(wrong_current.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            accounts::find_password_key_envelope(&test_app.pool, &account_id)
                .await
                .unwrap()
                .unwrap()
                .wrapped_key,
            envelope_before_change.wrapped_key
        );

        sqlx::query(
            "CREATE TRIGGER reject_synthetic_session_revocation
             BEFORE DELETE ON sessions
             BEGIN SELECT RAISE(ABORT, 'synthetic revoke failure'); END",
        )
        .execute(&test_app.pool)
        .await
        .unwrap();
        let rolled_back = test_app
            .send(authenticated_api_request(
                Method::POST,
                "/api/password/change",
                &json!({
                    "current_password": OLD_PASSWORD,
                    "new_password": NEW_PASSWORD
                })
                .to_string(),
                &cookie,
            ))
            .await;
        assert_eq!(rolled_back.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let still_current: String =
            sqlx::query_scalar("SELECT password_hash FROM accounts WHERE id = ?")
                .bind(&account_id)
                .fetch_one(&test_app.pool)
                .await
                .unwrap();
        assert!(matches!(
            password::verify_password(OLD_PASSWORD, &still_current),
            password::PasswordVerification::Valid { .. }
        ));
        assert_eq!(
            accounts::find_password_key_envelope(&test_app.pool, &account_id)
                .await
                .unwrap()
                .unwrap()
                .wrapped_key,
            envelope_before_change.wrapped_key
        );
        let still_active_sessions: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM sessions WHERE account_id = ?")
                .bind(&account_id)
                .fetch_one(&test_app.pool)
                .await
                .unwrap();
        assert_eq!(still_active_sessions, 1);
        assert!(
            test_app
                .vault_keys
                .is_unlocked(
                    &token_digest(cookie.strip_prefix("persona_session=").unwrap()),
                    &account_id
                )
                .unwrap()
        );
        sqlx::query("DROP TRIGGER reject_synthetic_session_revocation")
            .execute(&test_app.pool)
            .await
            .unwrap();

        let changed = test_app
            .send(authenticated_api_request(
                Method::POST,
                "/api/password/change",
                &json!({
                    "current_password": OLD_PASSWORD,
                    "new_password": NEW_PASSWORD
                })
                .to_string(),
                &cookie,
            ))
            .await;
        assert_eq!(changed.status(), StatusCode::NO_CONTENT);
        assert_eq!(changed.headers()[header::CACHE_CONTROL], "no-store");
        assert!(
            changed.headers()[header::SET_COOKIE]
                .to_str()
                .unwrap()
                .contains("Max-Age=0")
        );
        assert!(test_app.vault_keys.is_empty().unwrap());
        let session_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM sessions")
            .fetch_one(&test_app.pool)
            .await
            .unwrap();
        assert_eq!(session_count, 0);
        let recovery_envelope_after: Vec<u8> =
            sqlx::query_scalar("SELECT wrapped_key FROM recovery_envelopes WHERE account_id = ?")
                .bind(&account_id)
                .fetch_one(&test_app.pool)
                .await
                .unwrap();
        assert_eq!(recovery_envelope_after, recovery_envelope_before);

        let new_password_envelope =
            accounts::find_password_key_envelope(&test_app.pool, &account_id)
                .await
                .unwrap()
                .unwrap();
        assert_ne!(
            new_password_envelope.wrapped_key,
            envelope_before_change.wrapped_key
        );
        assert_eq!(
            crate::security::key_envelope::unwrap_data_key_with_password(
                &new_password_envelope.wrapped_key,
                OLD_PASSWORD,
                &account_id
            ),
            Err(crate::security::encryption::EncryptionError::AuthenticationFailed)
        );
        let recovered_after_change = crate::security::key_envelope::unwrap_data_key_with_password(
            &new_password_envelope.wrapped_key,
            NEW_PASSWORD,
            &account_id,
        )
        .unwrap();
        assert_eq!(&recovered_after_change[..], &data_key[..]);

        let (profile_nonce, profile_ciphertext, profile_version): (Vec<u8>, Vec<u8>, i64) =
            sqlx::query_as(
                "SELECT nonce, ciphertext, crypto_version FROM profiles
                 WHERE id = 'synthetic-existing-profile'",
            )
            .fetch_one(&test_app.pool)
            .await
            .unwrap();
        let profile_plaintext = crate::security::profile_encryption::decrypt_profile(
            &recovered_after_change[..],
            &account_id,
            "synthetic-existing-profile",
            profile_version,
            &profile_nonce,
            &profile_ciphertext,
        )
        .unwrap();
        assert_eq!(
            &profile_plaintext[..],
            b"synthetic profile bytes before password change"
        );

        let old_login = test_app
            .send(api_request(
                Method::POST,
                "/api/login",
                &json!({
                    "username": "vault-lifecycle-user",
                    "password": OLD_PASSWORD
                })
                .to_string(),
            ))
            .await;
        assert_eq!(old_login.status(), StatusCode::UNAUTHORIZED);
        let new_login = test_app
            .send(api_request(
                Method::POST,
                "/api/login",
                &json!({
                    "username": "vault-lifecycle-user",
                    "password": NEW_PASSWORD
                })
                .to_string(),
            ))
            .await;
        assert_eq!(new_login.status(), StatusCode::OK);
        let new_cookie = new_login.headers()[header::SET_COOKIE]
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_owned();
        let new_status = test_app
            .send(authenticated_api_request(
                Method::GET,
                "/api/vault/status",
                "",
                &new_cookie,
            ))
            .await;
        assert_eq!(response_json(new_status).await["vault_state"], "locked");
        let new_unlock = test_app
            .send(authenticated_api_request(
                Method::POST,
                "/api/vault/unlock",
                &json!({"password": NEW_PASSWORD}).to_string(),
                &new_cookie,
            ))
            .await;
        assert_eq!(new_unlock.status(), StatusCode::OK);

        let logout = test_app
            .send(authenticated_api_request(
                Method::POST,
                "/api/logout",
                "{}",
                &new_cookie,
            ))
            .await;
        assert_eq!(logout.status(), StatusCode::NO_CONTENT);
        let revoked = test_app
            .send(authenticated_api_request(
                Method::GET,
                "/api/me",
                "",
                &new_cookie,
            ))
            .await;
        assert_eq!(revoked.status(), StatusCode::UNAUTHORIZED);
        assert!(test_app.vault_keys.is_empty().unwrap());

        test_app.cleanup().await;
    }

    #[tokio::test]
    async fn legacy_recovery_only_account_requires_migration_without_key_replacement() {
        const PASSWORD: &str = "synthetic legacy account passphrase";
        let test_app = TestApplication::new(4096).await;
        let account_id = Uuid::new_v4().to_string();
        let data_key = Zeroizing::new(encryption::generate_key());
        let recovery_key = Zeroizing::new(encryption::generate_key());
        let recovery_envelope =
            encryption::wrap_key_for_recovery(&data_key[..], &recovery_key[..], &account_id)
                .unwrap();
        let password_hash = password::hash_password(PASSWORD).unwrap();
        accounts::create_with_recovery_envelope(
            &test_app.pool,
            &account_id,
            "synthetic-legacy-user",
            &password_hash,
            &recovery_envelope,
        )
        .await
        .unwrap();

        let login = test_app
            .send(api_request(
                Method::POST,
                "/api/login",
                &json!({
                    "username": "synthetic-legacy-user",
                    "password": PASSWORD
                })
                .to_string(),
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

        let status = test_app
            .send(authenticated_api_request(
                Method::GET,
                "/api/vault/status",
                "",
                &cookie,
            ))
            .await;
        let status_json = response_json(status).await;
        assert_eq!(status_json["vault_state"], "migration_required");

        let unlock = test_app
            .send(authenticated_api_request(
                Method::POST,
                "/api/vault/unlock",
                &json!({"password": PASSWORD}).to_string(),
                &cookie,
            ))
            .await;
        assert_eq!(unlock.status(), StatusCode::CONFLICT);
        assert_eq!(
            response_json(unlock).await["error"]["code"],
            "migration_required"
        );

        let preserved: Vec<u8> =
            sqlx::query_scalar("SELECT wrapped_key FROM recovery_envelopes WHERE account_id = ?")
                .bind(&account_id)
                .fetch_one(&test_app.pool)
                .await
                .unwrap();
        assert_eq!(preserved, recovery_envelope);
        assert!(
            accounts::find_password_key_envelope(&test_app.pool, &account_id)
                .await
                .unwrap()
                .is_none()
        );
        assert!(test_app.vault_keys.is_empty().unwrap());
        test_app.cleanup().await;
    }

    #[tokio::test]
    async fn corrupted_password_envelope_fails_closed_without_unlocking() {
        const PASSWORD: &str = "synthetic corrupt envelope passphrase";
        let test_app = TestApplication::new(4096).await;
        let credentials = json!({
            "username": "synthetic-corrupt-envelope",
            "password": PASSWORD
        })
        .to_string();
        assert_eq!(
            test_app
                .send(api_request(Method::POST, "/api/register", &credentials))
                .await
                .status(),
            StatusCode::CREATED
        );
        let account_id: String = sqlx::query_scalar("SELECT id FROM accounts LIMIT 1")
            .fetch_one(&test_app.pool)
            .await
            .unwrap();
        let mut wrapped_key: Vec<u8> = sqlx::query_scalar(
            "SELECT wrapped_key FROM password_key_envelopes WHERE account_id = ?",
        )
        .bind(&account_id)
        .fetch_one(&test_app.pool)
        .await
        .unwrap();
        let last = wrapped_key.len() - 1;
        wrapped_key[last] ^= 1;
        sqlx::query("UPDATE password_key_envelopes SET wrapped_key = ? WHERE account_id = ?")
            .bind(&wrapped_key)
            .bind(&account_id)
            .execute(&test_app.pool)
            .await
            .unwrap();

        let login = test_app
            .send(api_request(Method::POST, "/api/login", &credentials))
            .await;
        let cookie = login.headers()[header::SET_COOKIE]
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_owned();
        let unlock = test_app
            .send(authenticated_api_request(
                Method::POST,
                "/api/vault/unlock",
                &json!({"password": PASSWORD}).to_string(),
                &cookie,
            ))
            .await;
        assert_eq!(unlock.status(), StatusCode::CONFLICT);
        assert_eq!(
            response_json(unlock).await["error"]["code"],
            "vault_unavailable"
        );
        assert!(
            test_app.vault_keys.is_empty().unwrap(),
            "a tampered envelope must not populate the in-memory key store"
        );
        test_app.cleanup().await;
    }

    #[tokio::test]
    async fn concurrent_unlock_and_logout_cannot_restore_a_revoked_session_key() {
        const PASSWORD: &str = "synthetic concurrent unlock passphrase";
        let test_app = TestApplication::new(4096).await;
        let credentials = json!({
            "username": "synthetic-unlock-race",
            "password": PASSWORD
        })
        .to_string();
        assert_eq!(
            test_app
                .send(api_request(Method::POST, "/api/register", &credentials))
                .await
                .status(),
            StatusCode::CREATED
        );
        let login = test_app
            .send(api_request(Method::POST, "/api/login", &credentials))
            .await;
        let cookie = login.headers()[header::SET_COOKIE]
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_owned();

        let unlock_request = authenticated_api_request(
            Method::POST,
            "/api/vault/unlock",
            &json!({"password": PASSWORD}).to_string(),
            &cookie,
        );
        let logout_request = authenticated_api_request(Method::POST, "/api/logout", "{}", &cookie);
        let (unlock, logout) =
            tokio::join!(test_app.send(unlock_request), test_app.send(logout_request));
        assert!(
            unlock.status() == StatusCode::OK
                || unlock.status() == StatusCode::UNAUTHORIZED
                || unlock.status() == StatusCode::CONFLICT,
            "unlock should finish, observe revocation, or be canceled by lifecycle fencing"
        );
        assert_eq!(logout.status(), StatusCode::NO_CONTENT);
        let me = test_app
            .send(authenticated_api_request(
                Method::GET,
                "/api/me",
                "",
                &cookie,
            ))
            .await;
        assert_eq!(me.status(), StatusCode::UNAUTHORIZED);
        assert!(test_app.vault_keys.is_empty().unwrap());
        test_app.cleanup().await;
    }

    #[tokio::test]
    async fn concurrent_password_changes_cannot_overwrite_a_newer_credential() {
        const CURRENT: &str = "synthetic concurrent change current passphrase";
        const FIRST: &str = "synthetic concurrent change first passphrase";
        const SECOND: &str = "synthetic concurrent change second passphrase";
        let test_app = TestApplication::new(4096).await;
        let credentials = json!({
            "username": "synthetic-password-change-race",
            "password": CURRENT
        })
        .to_string();
        assert_eq!(
            test_app
                .send(api_request(Method::POST, "/api/register", &credentials))
                .await
                .status(),
            StatusCode::CREATED
        );
        let login = test_app
            .send(api_request(Method::POST, "/api/login", &credentials))
            .await;
        let cookie = login.headers()[header::SET_COOKIE]
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_owned();
        let first_request = authenticated_api_request(
            Method::POST,
            "/api/password/change",
            &json!({"current_password": CURRENT, "new_password": FIRST}).to_string(),
            &cookie,
        );
        let second_request = authenticated_api_request(
            Method::POST,
            "/api/password/change",
            &json!({"current_password": CURRENT, "new_password": SECOND}).to_string(),
            &cookie,
        );
        let (first, second) =
            tokio::join!(test_app.send(first_request), test_app.send(second_request));
        let statuses = [first.status(), second.status()];
        assert!(statuses.contains(&StatusCode::NO_CONTENT));
        assert!(
            statuses.contains(&StatusCode::CONFLICT)
                || statuses.contains(&StatusCode::UNAUTHORIZED)
        );
        assert_eq!(
            statuses
                .iter()
                .filter(|status| **status == StatusCode::NO_CONTENT)
                .count(),
            1
        );
        let final_account =
            accounts::find_by_username(&test_app.pool, "synthetic-password-change-race")
                .await
                .unwrap()
                .unwrap();
        let first_valid = matches!(
            password::verify_password(FIRST, &final_account.password_hash),
            password::PasswordVerification::Valid { .. }
        );
        let second_valid = matches!(
            password::verify_password(SECOND, &final_account.password_hash),
            password::PasswordVerification::Valid { .. }
        );
        assert!(first_valid ^ second_valid);
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM sessions")
            .fetch_one(&test_app.pool)
            .await
            .unwrap();
        assert_eq!(count, 0);
        assert!(test_app.vault_keys.is_empty().unwrap());
        test_app.cleanup().await;
    }

    #[tokio::test]
    async fn logout_all_revokes_every_account_session() {
        let test_app = TestApplication::new(4096).await;
        let credentials = json!({
            "username": "logout_all_user",
            "password": "synthetic-password-long-enough"
        })
        .to_string();
        assert_eq!(
            test_app
                .send(api_request(Method::POST, "/api/register", &credentials))
                .await
                .status(),
            StatusCode::CREATED
        );

        let mut cookies = Vec::new();
        for _ in 0..2 {
            let response = test_app
                .send(api_request(Method::POST, "/api/login", &credentials))
                .await;
            assert_eq!(response.status(), StatusCode::OK);
            cookies.push(
                response.headers()[header::SET_COOKIE]
                    .to_str()
                    .unwrap()
                    .split(';')
                    .next()
                    .unwrap()
                    .to_owned(),
            );
        }
        let session_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM sessions")
            .fetch_one(&test_app.pool)
            .await
            .unwrap();
        assert_eq!(session_count, 2);
        let account_id: String = sqlx::query_scalar("SELECT id FROM accounts LIMIT 1")
            .fetch_one(&test_app.pool)
            .await
            .unwrap();
        let session_hashes = cookies
            .iter()
            .map(|cookie| {
                token_digest(
                    cookie
                        .strip_prefix("persona_session=")
                        .expect("session cookie should have its expected name"),
                )
            })
            .collect::<Vec<_>>();
        for session_hash in &session_hashes {
            test_app
                .vault_keys
                .unlock(
                    session_hash,
                    &account_id,
                    &[0x42; 32],
                    std::time::Duration::from_secs(3600),
                    std::time::Duration::from_secs(1800),
                )
                .unwrap();
        }

        let logout_all = test_app
            .send(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/logout-all")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::HOST, "127.0.0.1:8001")
                    .header(header::ORIGIN, "http://127.0.0.1:8001")
                    .header(header::COOKIE, &cookies[1])
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await;
        assert_eq!(logout_all.status(), StatusCode::NO_CONTENT);
        let remaining_sessions: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM sessions")
            .fetch_one(&test_app.pool)
            .await
            .unwrap();
        assert_eq!(remaining_sessions, 0);
        assert!(test_app.vault_keys.is_empty().unwrap());

        for cookie in cookies {
            let response = test_app
                .send(
                    Request::builder()
                        .uri("/api/me")
                        .header(header::COOKIE, cookie)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await;
            assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        }

        test_app.cleanup().await;
    }

    #[tokio::test]
    async fn session_idle_timeout_slides_but_absolute_age_remains_a_cap() {
        let test_app = TestApplication::new(4096).await;
        let credentials = json!({
            "username": "session_idle_user",
            "password": "synthetic-password-long-enough"
        })
        .to_string();
        assert_eq!(
            test_app
                .send(api_request(Method::POST, "/api/register", &credentials))
                .await
                .status(),
            StatusCode::CREATED
        );
        let login = test_app
            .send(api_request(Method::POST, "/api/login", &credentials))
            .await;
        let cookie = login.headers()[header::SET_COOKIE]
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_owned();
        let account_id: String = sqlx::query_scalar("SELECT id FROM accounts LIMIT 1")
            .fetch_one(&test_app.pool)
            .await
            .unwrap();
        let session_hash = token_digest(cookie.strip_prefix("persona_session=").unwrap());
        test_app
            .vault_keys
            .unlock(
                &session_hash,
                &account_id,
                &[0x42; 32],
                std::time::Duration::from_secs(3600),
                std::time::Duration::from_secs(1800),
            )
            .unwrap();

        sqlx::query(
            "UPDATE sessions
             SET expires_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now', '+2 seconds')
             WHERE token_hash = ?",
        )
        .bind(token_digest(
            cookie.strip_prefix("persona_session=").unwrap(),
        ))
        .execute(&test_app.pool)
        .await
        .unwrap();

        let me = test_app
            .send(
                Request::builder()
                    .uri("/api/me")
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await;
        assert_eq!(me.status(), StatusCode::OK);
        let expiry: String = sqlx::query_scalar("SELECT expires_at FROM sessions")
            .fetch_one(&test_app.pool)
            .await
            .unwrap();
        let beyond_original_idle: i64 = sqlx::query_scalar(
            "SELECT julianday(?) > julianday(strftime('%Y-%m-%dT%H:%M:%fZ', 'now', '+30 seconds'))",
        )
        .bind(expiry)
        .fetch_one(&test_app.pool)
        .await
        .unwrap();
        assert_eq!(beyond_original_idle, 1);

        sqlx::query(
            "UPDATE sessions
             SET created_at = '2000-01-01T00:00:00.000Z',
                 expires_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now', '+60 seconds')",
        )
        .execute(&test_app.pool)
        .await
        .unwrap();
        let absolute_expired = test_app
            .send(
                Request::builder()
                    .uri("/api/me")
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await;
        assert_eq!(absolute_expired.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            test_app
                .vault_keys
                .key_for_session(&session_hash, &account_id),
            Err(VaultKeyError::Locked)
        );

        test_app.cleanup().await;
    }

    #[tokio::test]
    async fn registration_normalizes_unique_names_and_delivers_a_recovery_key_once() {
        let test_app = TestApplication::new(4096).await;
        let unicode_password = "🔐".repeat(64);
        let credentials = json!({
            "username": "  Mixed_Case-7  ",
            "password": unicode_password
        })
        .to_string();

        let too_short = test_app
            .send(api_request(
                Method::POST,
                "/api/register",
                &json!({"username":"short-user","password":"12345678901234"}).to_string(),
            ))
            .await;
        assert_eq!(too_short.status(), StatusCode::BAD_REQUEST);

        let registration = test_app
            .send(api_request(Method::POST, "/api/register", &credentials))
            .await;
        assert_eq!(registration.status(), StatusCode::CREATED);
        let registration_json = response_json(registration).await;
        assert_eq!(registration_json["username"], "mixed_case-7");
        let recovery_key = registration_json["recovery_key"]
            .as_str()
            .expect("successful registration returns the one-time recovery key");
        assert_eq!(recovery_key.len(), 64);
        assert!(recovery_key.bytes().all(|byte| byte.is_ascii_hexdigit()));
        assert!(!registration_json.to_string().contains(&"🔐".repeat(64)));

        let stored_password_hash: String =
            sqlx::query_scalar("SELECT password_hash FROM accounts WHERE username = ?")
                .bind("mixed_case-7")
                .fetch_one(&test_app.pool)
                .await
                .expect("synthetic password hash should be queryable");
        assert!(stored_password_hash.starts_with("$argon2id$v=19$m=19456,t=2,p=1$"));
        assert!(!stored_password_hash.contains(&"🔐".repeat(64)));

        let duplicate = test_app
            .send(api_request(
                Method::POST,
                "/api/register",
                &json!({
                    "username": "MIXED_CASE-7",
                    "password": "A different synthetic passphrase"
                })
                .to_string(),
            ))
            .await;
        assert_eq!(duplicate.status(), StatusCode::CONFLICT);
        let duplicate_json = response_json(duplicate).await;
        assert!(duplicate_json.get("recovery_key").is_none());

        let account_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM accounts")
            .fetch_one(&test_app.pool)
            .await
            .unwrap();
        let envelope_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM recovery_envelopes")
            .fetch_one(&test_app.pool)
            .await
            .unwrap();
        let sharing_key_count: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM account_sharing_keys")
                .fetch_one(&test_app.pool)
                .await
                .unwrap();
        assert_eq!(account_count, 1);
        assert_eq!(envelope_count, 1, "duplicate registration adds no envelope");
        assert_eq!(
            sharing_key_count, 1,
            "registration atomically creates one encrypted recipient-key envelope"
        );

        let login = test_app
            .send(api_request(
                Method::POST,
                "/api/login",
                &json!({"username":"MIXED_CASE-7","password":"🔐".repeat(64)}).to_string(),
            ))
            .await;
        assert_eq!(login.status(), StatusCode::OK);

        test_app.cleanup().await;
    }

    #[tokio::test]
    async fn registration_transaction_rolls_back_account_when_envelope_insert_fails() {
        let test_app = TestApplication::new(4096).await;
        sqlx::query(
            "CREATE TRIGGER reject_synthetic_password_envelope
             BEFORE INSERT ON password_key_envelopes
             BEGIN SELECT RAISE(ABORT, 'synthetic envelope failure'); END",
        )
        .execute(&test_app.pool)
        .await
        .unwrap();

        let id = Uuid::new_v4().to_string();
        let mut password_envelope = vec![0u8; 82];
        password_envelope[..4].copy_from_slice(b"PVPK");
        password_envelope[4] = 1;
        password_envelope[5] = 1;
        let result = accounts::create_with_key_envelopes(
            &test_app.pool,
            accounts::NewAccountKeyEnvelopes {
                account_id: &id,
                username: "rollback-user",
                password_hash: "synthetic-argon2id-hash",
                password_wrapped_key: &password_envelope,
                recovery_wrapped_key: b"synthetic-recovery-envelope",
                sharing_public_key: &[7u8; 32],
                sharing_private_key_envelope: b"synthetic-private-key-envelope",
            },
        )
        .await;
        assert!(result.is_err());

        let account_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM accounts WHERE id = ?")
            .bind(&id)
            .fetch_one(&test_app.pool)
            .await
            .unwrap();
        let envelope_count: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM recovery_envelopes WHERE account_id = ?")
                .bind(&id)
                .fetch_one(&test_app.pool)
                .await
                .unwrap();
        let password_envelope_count: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM password_key_envelopes WHERE account_id = ?")
                .bind(&id)
                .fetch_one(&test_app.pool)
                .await
                .unwrap();
        let sharing_key_count: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM account_sharing_keys WHERE account_id = ?")
                .bind(&id)
                .fetch_one(&test_app.pool)
                .await
                .unwrap();
        assert_eq!(account_count, 0);
        assert_eq!(envelope_count, 0);
        assert_eq!(password_envelope_count, 0);
        assert_eq!(sharing_key_count, 0);

        test_app.cleanup().await;
    }

    #[tokio::test]
    async fn login_failures_are_generic_for_unknown_and_existing_accounts() {
        let test_app = TestApplication::new(4096).await;
        let credentials = json!({
            "username": "enumeration-user",
            "password": "synthetic enumeration passphrase"
        })
        .to_string();
        let registration = test_app
            .send(api_request(Method::POST, "/api/register", &credentials))
            .await;
        assert_eq!(registration.status(), StatusCode::CREATED);
        let _ = response_json(registration).await;

        let existing_failure = test_app
            .send(api_request(
                Method::POST,
                "/api/login",
                &json!({
                    "username": "enumeration-user",
                    "password": "incorrect synthetic passphrase"
                })
                .to_string(),
            ))
            .await;
        let existing_status = existing_failure.status();
        let existing_body = response_json(existing_failure).await;

        let missing_failure = test_app
            .send(api_request(
                Method::POST,
                "/api/login",
                &json!({
                    "username": "missing-user",
                    "password": "incorrect synthetic passphrase"
                })
                .to_string(),
            ))
            .await;
        assert_eq!(missing_failure.status(), existing_status);
        assert_eq!(response_json(missing_failure).await, existing_body);

        sqlx::query("UPDATE accounts SET password_hash = ? WHERE username = ?")
            .bind("malformed synthetic stored hash")
            .bind("enumeration-user")
            .execute(&test_app.pool)
            .await
            .unwrap();
        let malformed_hash_failure = test_app
            .send(api_request(Method::POST, "/api/login", &credentials))
            .await;
        assert_eq!(malformed_hash_failure.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(response_json(malformed_hash_failure).await, existing_body);

        test_app.cleanup().await;
    }

    #[tokio::test]
    async fn login_throttling_applies_before_password_hash_work() {
        let test_app = TestApplication::new(4096).await;
        let credentials = json!({
            "username": "throttled-user",
            "password": "synthetic login attempt"
        })
        .to_string();

        for _ in 0..10 {
            let response = test_app
                .send(api_request(Method::POST, "/api/login", &credentials))
                .await;
            assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        }

        let limited = test_app
            .send(api_request(Method::POST, "/api/login", &credentials))
            .await;
        assert_eq!(limited.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(limited.headers()[header::RETRY_AFTER], "60");
        assert_eq!(
            response_json(limited).await["error"]["code"],
            "rate_limited"
        );

        test_app.cleanup().await;
    }

    #[tokio::test]
    async fn successful_login_upgrades_legacy_hashes_and_preserves_short_legacy_passwords() {
        let test_app = TestApplication::new(4096).await;
        let password = "legacy-short";
        let old_params = Params::new(8 * 1024, 1, 1, Some(32)).unwrap();
        let old_hasher = Argon2::new(Algorithm::Argon2id, Version::V0x13, old_params);
        let salt = SaltString::generate(&mut OsRng);
        let old_hash = old_hasher
            .hash_password(password.as_bytes(), &salt)
            .unwrap()
            .to_string();
        let account_id = Uuid::new_v4().to_string();
        let data_key = encryption::generate_key();
        let recovery_key = encryption::generate_key();
        let envelope =
            encryption::wrap_key_for_recovery(&data_key, &recovery_key, &account_id).unwrap();
        accounts::create_with_recovery_envelope(
            &test_app.pool,
            &account_id,
            "legacy-user",
            &old_hash,
            &envelope,
        )
        .await
        .unwrap();

        let login = test_app
            .send(api_request(
                Method::POST,
                "/api/login",
                &json!({"username":"legacy-user","password":password}).to_string(),
            ))
            .await;
        assert_eq!(login.status(), StatusCode::OK);

        let replacement_hash: String =
            sqlx::query_scalar("SELECT password_hash FROM accounts WHERE id = ?")
                .bind(&account_id)
                .fetch_one(&test_app.pool)
                .await
                .unwrap();
        assert_ne!(replacement_hash, old_hash);
        assert!(matches!(
            password::verify_password(password, &replacement_hash),
            password::PasswordVerification::Valid {
                needs_rehash: false
            }
        ));

        test_app.cleanup().await;
    }

    #[tokio::test]
    async fn concurrent_logins_issue_distinct_usable_sessions() {
        let test_app = TestApplication::new(4096).await;
        let credentials = json!({
            "username": "concurrent-user",
            "password": "synthetic concurrent login passphrase"
        })
        .to_string();
        let registration = test_app
            .send(api_request(Method::POST, "/api/register", &credentials))
            .await;
        assert_eq!(registration.status(), StatusCode::CREATED);
        let _ = response_json(registration).await;

        let request = || api_request(Method::POST, "/api/login", &credentials);
        let (first, second) = tokio::join!(test_app.send(request()), test_app.send(request()));
        assert_eq!(first.status(), StatusCode::OK);
        assert_eq!(second.status(), StatusCode::OK);
        let first_cookie = first.headers()[header::SET_COOKIE]
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_owned();
        let second_cookie = second.headers()[header::SET_COOKIE]
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_owned();
        assert_ne!(first_cookie, second_cookie);

        for cookie in [&first_cookie, &second_cookie] {
            let me = test_app
                .send(
                    Request::builder()
                        .uri("/api/me")
                        .header(header::COOKIE, cookie)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await;
            assert_eq!(me.status(), StatusCode::OK);
        }
        let session_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM sessions")
            .fetch_one(&test_app.pool)
            .await
            .unwrap();
        assert_eq!(session_count, 2);

        test_app.cleanup().await;
    }

    #[tokio::test]
    async fn expired_sessions_are_rejected_and_removed_on_next_issuance() {
        let test_app = TestApplication::new(4096).await;
        let credentials = json!({
            "username": "expiry-user",
            "password": "synthetic session expiry passphrase"
        })
        .to_string();
        let registration = test_app
            .send(api_request(Method::POST, "/api/register", &credentials))
            .await;
        assert_eq!(registration.status(), StatusCode::CREATED);
        let _ = response_json(registration).await;

        let login = test_app
            .send(api_request(Method::POST, "/api/login", &credentials))
            .await;
        assert_eq!(login.status(), StatusCode::OK);
        let cookie = login.headers()[header::SET_COOKIE]
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_owned();
        sqlx::query("UPDATE sessions SET expires_at = '2000-01-01T00:00:00.000Z'")
            .execute(&test_app.pool)
            .await
            .unwrap();

        let expired = test_app
            .send(
                Request::builder()
                    .uri("/api/me")
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await;
        assert_eq!(expired.status(), StatusCode::UNAUTHORIZED);

        let renewed = test_app
            .send(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/login")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::HOST, "127.0.0.1:8001")
                    .header(header::ORIGIN, "http://127.0.0.1:8001")
                    .header(header::COOKIE, &cookie)
                    .body(Body::from(credentials))
                    .unwrap(),
            )
            .await;
        assert_eq!(renewed.status(), StatusCode::OK);
        let session_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM sessions")
            .fetch_one(&test_app.pool)
            .await
            .unwrap();
        assert_eq!(session_count, 1);

        test_app.cleanup().await;
    }

    #[tokio::test]
    async fn bundled_assets_preserve_headers_and_only_serve_public_files() {
        let app = TestApplication::new(1024).await;
        for (uri, mime, cache) in [
            ("/", "text/html", "no-store"),
            ("/static/index.html", "text/html", "no-store"),
            ("/static/styles.css", "text/css", "no-cache"),
            ("/static/app.js?v=2", "text/javascript", "no-cache"),
            ("/app.js", "text/javascript", "no-cache"),
        ] {
            let request = Request::get(uri).body(Body::empty()).unwrap();
            let response = app.send(request).await;
            assert_eq!(response.status(), StatusCode::OK, "{uri}");
            let headers = response.headers();
            assert!(headers[CONTENT_TYPE].to_str().unwrap().starts_with(mime));
            assert_eq!(headers[CACHE_CONTROL], cache);
            assert_eq!(headers[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
            assert!(headers.contains_key(header::CONTENT_SECURITY_POLICY));
            let body = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
            assert!(!body.is_empty());
        }

        for uri in [
            "/static/tests/api.test.cjs",
            "/tests/browser-smoke.mjs",
            "/static/.env",
            "/static/missing.js",
        ] {
            let request = Request::get(uri).body(Body::empty()).unwrap();
            assert_eq!(app.send(request).await.status(), StatusCode::NOT_FOUND);
        }

        let head = Request::head("/static/api.js").body(Body::empty()).unwrap();
        let response = app.send(head).await;
        assert_eq!(response.status(), StatusCode::OK);
        assert!(to_bytes(response.into_body(), 0).await.unwrap().is_empty());
        let post = Request::post("/static/app.js").body(Body::empty()).unwrap();
        assert_eq!(
            app.send(post).await.status(),
            StatusCode::METHOD_NOT_ALLOWED
        );
        app.cleanup().await;
    }

    #[tokio::test]
    async fn static_frontend_is_served_from_the_application_router() {
        let test_app = TestApplication::new(1024).await;
        let response = test_app
            .send(
                Request::builder()
                    .uri("/")
                    .body(Body::empty())
                    .expect("frontend request should build"),
            )
            .await;
        assert_eq!(response.status(), StatusCode::OK);
        let body = to_bytes(response.into_body(), 1024 * 1024)
            .await
            .expect("frontend document should be bounded");
        let html = String::from_utf8(body.to_vec()).expect("frontend HTML should be UTF-8");
        assert!(html.contains("PERSONA Vault"));
        assert!(html.contains("recovery-key"));

        test_app.cleanup().await;
    }
}

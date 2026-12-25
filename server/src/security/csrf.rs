use crate::{error::ApiError, security::session, state::AppState};
use axum::{
    Json,
    extract::{Query, State},
    http::{HeaderMap, HeaderValue, header},
    response::{IntoResponse, Response},
};
use hmac::{Hmac, Mac};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::time::{SystemTime, UNIX_EPOCH};
use subtle::ConstantTimeEq;

type HmacSha256 = Hmac<Sha256>;

const COOKIE_NAME: &str = "persona_csrf";
const TOKEN_HEADER: &str = "x-csrf-token";
const TOKEN_VERSION: &str = "v1";
const TOKEN_TTL_SECONDS: u64 = 60 * 60;
const NONCE_LEN: usize = 32;
const MAC_LEN: usize = 32;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CsrfQuery {
    scope: Option<String>,
}

#[derive(Serialize)]
struct CsrfResponse {
    csrf_token: String,
}

/// Return a fresh token and matching host-only cookie. `scope=anonymous` is
/// used by login and registration; the default token is bound to the presented
/// session cookie, if any.
pub async fn get_csrf_token(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<CsrfQuery>,
) -> Result<Response, ApiError> {
    let binding = match query.scope.as_deref() {
        None | Some("session") => binding_for_session_cookie(&headers),
        Some("anonymous") => anonymous_binding(),
        Some(_) => return Err(ApiError::bad_request()),
    };
    let token = issue_token(&state.csrf_secret[..], &binding);
    let cookie = csrf_cookie(&token, state.config.cookie_secure());

    let mut response = Json(CsrfResponse { csrf_token: token }).into_response();
    response.headers_mut().insert(
        header::SET_COOKIE,
        HeaderValue::from_str(&cookie).map_err(|_| ApiError::internal())?,
    );
    Ok(response)
}

pub(crate) fn binding_for_mutation(path: &str, headers: &HeaderMap) -> Vec<u8> {
    if matches!(
        path,
        "/api/login" | "/api/register" | "/api/recovery/reset-password"
    ) {
        anonymous_binding()
    } else {
        binding_for_session_cookie(headers)
    }
}

pub(crate) fn validate_request(headers: &HeaderMap, secret: &[u8], binding: &[u8]) -> bool {
    let Some(cookie_token) = cookie_token(headers) else {
        return false;
    };
    let mut header_values = headers.get_all(TOKEN_HEADER).iter();
    let Some(header_value) = header_values.next() else {
        return false;
    };
    if header_values.next().is_some() {
        return false;
    }
    let Ok(header_token) = header_value.to_str() else {
        return false;
    };
    if cookie_token.len() != header_token.len()
        || cookie_token
            .as_bytes()
            .ct_eq(header_token.as_bytes())
            .unwrap_u8()
            != 1
    {
        return false;
    }

    verify_token(secret, binding, header_token)
}

pub(crate) fn issue_token(secret: &[u8], binding: &[u8]) -> String {
    let issued_at = current_unix_time();
    let mut nonce = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut nonce);
    let mac = token_mac(secret, binding, issued_at, &nonce);
    format!(
        "{TOKEN_VERSION}.{issued_at:016x}.{}.{}",
        encode_hex(&nonce),
        encode_hex(&mac)
    )
}

pub(crate) fn csrf_cookie(token: &str, secure: bool) -> String {
    let secure_attribute = if secure { "; Secure" } else { "" };
    format!(
        "{COOKIE_NAME}={token}; Path=/; HttpOnly; SameSite=Strict; Max-Age={TOKEN_TTL_SECONDS}{secure_attribute}"
    )
}

fn binding_for_session_cookie(headers: &HeaderMap) -> Vec<u8> {
    let Some(token) = session::session_token(headers) else {
        return anonymous_binding();
    };
    let digest = session::token_digest(&token);
    let mut binding = b"session:".to_vec();
    binding.extend_from_slice(digest.as_bytes());
    binding
}

fn anonymous_binding() -> Vec<u8> {
    b"anonymous".to_vec()
}

fn cookie_token(headers: &HeaderMap) -> Option<String> {
    let mut found: Option<String> = None;
    for value in headers.get_all(header::COOKIE) {
        let Ok(value) = value.to_str() else {
            return None;
        };
        for part in value.split(';') {
            let Some(token) = part.trim().strip_prefix("persona_csrf=") else {
                continue;
            };
            if found.is_some() || token.is_empty() || token.len() > 256 {
                return None;
            }
            found = Some(token.to_owned());
        }
    }
    found
}

fn verify_token(secret: &[u8], binding: &[u8], token: &str) -> bool {
    let mut fields = token.split('.');
    let (Some(version), Some(timestamp), Some(nonce_hex), Some(mac_hex), None) = (
        fields.next(),
        fields.next(),
        fields.next(),
        fields.next(),
        fields.next(),
    ) else {
        return false;
    };
    if version != TOKEN_VERSION
        || timestamp.len() != 16
        || nonce_hex.len() != NONCE_LEN * 2
        || mac_hex.len() != MAC_LEN * 2
    {
        return false;
    }
    let Ok(issued_at) = u64::from_str_radix(timestamp, 16) else {
        return false;
    };
    let Some(nonce) = decode_hex::<NONCE_LEN>(nonce_hex) else {
        return false;
    };
    let Some(expected_mac) = decode_hex::<MAC_LEN>(mac_hex) else {
        return false;
    };
    let now = current_unix_time();
    if issued_at > now || now - issued_at > TOKEN_TTL_SECONDS {
        return false;
    }

    let mut mac = match HmacSha256::new_from_slice(secret) {
        Ok(mac) => mac,
        Err(_) => return false,
    };
    mac.update(b"PERSONA-Vault:csrf-token:v1\0");
    mac.update(&(binding.len() as u64).to_be_bytes());
    mac.update(binding);
    mac.update(&issued_at.to_be_bytes());
    mac.update(&nonce);
    mac.verify_slice(&expected_mac).is_ok()
}

fn token_mac(
    secret: &[u8],
    binding: &[u8],
    issued_at: u64,
    nonce: &[u8; NONCE_LEN],
) -> [u8; MAC_LEN] {
    let mut mac = HmacSha256::new_from_slice(secret).expect("HMAC accepts keys of any length");
    mac.update(b"PERSONA-Vault:csrf-token:v1\0");
    mac.update(&(binding.len() as u64).to_be_bytes());
    mac.update(binding);
    mac.update(&issued_at.to_be_bytes());
    mac.update(nonce);
    mac.finalize().into_bytes().into()
}

fn current_unix_time() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_secs())
}

fn encode_hex(bytes: &[u8]) -> String {
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write;
        let _ = write!(output, "{byte:02x}");
    }
    output
}

fn decode_hex<const N: usize>(input: &str) -> Option<[u8; N]> {
    if input.len() != N * 2 {
        return None;
    }
    let mut output = [0u8; N];
    for (index, pair) in input.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let high = hex_nibble(pair[0])?;
        let low = hex_nibble(pair[1])?;
        output[index] = high << 4 | low;
    }
    Some(output)
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::{HeaderValue, header};

    const TEST_SECRET: &[u8] = &[0x42; 32];

    fn headers_with_token(token: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::COOKIE,
            HeaderValue::from_str(&format!("persona_csrf={token}")).unwrap(),
        );
        headers.insert(TOKEN_HEADER, HeaderValue::from_str(token).unwrap());
        headers
    }

    #[test]
    fn csrf_tokens_are_signed_and_bound_to_the_session_context() {
        let token = issue_token(TEST_SECRET, b"session:synthetic-session-hash");
        let headers = headers_with_token(&token);
        assert!(validate_request(
            &headers,
            TEST_SECRET,
            b"session:synthetic-session-hash"
        ));
        assert!(!validate_request(&headers, TEST_SECRET, b"anonymous"));

        let other_secret = &[0x24; 32];
        assert!(!validate_request(
            &headers,
            other_secret,
            b"session:synthetic-session-hash"
        ));
    }

    #[test]
    fn csrf_tokens_reject_tampering_and_duplicate_cookie_or_header_values() {
        let token = issue_token(TEST_SECRET, b"anonymous");
        let mut headers = headers_with_token(&token);
        headers.append(
            header::COOKIE,
            HeaderValue::from_str(&format!("persona_csrf={token}")).unwrap(),
        );
        assert!(!validate_request(&headers, TEST_SECRET, b"anonymous"));

        let mut headers = headers_with_token(&token);
        headers.append(TOKEN_HEADER, HeaderValue::from_static("duplicate"));
        assert!(!validate_request(&headers, TEST_SECRET, b"anonymous"));

        let mut tampered = token;
        let last = tampered.pop().unwrap();
        tampered.push(if last == '0' { '1' } else { '0' });
        let headers = headers_with_token(&tampered);
        assert!(!validate_request(&headers, TEST_SECRET, b"anonymous"));
    }

    #[test]
    fn login_and_registration_use_anonymous_scope() {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::COOKIE,
            HeaderValue::from_static(
                "persona_session=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            ),
        );
        assert_eq!(
            binding_for_mutation("/api/login", &headers),
            anonymous_binding()
        );
        assert_eq!(
            binding_for_mutation("/api/register", &headers),
            anonymous_binding()
        );
        assert_ne!(
            binding_for_mutation("/api/logout", &headers),
            anonymous_binding()
        );
    }

    #[test]
    fn csrf_cookie_is_http_only_and_host_only() {
        let cookie = csrf_cookie("synthetic-token", true);
        assert!(cookie.contains("Path=/"));
        assert!(cookie.contains("HttpOnly"));
        assert!(cookie.contains("SameSite=Strict"));
        assert!(cookie.contains("Secure"));
        assert!(!cookie.to_ascii_lowercase().contains("domain="));
    }
}

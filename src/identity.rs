//! Offline identity extraction ported from cc-switch `agy_account/identity.rs`.
//! Decodes local JWT `id_token` payload (no signature check, zero network calls)
//! or reads `id_token_email` written by agy 1.5+.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use serde::Deserialize;
use serde_json::Value;

#[derive(Debug, Default, Clone, Deserialize, PartialEq, Eq)]
pub struct IdentityClaims {
    pub sub: Option<String>,
    pub email: Option<String>,
    pub name: Option<String>,
    pub picture: Option<String>,
}

/// Decode Google `id_token` JWT payload offline. Requires non-empty `sub`.
pub fn decode_id_token(id_token: &str) -> Option<IdentityClaims> {
    let payload = id_token.split('.').nth(1)?;
    let bytes = URL_SAFE_NO_PAD.decode(payload.trim_end_matches('=')).ok()?;
    let claims: IdentityClaims = serde_json::from_slice(&bytes).ok()?;
    claims.sub.as_deref().filter(|sub| !sub.is_empty())?;
    Some(claims)
}

/// Stable account ID when `id_token` (`sub`) is absent (agy 1.5+ writes `id_token_email`).
pub fn email_account_id(email: &str) -> String {
    format!("email:{}", email.trim().to_ascii_lowercase())
}

pub fn refresh_token_of(credential: &Value) -> Option<&str> {
    credential
        .pointer("/token/refresh_token")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|token| !token.is_empty())
}

pub fn expiry_of(credential: &Value) -> Option<&str> {
    credential
        .pointer("/token/expiry")
        .and_then(Value::as_str)
        .filter(|v| !v.is_empty())
}

pub fn auth_method_of(credential: &Value) -> Option<&str> {
    credential
        .get("auth_method")
        .and_then(Value::as_str)
        .filter(|v| !v.is_empty())
}

/// Extract email from `id_token_email` (agy 1.5+) or fallback to decoded `id_token`.
pub fn live_email(credential: &Value) -> Option<String> {
    credential
        .get("id_token_email")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|email| !email.is_empty())
        .map(str::to_string)
        .or_else(|| {
            credential
                .get("id_token")
                .and_then(Value::as_str)
                .and_then(decode_id_token)
                .and_then(|claims| claims.email)
                .map(|email| email.trim().to_string())
                .filter(|email| !email.is_empty())
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn fake_jwt(claims: Value) -> String {
        format!(
            "e30.{}.sig",
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).unwrap())
        )
    }

    #[test]
    fn decodes_id_token_and_falls_back_to_id_token_email() {
        let jwt = fake_jwt(json!({"sub": "sub-1", "email": "Alice@Example.com", "name": "Alice"}));
        let claims = decode_id_token(&jwt).unwrap();
        assert_eq!(claims.sub.as_deref(), Some("sub-1"));
        assert_eq!(claims.email.as_deref(), Some("Alice@Example.com"));
        assert_eq!(claims.name.as_deref(), Some("Alice"));

        let agy15 = json!({
            "auth_method": "consumer",
            "id_token_email": "bob@example.com",
            "writer_id": "w-1",
            "token": {
                "access_token": "a",
                "refresh_token": "r-bob",
                "expires_in": 3600,
                "expiry": "2026-11-30T00:00:00Z",
                "token_type": "Bearer"
            }
        });
        assert_eq!(live_email(&agy15).as_deref(), Some("bob@example.com"));
        assert_eq!(email_account_id(" Bob@Example.com "), "email:bob@example.com");
        assert_eq!(refresh_token_of(&agy15), Some("r-bob"));
    }

    #[test]
    fn rejects_jwt_without_subject() {
        let jwt = fake_jwt(json!({"email": "no-sub@example.com"}));
        assert!(decode_id_token(&jwt).is_none());
    }
}

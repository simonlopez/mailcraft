//! Discovery-only checks for OAuth Public Clients (draft-ietf-mailmaint-oauth-public-08).
//! Never register a client, open an authorization page, or send a credential here.

use super::{MAX_XML, http, is_json, jmap_host};
use serde_json::Value;

/// Restrict the initial implementation to unambiguous HTTPS DNS URLs.
/// In particular, do not normalize an issuer's spelling before comparing it.
fn https(address: &str, issuer: bool) -> Option<http::Url> {
    if !address.starts_with("https://")
        || address.len() > 2048
        || !address.is_ascii()
        || address.contains(['#', '\\', '%'])
        || address.chars().any(|c| c.is_whitespace() || c.is_control())
        || (issuer && address.contains('?'))
    {
        return None;
    }
    let url = http::Url::parse(address).ok()?;
    jmap_host(&url.host)?;
    let path = url.path.split('?').next()?;
    if path.split('/').any(|part| matches!(part, "." | "..")) {
        return None;
    }
    Some(url)
}

/// RFC 8414 inserts the well-known path before the issuer path. OpenID Connect
/// discovery appends its own well-known path instead.
fn metadata_urls(issuer: &str) -> Option<[String; 2]> {
    let url = https(issuer, true)?;
    let path = url.path.strip_suffix('/').unwrap_or(&url.path);
    let origin = url.origin();
    Some([
        format!("{origin}/.well-known/oauth-authorization-server{path}"),
        format!("{origin}{path}/.well-known/openid-configuration"),
    ])
}

fn strings<'a>(document: &'a Value, key: &str) -> Option<Vec<&'a str>> {
    document.get(key)?.as_array()?.iter().map(Value::as_str).collect()
}

/// Mandatory properties of section 3.2 and endpoint checks in section 3.4.
/// Resource authorization, scopes for selected services and registration are
/// deliberately separate follow-up steps, not implied by this metadata check.
fn valid_metadata(issuer: &str, body: &[u8]) -> bool {
    if body.len() > MAX_XML {
        return false;
    }
    let Ok(document) = serde_json::from_slice::<Value>(body) else { return false };
    let includes = |key, wanted: &[&str]| strings(&document, key).is_some_and(|values| wanted.iter().all(|v| values.contains(v)));
    let endpoint = |key| document.get(key).and_then(Value::as_str).and_then(|address| https(address, false)).is_some();
    document.get("issuer").and_then(Value::as_str) == Some(issuer)
        && endpoint("registration_endpoint")
        && endpoint("authorization_endpoint")
        && endpoint("token_endpoint")
        && strings(&document, "scopes_supported").is_some()
        && includes("response_types_supported", &["code"])
        && includes("grant_types_supported", &["authorization_code", "refresh_token"])
        && includes("token_endpoint_auth_methods_supported", &["none"])
        && includes("code_challenge_methods_supported", &["S256"])
        && document.get("authorization_response_iss_parameter_supported").and_then(Value::as_bool) == Some(true)
        && (document.get("revocation_endpoint").is_none()
            || (endpoint("revocation_endpoint") && includes("revocation_endpoint_auth_methods_supported", &["none"])))
        && (document.get("protected_resources").is_none() || strings(&document, "protected_resources").is_some())
}

/// The transport callback sends a single TLS 1.3 GET without credentials.
/// Try OIDC only if the RFC 8414 response is unavailable/non-JSON, not if its
/// successful metadata fails issuer or mandatory-property validation.
fn metadata_available(issuer: &str, fetch: &mut impl FnMut(&str) -> Option<http::Response>) -> bool {
    let Some(urls) = metadata_urls(issuer) else { return false };
    for url in urls {
        if let Some(response) = fetch(&url)
            && response.status == 200
            && is_json(&response)
        {
            return valid_metadata(issuer, &response.body);
        }
    }
    false
}

pub(super) fn probe_advertisement(body: &[u8], fetch: &mut impl FnMut(&str) -> Option<http::Response>) -> Option<&'static str> {
    let document: Value = serde_json::from_slice(body).ok()?;
    let oauth = document.get("authentication")?.get("oauth-public")?;
    let issuer = oauth.get("issuer").and_then(Value::as_str);
    let username = oauth.get("usernameEndpoint").and_then(Value::as_str);
    if username.and_then(|url| https(url, false)).is_none() {
        return Some("invalid advertisement");
    }
    if issuer.and_then(metadata_urls).is_none() {
        return Some("invalid advertisement");
    }
    Some(if issuer.is_some_and(|issuer| metadata_available(issuer, fetch)) { "metadata validated" } else { "metadata unavailable or invalid" })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn metadata(issuer: &str) -> Value {
        json!({
            "issuer": issuer,
            "registration_endpoint": "https://auth.example.org/auth/register",
            "authorization_endpoint": "https://auth.example.org/login",
            "token_endpoint": "https://auth.example.org/auth/token",
            "scopes_supported": ["urn:ietf:params:oauth:scope:mail", "offline_access"],
            "response_types_supported": ["code"],
            "grant_types_supported": ["authorization_code", "refresh_token"],
            "token_endpoint_auth_methods_supported": ["none"],
            "code_challenge_methods_supported": ["S256"],
            "authorization_response_iss_parameter_supported": true,
            "protected_resources": ["https://mail.example.org/jmap", "mail.example.org"]
        })
    }

    fn response(value: &Value) -> http::Response {
        http::Response {
            status: 200,
            headers: vec![("Content-Type".into(), "application/json".into())],
            body: value.to_string().into_bytes(),
        }
    }

    #[test]
    fn constructs_both_well_known_paths_and_rejects_ambiguous_issuers() {
        assert_eq!(
            metadata_urls("https://auth.example.org/tenant").unwrap(),
            [
                "https://auth.example.org/.well-known/oauth-authorization-server/tenant",
                "https://auth.example.org/tenant/.well-known/openid-configuration"
            ]
        );
        for invalid in [
            "http://auth.example.org",
            "https://user@auth.example.org",
            "https://auth.example.org?tenant=x",
            "https://auth.example.org#x",
            "https://auth.example.org/a/../b",
            "https://auth.example.org/%2e",
        ] {
            assert!(metadata_urls(invalid).is_none());
        }
    }

    #[test]
    fn validates_exact_issuer_and_mandatory_public_client_properties() {
        let issuer = "https://auth.example.org";
        let good = metadata(issuer);
        let valid = |v: &Value| valid_metadata(issuer, v.to_string().as_bytes());
        assert!(valid(&good));
        for (key, value) in [
            ("issuer", json!("https://auth.example.org/")),
            ("token_endpoint", json!("http://auth.example.org/token")),
            ("registration_endpoint", json!(null)),
            ("response_types_supported", json!(["token"])),
            ("grant_types_supported", json!(["authorization_code"])),
            ("token_endpoint_auth_methods_supported", json!(["client_secret_basic"])),
            ("code_challenge_methods_supported", json!(["plain"])),
            ("authorization_response_iss_parameter_supported", json!(false)),
        ] {
            let mut bad = good.clone();
            bad[key] = value;
            assert!(!valid(&bad), "{key}");
        }
    }

    #[test]
    fn oidc_fallback_does_not_follow_redirects_or_bypass_invalid_metadata() {
        let issuer = "https://auth.example.org";
        let urls = metadata_urls(issuer).unwrap();
        let mut asked = Vec::new();
        assert!(metadata_available(issuer, &mut |url| {
            asked.push(url.to_string());
            if url == urls[0] {
                Some(http::Response { status: 302, headers: vec![("Location".into(), "https://other.example.org".into())], ..Default::default() })
            } else {
                assert_eq!(url, urls[1]);
                Some(response(&metadata(issuer)))
            }
        }));
        assert_eq!(asked, urls);
        let mut asked = 0;
        assert!(!metadata_available(issuer, &mut |_| {
            asked += 1;
            Some(response(&metadata("https://wrong.example.org")))
        }));
        assert_eq!(asked, 1);
    }
}

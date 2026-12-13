//! Native OAuth Public Client authorization-code flow (RFC 8252, RFC 9207).
//! Only explicit callers may start this flow. Account setup does not invoke it yet.

use super::{REQUEST_LINE_WAIT, Tokens, b64url, now_unix, pkce, query_params, random, request_line};
use crate::autoconfig::oauth_public::{Metadata, Registration};
use crate::http::{self, Request, Response, form, pct};
use crate::{NetError, Result};
use serde_json::Value;
use std::io::{ErrorKind, Write};
use std::net::TcpListener;
use std::time::{Duration, Instant};

/// A code accepted for this issuer and registration, consumed on exchange.
/// Never expose it or the PKCE verifier in a debug representation.
pub struct AuthorizationCode {
    token_url: String,
    client_id: String,
    redirect: String,
    code: String,
    verifier: String,
    scope: String,
}

impl AuthorizationCode {
    /// Exchange once, directly at the approved token endpoint over TLS 1.3.
    /// No client secret, redirects, or automatic retry.
    pub fn exchange(self) -> Result<Tokens> {
        self.exchange_with(http::send_pacc)
    }

    fn exchange_with(self, send: impl FnOnce(&Request) -> Result<Response>) -> Result<Tokens> {
        let fields = [
            ("grant_type", "authorization_code"),
            ("client_id", self.client_id.as_str()),
            ("redirect_uri", self.redirect.as_str()),
            ("code", self.code.as_str()),
            ("code_verifier", self.verifier.as_str()),
        ];
        let req = Request::post(&self.token_url, "application/x-www-form-urlencoded", form(&fields), 1 << 20).header("Accept", "application/json");
        tokens(&send(&req)?, &self.scope)
    }
}

/// A strict response parser: never include server-supplied descriptions or
/// token values in errors. This initial flow requires a renewable Bearer grant.
fn tokens(response: &Response, scope: &str) -> Result<Tokens> {
    let invalid = || NetError::Protocol("invalid OAuth public-client token response".into());
    if response.status >= 500 || response.status == 429 {
        return Err(NetError::Protocol(format!("OAuth token service unavailable (HTTP {})", response.status)));
    }
    if response.status != 200 {
        return Err(NetError::Auth(format!("OAuth code exchange refused (HTTP {})", response.status)));
    }
    let mut media = response.headers.iter().filter(|(k, _)| k.eq_ignore_ascii_case("Content-Type"));
    if !media.next().is_some_and(|(_, v)| v.split(';').next().is_some_and(|m| m.trim().eq_ignore_ascii_case("application/json")))
        || media.next().is_some()
        || response.body.len() > 1 << 20
    {
        return Err(invalid());
    }
    let doc: Value = serde_json::from_slice(&response.body).map_err(|_| invalid())?;
    if doc.get("error").is_some() || !doc.get("token_type").and_then(Value::as_str).is_some_and(|t| t.eq_ignore_ascii_case("Bearer")) {
        return Err(invalid());
    }
    let credential =
        |key| doc.get(key).and_then(Value::as_str).filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_graphic())).map(str::to_string);
    let access = credential("access_token").ok_or_else(invalid)?;
    let refresh = credential("refresh_token").ok_or_else(invalid)?;
    let expires = doc.get("expires_in").and_then(Value::as_u64).filter(|n| *n > 0).ok_or_else(invalid)?;
    let granted = doc.get("scope").and_then(Value::as_str).ok_or_else(invalid)?;
    if !scope.split_ascii_whitespace().all(|s| granted.split_ascii_whitespace().any(|g| g == s))
        || !granted.split_ascii_whitespace().all(|g| scope.split_ascii_whitespace().any(|s| s == g))
    {
        return Err(NetError::Refused("OAuth token scopes differ from the approved scopes".into()));
    }
    Ok(Tokens {
        access,
        refresh: Some(refresh),
        expires_at: now_unix().saturating_add(i64::try_from(expires.saturating_sub(60)).unwrap_or(i64::MAX)),
        granted: granted.into(),
        // The account identity still needs verification with the username endpoint.
        user: None,
    })
}

fn authorization_url(
    metadata: &Metadata,
    registration: &Registration,
    endpoints: &[&str],
    redirect: &str,
    state: &str,
    challenge: &str,
    login_hint: &str,
) -> Result<String> {
    if registration.issuer() != metadata.issuer() {
        return Err(NetError::Refused("OAuth registration belongs to another issuer".into()));
    }
    let resources = metadata.resource_indicators(endpoints)?;
    let auth = metadata.authorization_endpoint();
    // Reject existing queries until a general duplicate-safe query merger exists.
    if auth.contains('?') {
        return Err(NetError::Refused("OAuth authorization URL already has query parameters".into()));
    }
    let mut url = format!(
        "{auth}?response_type=code&client_id={}&redirect_uri={}&scope={}&state={}&code_challenge={}&code_challenge_method=S256",
        pct(registration.client_id()),
        pct(redirect),
        pct(registration.scope()),
        pct(state),
        pct(challenge)
    );
    for resource in resources {
        url.push_str("&resource=");
        url.push_str(&pct(&resource));
    }
    if registration.scope().split_ascii_whitespace().any(|s| s == "offline_access") {
        url.push_str("&prompt=consent");
    }
    if !login_hint.is_empty() {
        url.push_str("&login_hint=");
        url.push_str(&pct(login_hint));
    }
    Ok(url)
}

/// None is an unrelated request; a matching state with any invalid parameter
/// aborts the flow (including error responses from an unexpected issuer).
fn callback(line: &str, expected_state: &str, issuer: &str) -> Option<Result<String>> {
    let mut words = line.split_ascii_whitespace();
    let method = words.next()?;
    let target = words.next()?;
    let params = query_params(target);
    let count = |key: &str| params.iter().filter(|(k, _)| k == key).count();
    let get = |key: &str| params.iter().find(|(k, _)| k == key).map(|(_, v)| v.as_str());
    if !params.iter().any(|(key, value)| key == "state" && value == expected_state) {
        return None;
    }
    let invalid = || NetError::Auth("invalid OAuth authorization response; restart sign-in".into());
    if method != "GET"
        || !target.starts_with("/?")
        || target.contains('#')
        || count("state") != 1
        || count("iss") != 1
        || get("iss") != Some(issuer)
        || count("code") > 1
        || count("error") > 1
        || (get("code").is_some() && get("error").is_some())
    {
        return Some(Err(invalid()));
    }
    Some(match (get("code"), get("error")) {
        (Some(code), None) if !code.is_empty() && !code.chars().any(char::is_control) => Ok(code.to_string()),
        (None, Some(_)) => Err(NetError::Auth("OAuth authorization was refused or cancelled".into())),
        _ => Err(invalid()),
    })
}

/// Open the system browser through the supplied callback; the returned code is
/// bound to the exact issuer, registration and one-time PKCE verifier.
/// No token is obtained until the caller consumes it with exchange().
pub fn authorize(
    metadata: &Metadata,
    registration: &Registration,
    endpoints: &[&str],
    login_hint: &str,
    open: &mut dyn FnMut(&str) -> std::result::Result<(), String>,
    timeout: Duration,
) -> Result<AuthorizationCode> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let redirect = format!("http://127.0.0.1:{}/", listener.local_addr()?.port());
    let state = b64url(&random(32)?);
    let (verifier, challenge) = pkce()?;
    let url = authorization_url(metadata, registration, endpoints, &redirect, &state, &challenge, login_hint)?;
    open(&url).map_err(|_| NetError::Protocol("the system browser could not be opened".into()))?;
    listener.set_nonblocking(true)?;
    let deadline = Instant::now().checked_add(timeout).ok_or_else(|| NetError::Protocol("invalid OAuth timeout".into()))?;
    let code = loop {
        if Instant::now() >= deadline {
            return Err(NetError::Auth("OAuth authorization was not completed in time".into()));
        }
        let (sock, _) = match listener.accept() {
            Ok(s) => s,
            Err(e) if e.kind() == ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(100));
                continue;
            }
            Err(e) if matches!(e.kind(), ErrorKind::ConnectionAborted | ErrorKind::ConnectionReset | ErrorKind::Interrupted) => continue,
            Err(e) => return Err(e.into()),
        };
        let wait = REQUEST_LINE_WAIT.min(deadline.saturating_duration_since(Instant::now()));
        let Some(line) = request_line(&sock, wait) else { continue };
        let Some(result) = callback(&line, &state, metadata.issuer()) else {
            let _ = (&sock).write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
            continue;
        };
        let (status, page) = if result.is_ok() {
            ("200 OK", "Authorization received. Return to MailCraft to finish signing in.")
        } else {
            ("400 Bad Request", "Authorization failed. Return to MailCraft and restart sign-in.")
        };
        let _ = sock.set_write_timeout(Some(REQUEST_LINE_WAIT));
        let _ = (&sock).write_all(
            format!(
                "HTTP/1.1 {status}\r\nContent-Type: text/plain; charset=utf-8\r\nCache-Control: no-store\r\n\
                 Referrer-Policy: no-referrer\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{page}",
                page.len()
            )
            .as_bytes(),
        );
        break result?;
    };
    Ok(AuthorizationCode {
        token_url: metadata.token_endpoint().into(),
        client_id: registration.client_id().into(),
        redirect,
        code,
        verifier,
        scope: registration.scope().into(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn callback_ignores_strays_and_rejects_mixed_issuer_or_duplicate_parameters() {
        let issuer = "https://auth.example.org";
        let check = |query: &str| callback(&format!("GET /?{query} HTTP/1.1"), "good", issuer);
        assert!(check("state=other&code=bad").is_none());
        assert_eq!(check("state=good&iss=https%3A%2F%2Fauth.example.org&code=abc").unwrap().unwrap(), "abc");
        for query in [
            "state=good&code=abc",
            "state=good&iss=https://wrong.example.org&code=abc",
            "state=good&iss=https://auth.example.org/&code=abc",
            "state=good&state=other&iss=https://auth.example.org&code=abc",
            "state=good&iss=https://auth.example.org&iss=https://other.example.org&code=abc",
            "state=good&iss=https://auth.example.org&code=a&code=b",
            "state=good&iss=https://auth.example.org&code=abc&error=access_denied",
            "state=good&iss=https://wrong.example.org&error=access_denied",
            "state=good&iss=https://auth.example.org&error=access_denied",
        ] {
            assert!(check(query).unwrap().is_err(), "{query}");
        }
        assert!(callback("POST /?state=good&iss=https://auth.example.org&code=abc HTTP/1.1", "good", issuer).unwrap().is_err());
    }

    fn response(body: Value) -> Response {
        Response { status: 200, headers: vec![("Content-Type".into(), "application/json".into())], body: body.to_string().into_bytes() }
    }

    #[test]
    fn exchange_sends_only_one_code_and_verifier_to_the_bound_endpoint() {
        let grant = AuthorizationCode {
            token_url: "https://auth.example.org/token".into(),
            client_id: "client".into(),
            redirect: "http://127.0.0.1:12345/".into(),
            code: "code".into(),
            verifier: "verifier".into(),
            scope: "mail".into(),
        };
        let t = grant
            .exchange_with(|req| {
                assert_eq!(req.url, "https://auth.example.org/token");
                assert_eq!(req.method, "POST");
                let body = String::from_utf8_lossy(&req.body);
                assert!(body.contains("code_verifier=verifier") && body.contains("client_id=client"));
                assert!(!body.contains("client_secret"));
                Ok(response(json!({"access_token":"access","refresh_token":"refresh","token_type":"bearer","expires_in":3600,"scope":"mail"})))
            })
            .unwrap();
        assert_eq!(t.access, "access");
        assert_eq!(t.refresh.as_deref(), Some("refresh"));
    }

    #[test]
    fn rejects_dpop_missing_refresh_expiry_and_scope_changes() {
        let good = json!({"access_token":"access","refresh_token":"refresh","token_type":"Bearer","expires_in":3600,"scope":"mail"});
        assert!(tokens(&response(good.clone()), "mail").is_ok());
        for (key, value) in [
            ("token_type", json!("DPoP")),
            ("refresh_token", json!(null)),
            ("expires_in", json!(0)),
            ("scope", json!("mail extra")),
            ("scope", json!("")),
            ("access_token", json!("secret\nheader")),
        ] {
            let mut bad = good.clone();
            bad[key] = value;
            assert!(tokens(&response(bad), "mail").is_err(), "{key}");
        }
    }
}

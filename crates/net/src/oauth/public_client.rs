//! Native OAuth Public Client authorization-code flow (RFC 8252, RFC 9207).
//! Only explicit callers may start this flow. Account setup does not invoke it yet.

use super::{REQUEST_LINE_WAIT, Tokens, b64url, now_unix, pkce, query_params, random, request_line};
use crate::autoconfig::oauth_public::{Metadata, Registration, UsernameEndpoint};
use crate::http::{self, Request, Response, form, pct};
use crate::{NetError, Result};
use serde_json::Value;
use std::io::{ErrorKind, Write};
use std::net::TcpListener;
use std::time::{Duration, Instant};

mod http_bearer;
mod sasl;
mod saved;
mod shared;
pub(crate) use http_bearer::HttpBearer;
pub(crate) use sasl::bearer_refused;
pub use saved::SavedGrant;
pub use shared::SharedGrant;

/// Account provider marker for the native PACC OAuth Public Client profile.
pub const PROVIDER: &str = "public-client";

/// A code accepted for this issuer and registration, consumed on exchange.
/// Never expose it or the PKCE verifier in a debug representation.
pub struct AuthorizationCode {
    token_url: String,
    client_id: String,
    redirect: String,
    code: String,
    verifier: String,
    scope: String,
    identity: UsernameEndpoint,
    expected_user: Option<String>,
    resources: Vec<String>,
    account_binding: Option<String>,
}

/// A renewable grant bound to the exact client and token endpoint used for
/// authorization. Deliberately not Clone: refresh must be serialized by its owner.
pub struct Grant {
    token_url: String,
    client_id: String,
    scope: String,
    tokens: Tokens,
    identity: UsernameEndpoint,
    resources: Vec<String>,
    /// Local approval binding, stored atomically with each rotated refresh token.
    account_binding: Option<String>,
}

impl Grant {
    /// A snapshot for checking the account's stored refresh-only credential.
    pub(crate) fn saved(&self) -> Result<SavedGrant> {
        SavedGrant::from_tokens(self, &self.tokens)
    }

    #[cfg(test)]
    pub(crate) fn test_mail_grant() -> Self {
        use crate::autoconfig::oauth_public::MAIL;
        Self {
            token_url: "https://auth.example.org/token".into(),
            client_id: "client".into(),
            scope: MAIL.into(),
            identity: UsernameEndpoint::test_endpoint(),
            resources: vec!["https://mail.example.org/jmap".into(), "mail.example.org".into(), "smtp.example.org".into()],
            account_binding: None,
            tokens: Tokens {
                access: "access".into(),
                refresh: Some("refresh".into()),
                expires_at: i64::MAX,
                granted: MAIL.into(),
                user: Some("alice".into()),
            },
        }
    }

    #[cfg(test)]
    pub(crate) fn test_dav_grant(contacts: bool) -> Self {
        use crate::autoconfig::oauth_public::{CALENDARS, CONTACTS};

        let mut grant = Self::test_mail_grant();
        grant.scope.push(' ');
        grant.scope.push_str(CALENDARS);
        if contacts {
            grant.scope.push(' ');
            grant.scope.push_str(CONTACTS);
        }
        grant.tokens.granted = grant.scope.clone();
        grant.resources.extend(["https://mail.example.org/cal/".into(), "https://mail.example.org/card/".into()]);
        grant
    }

    /// Current tokens, published only once the refresh token has been persisted.
    /// The caller still needs to enforce identity and authorized resource checks.
    pub fn tokens(&self) -> &Tokens {
        &self.tokens
    }

    /// The caller persists the new versioned grant to the account's secret store.
    /// No new access token escapes this method until that operation succeeds.
    pub fn refresh(&mut self, persist: impl FnOnce(&SavedGrant) -> Result<()>) -> Result<()> {
        self.refresh_with(http::send_pacc_once, UsernameEndpoint::verify, persist)
    }

    fn refresh_with(
        &mut self,
        send: impl FnOnce(&Request) -> Result<Response>,
        verify: impl FnOnce(&UsernameEndpoint, &str) -> Result<String>,
        persist: impl FnOnce(&SavedGrant) -> Result<()>,
    ) -> Result<()> {
        let previous = self.tokens.refresh.as_deref().ok_or_else(|| NetError::Auth("OAuth authorization has no refresh token".into()))?;
        let fields = [("grant_type", "refresh_token"), ("client_id", self.client_id.as_str()), ("refresh_token", previous)];
        let req = Request::post(&self.token_url, "application/x-www-form-urlencoded", form(&fields), 1 << 20).header("Accept", "application/json");
        let mut next = tokens(&send(&req)?, &self.scope)?;
        let user = verify(&self.identity, &next.access)?;
        check_user(&user, self.tokens.user.as_deref())?;
        next.user = Some(user);
        let rotated = next.refresh.as_deref().ok_or_else(|| NetError::Protocol("missing rotated refresh token".into()))?;
        if rotated == previous {
            return Err(NetError::Protocol("OAuth Bearer refresh did not rotate its refresh token".into()));
        }
        // The authorization server may consider the old token superseded as
        // soon as it sees the new access token. Persist before exposing it.
        let saved = SavedGrant::from_tokens(self, &next)?;
        persist(&saved).map_err(|_| NetError::Refused("the new OAuth refresh token could not be stored securely".into()))?;
        self.tokens = next;
        Ok(())
    }
}

impl AuthorizationCode {
    /// Exchange once, directly at the approved token endpoint over TLS 1.3.
    /// No client secret, redirects, or automatic retry.
    pub fn exchange(self, persist: impl FnOnce(&SavedGrant) -> Result<()>) -> Result<Grant> {
        self.exchange_with(http::send_pacc_once, UsernameEndpoint::verify, persist)
    }

    /// Persist the exact local approval in the initial exchange itself,
    /// before the access token becomes available to the worker.
    pub(crate) fn exchange_for_account(
        mut self,
        account: &mailcraft_model::AccountConfig,
        persist: impl FnOnce(&SavedGrant) -> Result<()>,
    ) -> Result<Grant> {
        if self.expected_user.is_none() || self.expected_user != account.oauth_user {
            return Err(NetError::Auth("OAuth account identity has not been approved".into()));
        }
        self.account_binding = Some(saved::account_binding(account)?);
        self.exchange(persist)
    }

    fn exchange_with(
        self,
        send: impl FnOnce(&Request) -> Result<Response>,
        verify: impl FnOnce(&UsernameEndpoint, &str) -> Result<String>,
        persist: impl FnOnce(&SavedGrant) -> Result<()>,
    ) -> Result<Grant> {
        let fields = [
            ("grant_type", "authorization_code"),
            ("client_id", self.client_id.as_str()),
            ("redirect_uri", self.redirect.as_str()),
            ("code", self.code.as_str()),
            ("code_verifier", self.verifier.as_str()),
        ];
        let req = Request::post(&self.token_url, "application/x-www-form-urlencoded", form(&fields), 1 << 20).header("Accept", "application/json");
        let mut tokens = tokens(&send(&req)?, &self.scope)?;
        let user = verify(&self.identity, &tokens.access)?;
        check_user(&user, self.expected_user.as_deref())?;
        tokens.user = Some(user);
        let grant = Grant {
            token_url: self.token_url,
            client_id: self.client_id,
            scope: self.scope,
            tokens,
            identity: self.identity,
            resources: self.resources,
            account_binding: self.account_binding,
        };
        let saved = SavedGrant::from_tokens(&grant, &grant.tokens)?;
        persist(&saved).map_err(|_| NetError::Refused("the initial OAuth refresh token could not be stored securely".into()))?;
        Ok(grant)
    }
}

fn check_user(user: &str, expected: Option<&str>) -> Result<()> {
    if expected.is_some_and(|expected| expected != user) {
        return Err(NetError::Auth("OAuth authorization belongs to a different account".into()));
    }
    Ok(())
}

/// A strict response parser: never include server-supplied descriptions or
/// token values in errors. This initial flow requires a renewable Bearer grant.
fn tokens(response: &Response, scope: &str) -> Result<Tokens> {
    let invalid = || NetError::Protocol("invalid OAuth public-client token response".into());
    if response.status >= 500 || response.status == 429 {
        return Err(NetError::Protocol(format!("OAuth token service unavailable (HTTP {})", response.status)));
    }
    if response.status != 200 {
        let temporarily_unavailable = serde_json::from_slice::<Value>(&response.body)
            .ok()
            .is_some_and(|doc| doc.get("error").and_then(Value::as_str).is_some_and(|e| matches!(e, "server_error" | "temporarily_unavailable")));
        if temporarily_unavailable {
            return Err(NetError::Protocol("OAuth token service temporarily unavailable".into()));
        }
        return Err(NetError::Auth(format!("OAuth token request refused (HTTP {})", response.status)));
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
    identity: &UsernameEndpoint,
    expected_user: Option<&str>,
    login_hint: &str,
    open: &mut dyn FnMut(&str) -> std::result::Result<(), String>,
    timeout: Duration,
) -> Result<AuthorizationCode> {
    if identity.issuer() != metadata.issuer() || !metadata.permits_resource(identity.address()) {
        return Err(NetError::Refused("OAuth username endpoint does not belong to this issuer".into()));
    }
    let mut endpoints = endpoints.to_vec();
    endpoints.push(identity.address());
    let resources = metadata.resource_indicators(&endpoints)?;
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let redirect = format!("http://127.0.0.1:{}/", listener.local_addr()?.port());
    let state = b64url(&random(32)?);
    let (verifier, challenge) = pkce()?;
    let url = authorization_url(metadata, registration, &endpoints, &redirect, &state, &challenge, login_hint)?;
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
        identity: identity.clone(),
        expected_user: expected_user.map(str::to_string),
        resources,
        account_binding: None,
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
            identity: UsernameEndpoint::test_endpoint(),
            expected_user: Some("Alice@example.org".into()),
            account_binding: None,
            resources: vec!["https://mail.example.org/jmap".into()],
        };
        let mut stored = String::new();
        let t = grant
            .exchange_with(
                |req| {
                    assert_eq!(req.url, "https://auth.example.org/token");
                    assert_eq!(req.method, "POST");
                    let body = String::from_utf8_lossy(&req.body);
                    assert!(body.contains("code_verifier=verifier") && body.contains("client_id=client"));
                    assert!(!body.contains("client_secret"));
                    Ok(response(json!({"access_token":"access","refresh_token":"refresh","token_type":"bearer","expires_in":3600,"scope":"mail"})))
                },
                |_, _| Ok("Alice@example.org".into()),
                |refresh| {
                    stored = refresh.encode().unwrap();
                    Ok(())
                },
            )
            .unwrap();
        let saved = SavedGrant::decode(&stored).unwrap();
        assert_eq!(saved.refresh_token(), "refresh");
        assert!(!stored.contains("access_token") && !stored.contains("verifier"));
        assert_eq!(t.tokens().access, "access");
        assert_eq!(t.tokens().user.as_deref(), Some("Alice@example.org"));
        assert_eq!(t.tokens().refresh.as_deref(), Some("refresh"));
    }

    fn renewable() -> Grant {
        Grant {
            token_url: "https://auth.example.org/token".into(),
            client_id: "client".into(),
            scope: "mail".into(),
            identity: UsernameEndpoint::test_endpoint(),
            resources: vec!["https://mail.example.org/jmap".into()],
            account_binding: None,
            tokens: Tokens {
                user: Some("Alice@example.org".into()),
                ..tokens(
                    &response(json!({
                        "access_token":"old-access","refresh_token":"old-refresh","token_type":"Bearer","expires_in":3600,"scope":"mail"
                    })),
                    "mail",
                )
                .unwrap()
            },
        }
    }

    fn rotated(refresh: &str) -> Response {
        response(json!({
            "access_token":"new-access","refresh_token":refresh,"token_type":"Bearer","expires_in":3600,"scope":"mail"
        }))
    }

    #[test]
    fn refresh_requires_persistence_before_releasing_new_tokens() {
        let mut grant = renewable();
        let send = |req: &Request| {
            assert_eq!(req.url, "https://auth.example.org/token");
            let body = String::from_utf8_lossy(&req.body);
            assert!(body.contains("grant_type=refresh_token") && body.contains("refresh_token=old-refresh"));
            assert!(body.contains("client_id=client"));
            assert!(!body.contains("client_secret") && !body.contains("scope="));
            Ok(rotated("new-refresh"))
        };
        let result = grant.refresh_with(send, |_, _| Ok("Alice@example.org".into()), |_| Err(NetError::Refused("storage failed".into())));
        assert!(result.is_err());
        assert_eq!(grant.tokens().access, "old-access");
        assert_eq!(grant.tokens().refresh.as_deref(), Some("old-refresh"));

        let mut saved = None;
        grant
            .refresh_with(
                send,
                |_, _| Ok("Alice@example.org".into()),
                |refresh| {
                    saved = Some(refresh.refresh_token().to_string());
                    Ok(())
                },
            )
            .unwrap();
        assert_eq!(saved.as_deref(), Some("new-refresh"));
        assert_eq!(grant.tokens().access, "new-access");
        assert_eq!(grant.tokens().refresh.as_deref(), Some("new-refresh"));
        grant
            .refresh_with(
                |req| {
                    assert!(String::from_utf8_lossy(&req.body).contains("refresh_token=new-refresh"));
                    Ok(rotated("newer-refresh"))
                },
                |_, _| Ok("Alice@example.org".into()),
                |_| Ok(()),
            )
            .unwrap();
        assert_eq!(grant.tokens().refresh.as_deref(), Some("newer-refresh"));
    }

    #[test]
    fn changed_account_identity_never_reaches_secret_store() {
        let mut grant = renewable();
        let mut persisted = false;
        let result = grant.refresh_with(
            |_| Ok(rotated("new-refresh")),
            |_, _| Ok("alice@example.org".into()),
            |_| {
                persisted = true;
                Ok(())
            },
        );
        assert!(result.is_err());
        assert!(!persisted);
        assert_eq!(grant.tokens().user.as_deref(), Some("Alice@example.org"));
        assert_eq!(grant.tokens().access, "old-access");
    }

    #[test]
    fn non_rotating_refresh_never_reaches_secret_store() {
        let mut grant = renewable();
        let mut persisted = false;
        assert!(
            grant
                .refresh_with(
                    |_| Ok(rotated("old-refresh")),
                    |_, _| Ok("Alice@example.org".into()),
                    |_| {
                        persisted = true;
                        Ok(())
                    }
                )
                .is_err()
        );
        assert!(!persisted);
        assert_eq!(grant.tokens().access, "old-access");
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

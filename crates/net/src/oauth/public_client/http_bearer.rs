//! OAuth Public Client HTTP credentials restricted to a selected HTTPS resource.
//! Each request, including JMAP templates and DAV destination headers, is checked.

use super::{Grant, now_unix, sasl::valid_bearer};
use crate::autoconfig::oauth_public::resource_match;
use crate::http::{self, Request, Response};
use crate::{NetError, Result};

/// An in-memory credential for one selected HTTP resource, not a refresh grant.
/// A replacement grant must construct a new scoped client.
pub(crate) struct HttpBearer {
    resource: String,
    header: String,
    expires_at: i64,
}

fn denied() -> NetError {
    NetError::Refused("OAuth grant does not authorize this HTTP destination".into())
}

/// Query values can be encoded (e.g. JMAP push parameters). The path must still
/// meet the conservative unambiguous HTTPS subset used by resource_match.
fn resource_url(address: &str) -> Option<&str> {
    if !address.starts_with("https://")
        || address.len() > 8192
        || !address.is_ascii()
        || address.contains(['#', '\\'])
        || address.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return None;
    }
    let base = address.split('?').next()?;
    (!base.contains(';')).then_some(base)
}

impl Grant {
    pub(crate) fn http_bearer(&self, address: &str, required_scope: &str) -> Result<HttpBearer> {
        if self.tokens.expired()
            || self.tokens.user.is_none()
            || !self.scope.split_ascii_whitespace().any(|s| s == required_scope)
            || !self.tokens.granted.split_ascii_whitespace().any(|s| s == required_scope)
            || !valid_bearer(&self.tokens.access)
        {
            return Err(denied());
        }
        let base = resource_url(address).ok_or_else(denied)?;
        let resource = self
            .resources
            .iter()
            .filter_map(|entry| resource_match(entry, base).map(|length| (entry, length)))
            .max_by_key(|(_, length)| *length)
            .map(|(entry, _)| entry.clone())
            .ok_or_else(denied)?;
        Ok(HttpBearer { resource, header: format!("Bearer {}", self.tokens.access), expires_at: self.tokens.expires_at })
    }
}

impl HttpBearer {
    pub(crate) fn header_for(&self, address: &str) -> Result<&str> {
        if now_unix() >= self.expires_at || resource_url(address).and_then(|base| resource_match(&self.resource, base)).is_none() {
            return Err(denied());
        }
        Ok(&self.header)
    }

    pub(crate) fn send(&self, req: &Request) -> Result<Response> {
        self.send_with(req, http::send_pacc_once)
    }

    fn send_with(&self, req: &Request, send: impl FnOnce(&Request) -> Result<Response>) -> Result<Response> {
        let header = self.header_for(&req.url)?;
        let mut present = false;
        for (name, value) in &req.headers {
            if name.eq_ignore_ascii_case("Authorization") {
                if present || value != header {
                    return Err(denied());
                }
                present = true;
            } else if name.eq_ignore_ascii_case("Destination") {
                // WebDAV MOVE must not name a destination outside the approved resource.
                self.header_for(value)?;
            }
        }
        let resp = if present { send(req)? } else { send(&req.clone().header("Authorization", header))? };
        if matches!(resp.status, 301 | 302 | 303 | 307 | 308) {
            return Err(NetError::Refused("OAuth resource redirected; rediscover and approve the destination".into()));
        }
        if resp.status == 401 {
            return Err(NetError::Auth("the OAuth resource refused the access token".into()));
        }
        Ok(resp)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::autoconfig::oauth_public::{MAIL, UsernameEndpoint};
    use crate::oauth::Tokens;

    fn grant() -> Grant {
        Grant {
            token_url: "https://auth.example.org/token".into(),
            client_id: "client".into(),
            scope: MAIL.into(),
            identity: UsernameEndpoint::test_endpoint(),
            resources: vec!["https://mail.example.org/".into(), "https://mail.example.org/jmap".into(), "mail.example.org".into()],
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

    #[test]
    fn http_bearer_is_scoped_to_longest_selected_resource() {
        let mut grant = grant();
        let scoped = grant.http_bearer("https://mail.example.org/jmap/session", MAIL).unwrap();
        assert_eq!(scoped.header_for("https://mail.example.org/jmap/events?types=%2A").unwrap(), "Bearer access");
        for url in [
            "https://mail.example.org/jmap-other",
            "https://mail.example.org/dav/",
            "https://mail.example.org:444/jmap/",
            "https://evil.mail.example.org/jmap/",
            "http://mail.example.org/jmap/",
            "https://mail.example.org/jmap/../dav",
            "https://mail.example.org/jmap/%2e%2e/dav",
            "https://mail.example.org/jmap/..;x/dav",
        ] {
            assert!(scoped.header_for(url).is_err(), "{url}");
        }
        assert!(grant.http_bearer("https://mail.example.org/jmap", "contacts").is_err());
        grant.tokens.expires_at = 0;
        assert!(grant.http_bearer("https://mail.example.org/jmap", MAIL).is_err());
        grant.tokens.expires_at = i64::MAX;
        grant.resources = vec!["mail.example.org".into()];
        assert!(grant.http_bearer("https://mail.example.org/jmap", MAIL).is_err());
    }

    #[test]
    fn jmap_and_dav_constructors_reject_unapproved_grants_before_connecting() {
        use crate::protocols::{dav, jmap};
        let grant = grant();
        assert!(jmap::Client::connect_oauthbearer("https://evil.example.org/jmap", &grant).is_err());
        assert!(dav::Dav::oauthbearer(dav::Kind::Calendars, "https://mail.example.org/dav/", &grant).is_err());
        assert!(dav::Dav::oauthbearer(dav::Kind::Contacts, "https://mail.example.org/dav/", &grant).is_err());
    }

    #[test]
    fn http_bearer_rejects_replaced_headers_and_redirects_without_sending_again() {
        let scoped = grant().http_bearer("https://mail.example.org/jmap/session", MAIL).unwrap();
        let req = Request::get("https://mail.example.org/jmap/session", 1024);
        for req in [
            req.clone().header("Authorization", "Bearer replacement"),
            req.clone().header("Authorization", "Bearer access").header("authorization", "Bearer access"),
            req.clone().header("Destination", "https://mail.example.org/dav/"),
        ] {
            assert!(scoped.send_with(&req, |_| panic!("unapproved request sent")).is_err());
        }
        for status in [200, 307, 401] {
            let result = scoped.send_with(&req, |sent| {
                assert!(sent.headers.iter().any(|(k, v)| k == "Authorization" && v == "Bearer access"));
                Ok(Response { status, headers: vec![("Location".into(), "/jmap/other".into())], body: Vec::new() })
            });
            assert_eq!(result.is_ok(), status == 200);
        }
    }
}

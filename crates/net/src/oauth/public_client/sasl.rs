//! RFC 7628 OAUTHBEARER for explicitly selected PACC mail servers.

use super::Grant;
use crate::autoconfig::oauth_public::{MAIL, resource_match};
use crate::{NetError, Result};
use mailcraft_model::{Security, ServerConfig};

/// Never include an untrusted SASL challenge or server diagnostic in an error.
pub(crate) fn bearer_refused() -> NetError {
    NetError::Auth("the OAUTHBEARER sign-in was refused".into())
}

impl Grant {
    /// Bind the response to the verified identity, mail scope, a selected bare DNS
    /// resource and the standard implicit-TLS service port. The caller must also
    /// retain the user's approval of this exact service configuration.
    pub(crate) fn mail_bearer(&self, server: &ServerConfig, port: u16) -> Result<String> {
        if server.security != Security::Tls || server.port != port {
            return Err(NetError::Refused("OAuth mail requires the approved implicit TLS endpoint".into()));
        }
        if !self.resources.iter().any(|entry| resource_match(entry, &server.host).is_some())
            || server.host.starts_with("https://")
            || !self.scope.split_ascii_whitespace().any(|scope| scope == MAIL)
            || self.tokens.expired()
        {
            return Err(NetError::Refused("OAuth grant does not authorize this mail connection".into()));
        }
        let user = self.tokens.user.as_deref().ok_or_else(bearer_refused)?;
        initial_response(user, &self.tokens.access, &server.host, port)
    }
}

/// RFC 6750 Bearer credentials use b64token, with padding only at the end.
pub(super) fn valid_bearer(token: &str) -> bool {
    let value = token.trim_end_matches('=');
    !value.is_empty() && value.bytes().all(|b| b.is_ascii_alphanumeric() || b"-._~+/".contains(&b))
}

/// GS2 authzid escapes comma and equals.
/// Never allow control characters or another SASL key/value pair in the response.
fn initial_response(user: &str, token: &str, host: &str, port: u16) -> Result<String> {
    if user.is_empty()
        || !user.bytes().all(|b| (b'!'..=b'~').contains(&b))
        || !valid_bearer(token)
        || host.is_empty()
        || !host.bytes().all(|b| b.is_ascii_alphanumeric() || b".-".contains(&b))
    {
        return Err(bearer_refused());
    }
    let user = user.replace('=', "=3D").replace(',', "=2C");
    let response = format!("n,a={user},\x01host={host}\x01port={port}\x01auth=Bearer {token}\x01\x01");
    Ok(mailcraft_model::base64::encode(response.as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::autoconfig::oauth_public::UsernameEndpoint;
    use crate::oauth::Tokens;

    #[test]
    fn oauthbearer_gs2_and_bearer_syntax() {
        let ir = initial_response("a,b=c", "abc+/==", "mail.example.org", 993).unwrap();
        assert_eq!(crate::ews::unb64(&ir).unwrap(), b"n,a=a=2Cb=3Dc,\x01host=mail.example.org\x01port=993\x01auth=Bearer abc+/==\x01\x01");
        for token in ["", "=", "a=b", "a b", "a\x01host=evil", "a\r\n"] {
            assert!(initial_response("alice", token, "mail.example.org", 993).is_err());
        }
        assert!(initial_response("alice\x01", "token", "mail.example.org", 993).is_err());
        assert!(initial_response("alice", "token", "mail.example.org\r\n", 993).is_err());
    }

    #[test]
    fn mail_grant_requires_identity_scope_resource_expiry_and_tls() {
        let mut grant = Grant {
            token_url: "https://auth.example.org/token".into(),
            client_id: "client".into(),
            scope: MAIL.into(),
            identity: UsernameEndpoint::test_endpoint(),
            resources: vec!["mail.example.org".into()],
            account_binding: None,
            tokens: Tokens {
                access: "access".into(),
                refresh: Some("refresh".into()),
                expires_at: i64::MAX,
                granted: MAIL.into(),
                user: Some("alice".into()),
            },
        };
        let server = ServerConfig { host: "mail.example.org".into(), port: 993, security: Security::Tls };
        assert!(grant.mail_bearer(&server, 993).is_ok());
        assert!(grant.mail_bearer(&server, 995).is_err());
        assert!(grant.mail_bearer(&ServerConfig { security: Security::None, ..server.clone() }, 993).is_err());
        assert!(grant.mail_bearer(&ServerConfig { host: "evil.mail.example.org".into(), ..server.clone() }, 993).is_err());
        grant.resources = vec!["https://mail.example.org/".into()];
        assert!(grant.mail_bearer(&server, 993).is_err());
        grant.resources = vec!["mail.example.org".into()];
        grant.scope.clear();
        assert!(grant.mail_bearer(&server, 993).is_err());
        grant.scope = MAIL.into();
        grant.tokens.user = None;
        assert!(grant.mail_bearer(&server, 993).is_err());
        grant.tokens.user = Some("alice".into());
        grant.tokens.expires_at = 0;
        assert!(grant.mail_bearer(&server, 993).is_err());
    }
}

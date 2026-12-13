//! Credential-free JMAP discovery helpers shared by the native and browser transports.

use super::{CORE, MAIL, Value};

/// The only JMAP endpoint a browser can derive from an email address without DNS SRV.
/// Keep the address itself out of the request, and use the domain's ASCII DNS name.
pub fn well_known(email: &str) -> Option<String> {
    let (local, domain) = email.trim().rsplit_once('@')?;
    if local.is_empty() || local.contains('@') || email.trim().chars().any(|c| c.is_whitespace() || c.is_control()) {
        return None;
    }
    let host = crate::url::ascii_hostname(domain)?;
    if !host.contains('.') {
        return None;
    }
    Some(format!("https://{host}/.well-known/jmap"))
}

/// Recognize a mail server from its public JMAP capabilities, even when it
/// withholds account-specific properties until authentication (as Stalwart does).
/// The authenticated client still requires a usable mail account and service URLs.
pub fn looks_like_mail_session(body: &[u8]) -> bool {
    body.len() <= 1 << 20
        && serde_json::from_slice::<Value>(body).is_ok_and(|session| {
            let caps = session.get("capabilities");
            caps.and_then(|c| c.get(CORE)).is_some_and(Value::is_object) && caps.and_then(|c| c.get(MAIL)).is_some_and(Value::is_object)
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_domain_is_sent() {
        assert_eq!(well_known("alice+private@bücher.example").as_deref(), Some("https://xn--bcher-kva.example/.well-known/jmap"));
        for bad in ["@example.org", "alice@user@example.org", "alice@example.org/path", "alice@example.org:443", "alice@localhost"] {
            assert!(well_known(bad).is_none());
        }
    }

    #[test]
    fn only_mail_sessions_are_candidates() {
        assert!(!looks_like_mail_session(b"{}"));
        let session = serde_json::json!({"capabilities": {(CORE): {}, (MAIL): {}}, "apiUrl": "/api", "primaryAccounts": {(MAIL): "mail"}});
        assert!(looks_like_mail_session(session.to_string().as_bytes()));
        let public = serde_json::json!({"capabilities": {(CORE): {}, (MAIL): {}}});
        assert!(looks_like_mail_session(public.to_string().as_bytes()));
        let empty_accounts = serde_json::json!({"capabilities": {(CORE): {}, (MAIL): {}}, "accounts": {}, "primaryAccounts": {}});
        assert!(looks_like_mail_session(empty_accounts.to_string().as_bytes()));
        for invalid in [serde_json::json!({"capabilities": {(CORE): {}}}), serde_json::json!({"capabilities": {(CORE): {}, (MAIL): true}})] {
            assert!(!looks_like_mail_session(invalid.to_string().as_bytes()));
        }
    }
}

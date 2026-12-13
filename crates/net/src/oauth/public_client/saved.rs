//! Versioned refresh-only credentials. This record belongs in the secret store,
//! never in account configuration, the mail cache or debug output.

use super::{Grant, Metadata, Result, Tokens, UsernameEndpoint};
use crate::NetError;
use mailcraft_model::AccountConfig;
use serde::{Deserialize, Serialize};

const VERSION: u8 = 1;
const MAX_RECORD: usize = 1 << 20;

/// Exact approved grant binding and refresh token; no access token, PKCE
/// verifier, authorization code, or client secret is persisted.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SavedGrant {
    version: u8,
    issuer: String,
    token_url: String,
    identity_url: String,
    client_id: String,
    scope: String,
    resources: Vec<String>,
    username: String,
    refresh: String,
    // Older unbound records can be decoded, but cannot resume automatically.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    account_binding: Option<String>,
}

impl std::fmt::Debug for SavedGrant {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SavedGrant(<redacted>)")
    }
}

impl SavedGrant {
    pub(super) fn from_tokens(grant: &Grant, tokens: &Tokens) -> Result<Self> {
        let invalid = || NetError::Protocol("incomplete OAuth grant".into());
        Ok(Self {
            version: VERSION,
            issuer: grant.identity.issuer().into(),
            token_url: grant.token_url.clone(),
            identity_url: grant.identity.address().into(),
            client_id: grant.client_id.clone(),
            scope: grant.scope.clone(),
            resources: grant.resources.clone(),
            username: tokens.user.clone().ok_or_else(invalid)?,
            refresh: tokens.refresh.clone().ok_or_else(invalid)?,
            account_binding: grant.account_binding.clone(),
        })
    }

    /// Verify the local account approval before any automatic refresh request.
    pub(crate) fn matches_account(&self, account: &AccountConfig) -> Result<()> {
        if self.account_binding.as_deref() != Some(account_binding(account)?.as_str()) {
            return Err(NetError::Auth("stored OAuth account approval is missing or changed; sign in again".into()));
        }
        Ok(())
    }

    /// Only for an account-specific secret store.
    pub(crate) fn encode(&self) -> Result<String> {
        let encoded = serde_json::to_string(self).map_err(|_| NetError::Protocol("cannot encode OAuth credential".into()))?;
        if encoded.len() > MAX_RECORD {
            return Err(NetError::Refused("OAuth credential is too large to keep".into()));
        }
        Ok(encoded)
    }

    pub(crate) fn decode(secret: &str) -> Result<Self> {
        let invalid = || NetError::Auth("invalid stored OAuth authorization; sign in again".into());
        if secret.len() > MAX_RECORD {
            return Err(invalid());
        }
        let saved: Self = serde_json::from_str(secret).map_err(|_| invalid())?;
        let graphic = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_graphic());
        if saved.version != VERSION
            || !graphic(&saved.refresh)
            || !graphic(&saved.client_id)
            || !graphic(&saved.username)
            || saved.resources.is_empty()
            || saved.scope.is_empty()
        {
            return Err(invalid());
        }
        Ok(saved)
    }

    /// Resume with freshly validated and approved discovery, never with a
    /// token URL supplied only by the stored record. Exact configuration
    /// changes require authorization again. No expired token is published.
    pub fn resume(
        self,
        metadata: &Metadata,
        identity: &UsernameEndpoint,
        endpoints: &[&str],
        scopes: &[&str],
        username: &str,
        persist: impl FnOnce(&Self) -> Result<()>,
    ) -> Result<Grant> {
        let mut grant = self.restore(metadata, identity, endpoints, scopes, username)?;
        grant.refresh(persist)?;
        Ok(grant)
    }

    pub(crate) fn restore(
        self,
        metadata: &Metadata,
        identity: &UsernameEndpoint,
        endpoints: &[&str],
        scopes: &[&str],
        username: &str,
    ) -> Result<Grant> {
        let mut endpoints = endpoints.to_vec();
        endpoints.push(identity.address());
        let resources = metadata.resource_indicators(&endpoints)?;
        let scope = metadata.selected_scopes(scopes)?.join(" ");
        if self.issuer != metadata.issuer()
            || identity.issuer() != metadata.issuer()
            || self.token_url != metadata.token_endpoint()
            || self.identity_url != identity.address()
            || self.username != username
            || self.scope != scope
            || self.resources != resources
        {
            return Err(NetError::Auth("OAuth account binding changed; sign in again".into()));
        }
        Ok(Grant {
            token_url: metadata.token_endpoint().into(),
            client_id: self.client_id,
            scope,
            resources,
            account_binding: self.account_binding,
            identity: identity.clone(),
            tokens: Tokens { access: String::new(), refresh: Some(self.refresh), expires_at: 0, granted: String::new(), user: Some(self.username) },
        })
    }

    #[cfg(test)]
    pub(crate) fn refresh_token(&self) -> &str {
        &self.refresh
    }
}

/// Hash only the security-relevant local account selection, not the mail,
/// display settings, signatures or polling intervals. The version tag is
/// independent of the refresh-record serialization version.
pub(super) fn account_binding(account: &AccountConfig) -> Result<String> {
    let selection = (
        "mailcraft-public-client-approval-v1",
        (&account.id, &account.email, &account.username, &account.oauth, &account.oauth_user),
        (&account.jmap, account.jmap_tls13, &account.graph, &account.ews),
        (
            &account.imap,
            &account.pop,
            &account.smtp,
            &account.pacc_mail_tls13,
            account.sign_in,
            account.smtp_sign_in,
            &account.smtp_username,
        ),
        (&account.dav, &account.pacc_dav_tls13, &account.jmap_dav_fallback),
    );
    // Preserve the v1 approval hash of existing mail/DAV-only accounts.
    let bytes = if let Some(pim) = account.public_jmap_pim {
        serde_json::to_vec(&(selection, "jmap-pim", pim))
    } else {
        serde_json::to_vec(&selection)
    }
    .map_err(|_| NetError::Protocol("cannot encode OAuth account approval".into()))?;
    Ok(mailcraft_model::base64::encode(ring::digest::digest(&ring::digest::SHA256, &bytes).as_ref()))
}

impl Grant {
    /// Called only when the exact account selection has been explicitly
    /// approved. A previously bound grant cannot be moved to another account.
    pub(crate) fn bind_account(&mut self, account: &AccountConfig) -> Result<()> {
        let binding = account_binding(account)?;
        if self.account_binding.as_ref().is_some_and(|approved| approved != &binding) {
            return Err(NetError::Auth("OAuth account approval changed; sign in again".into()));
        }
        self.account_binding = Some(binding);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::autoconfig::oauth_public::MAIL;

    fn stored() -> SavedGrant {
        SavedGrant {
            version: VERSION,
            issuer: "https://auth.example.org".into(),
            token_url: "https://auth.example.org/token".into(),
            identity_url: "https://mail.example.org/jmap".into(),
            client_id: "client".into(),
            scope: MAIL.into(),
            resources: vec!["https://mail.example.org/jmap".into()],
            username: "Alice@example.org".into(),
            refresh: "refresh-secret".into(),
            account_binding: None,
        }
    }

    #[test]
    fn stored_account_approval_survives_rotation_and_rejects_changed_selection() {
        let mut account = AccountConfig {
            id: "a1".into(),
            email: "Alice@example.org".into(),
            oauth_user: Some("Alice@example.org".into()),
            jmap: Some("https://mail.example.org/jmap/session".into()),
            jmap_tls13: true,
            ..Default::default()
        };
        let mut grant = Grant::test_mail_grant();
        assert!(grant.saved().unwrap().matches_account(&account).is_err());
        grant.bind_account(&account).unwrap();
        let saved = SavedGrant::decode(&grant.saved().unwrap().encode().unwrap()).unwrap();
        assert!(saved.matches_account(&account).is_ok());
        account.name = "Display name".into();
        assert!(saved.matches_account(&account).is_ok());
        account.public_jmap_pim = Some((true, false));
        assert!(saved.matches_account(&account).is_err());
        assert!(grant.bind_account(&account).is_err());
        account.public_jmap_pim = None;
        assert!(saved.matches_account(&account).is_ok());
        account.jmap = Some("https://mail.example.org/jmap/other".into());
        assert!(saved.matches_account(&account).is_err());
        assert!(grant.bind_account(&account).is_err());
    }

    #[test]
    fn stored_grant_revalidates_exact_binding_before_refresh() {
        let metadata = Metadata::test_metadata();
        let identity = UsernameEndpoint::test_endpoint();
        let restore = |saved: SavedGrant, endpoints: &[&str], username: &str| saved.restore(&metadata, &identity, endpoints, &[MAIL], username);
        let endpoints = ["https://mail.example.org/jmap/session"];
        let secret = stored().encode().unwrap();
        let grant = restore(SavedGrant::decode(&secret).unwrap(), &endpoints, "Alice@example.org").unwrap();
        assert!(grant.tokens().expired());
        assert!(grant.tokens().access.is_empty());
        assert_eq!(grant.tokens().refresh.as_deref(), Some("refresh-secret"));
        assert!(!format!("{:?}", stored()).contains("refresh-secret"));
        assert!(restore(stored(), &endpoints, "alice@example.org").is_err());
        assert!(restore(stored(), &["other.example.org"], "Alice@example.org").is_err());
        let mut changed = stored();
        changed.token_url = "https://auth.example.org/another-token".into();
        assert!(restore(changed, &endpoints, "Alice@example.org").is_err());
        let mut changed = stored();
        changed.scope.push_str(" extra");
        assert!(restore(changed, &endpoints, "Alice@example.org").is_err());
    }

    #[test]
    fn invalid_or_future_record_versions_are_refused() {
        let mut saved = stored();
        saved.version = VERSION + 1;
        assert!(SavedGrant::decode(&saved.encode().unwrap()).is_err());
        assert!(SavedGrant::decode("{}").is_err());
        assert!(SavedGrant::decode(&"x".repeat(MAX_RECORD + 1)).is_err());
    }
}

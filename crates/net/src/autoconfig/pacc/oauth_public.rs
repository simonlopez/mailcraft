//! OAuth Public Client discovery and explicit native client registration.
//! Discovery never registers a client, opens a page, or sends a credential.

use super::{MAX_XML, http, is_json, jmap_host};
use crate::{NetError, Result};
use serde_json::{Value, json};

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
    Some([format!("{origin}/.well-known/oauth-authorization-server{path}"), format!("{origin}{path}/.well-known/openid-configuration")])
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

/// A validated authorization server. Its endpoints cannot be replaced by callers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Metadata {
    issuer: String,
    registration_endpoint: String,
    authorization_endpoint: String,
    token_endpoint: String,
    scopes: Vec<String>,
    protected_resources: Option<Vec<String>>,
}

impl Metadata {
    #[cfg(test)]
    pub(crate) fn test_metadata() -> Self {
        Self {
            issuer: "https://auth.example.org".into(),
            registration_endpoint: "https://auth.example.org/register".into(),
            authorization_endpoint: "https://auth.example.org/authorize".into(),
            token_endpoint: "https://auth.example.org/token".into(),
            scopes: vec![MAIL.into()],
            protected_resources: Some(vec!["https://mail.example.org/jmap".into(), "other.example.org".into()]),
        }
    }

    /// Resolve RFC 8414/OIDC metadata with TLS 1.3, without following redirects.
    pub fn discover(issuer: &str) -> Option<Self> {
        metadata_with(issuer, &mut |url| super::super::fetch_json(url, true))
    }

    pub fn issuer(&self) -> &str {
        &self.issuer
    }

    pub fn authorization_endpoint(&self) -> &str {
        &self.authorization_endpoint
    }

    pub fn token_endpoint(&self) -> &str {
        &self.token_endpoint
    }

    pub fn protected_resources(&self) -> Option<&[String]> {
        self.protected_resources.as_deref()
    }

    /// Select RFC 8707 resource indicators for the final discovered service URLs
    /// and bare mail hostnames (OAuth-public §5.2). Refuse an incomplete set.
    /// Without an explicit list, the registrable-domain rule needs a PSL;
    /// until that is implemented, fail closed instead of guessing a domain.
    pub fn resource_indicators(&self, endpoints: &[&str]) -> Result<Vec<String>> {
        let missing = || NetError::Refused("an OAuth service is not listed as a protected resource".into());
        let resources = self.protected_resources.as_deref().ok_or_else(missing)?;
        if endpoints.is_empty() {
            return Err(missing());
        }
        let mut selected = Vec::new();
        for endpoint in endpoints {
            let resource = resources
                .iter()
                .filter_map(|entry| resource_match(entry, endpoint).map(|length| (entry, length)))
                .max_by_key(|(_, length)| *length)
                .map(|(entry, _)| entry)
                .ok_or_else(missing)?;
            if !selected.contains(resource) {
                selected.push(resource.clone());
            }
        }
        Ok(selected)
    }

    /// Check the actual destination of a future authenticated request against
    /// the advertised resources, not just against the starting service URL.
    pub fn permits_resource(&self, endpoint: &str) -> bool {
        self.resource_indicators(&[endpoint]).is_ok()
    }

    /// Resolve the username endpoint without a credential, before approval.
    /// The caller supplies the URL from the digest-verified advertisement.
    pub fn username_endpoint(&self, address: &str) -> Result<UsernameEndpoint> {
        self.username_endpoint_with(address, http::send_pacc_once)
    }

    fn username_endpoint_with(&self, address: &str, mut send: impl FnMut(&http::Request) -> Result<http::Response>) -> Result<UsernameEndpoint> {
        let invalid = || NetError::Refused("invalid or unlisted OAuth username endpoint".into());
        let mut url = https(address, false).ok_or_else(invalid)?;
        for _ in 0..=http::MAX_REDIRECTS {
            let address = format!("{}{}", url.origin(), url.path);
            if !self.permits_resource(&address) {
                return Err(invalid());
            }
            let response = send(&http::Request::get(&address, MAX_XML).header("Accept", "application/json"))?;
            if let Some(next) = http::next_hop(&url, &response)? {
                url = https(&format!("{}{}", next.origin(), next.path), false).ok_or_else(invalid)?;
                continue;
            }
            if !matches!(response.status, 200 | 401) {
                return Err(NetError::Refused("OAuth username endpoint is unavailable".into()));
            }
            return Ok(UsernameEndpoint { issuer: self.issuer.clone(), address });
        }
        Err(NetError::Protocol("too many OAuth username endpoint redirects".into()))
    }

    /// The caller must explicitly choose and approve this server and services
    /// before invoking registration. No registration is done during discovery.
    pub fn register(&self, scopes: &[&str]) -> Result<Registration> {
        self.register_with(scopes, http::send_pacc_once)
    }

    fn register_with(&self, scopes: &[&str], send: impl FnOnce(&http::Request) -> Result<http::Response>) -> Result<Registration> {
        let scopes = self.selected_scopes(scopes)?;
        let payload = json!({
            "client_name": "MailCraft",
            "software_version": env!("CARGO_PKG_VERSION"),
            "redirect_uris": [LOOPBACK],
            "token_endpoint_auth_method": "none",
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
            "scope": scopes.join(" "),
            "dpop_bound_access_tokens": false
        });
        let request = http::Request::post(&self.registration_endpoint, "application/json", payload.to_string().into_bytes(), MAX_XML)
            .header("Accept", "application/json");
        let response = send(&request)?;
        registration_response(&response, &self.issuer, &scopes)
    }

    pub(crate) fn selected_scopes(&self, requested: &[&str]) -> Result<Vec<String>> {
        let mut selected = Vec::new();
        if requested.is_empty() {
            return Err(NetError::Refused("choose at least one OAuth service before registration".into()));
        }
        for scope in requested {
            if !matches!(*scope, MAIL | CALENDARS | CONTACTS) || !self.scopes.iter().any(|s| s == scope) {
                return Err(NetError::Refused("the authorization server does not offer a requested MailCraft service".into()));
            }
            if !selected.iter().any(|s: &String| s == scope) {
                selected.push((*scope).to_string());
            }
        }
        if self.scopes.iter().any(|s| s == "offline_access") {
            selected.push("offline_access".into());
        }
        Ok(selected)
    }
}

/// A credential-free, resolved identity endpoint belonging to a validated issuer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UsernameEndpoint {
    issuer: String,
    address: String,
}

impl UsernameEndpoint {
    #[cfg(test)]
    pub(crate) fn test_endpoint() -> Self {
        Self { issuer: "https://auth.example.org".into(), address: "https://mail.example.org/jmap".into() }
    }

    pub fn address(&self) -> &str {
        &self.address
    }

    pub fn issuer(&self) -> &str {
        &self.issuer
    }

    /// No authenticated redirects: a different final URL requires rediscovery.
    pub fn verify(&self, token: &str) -> Result<String> {
        self.verify_with(token, http::send_pacc_once)
    }

    fn verify_with(&self, token: &str, send: impl FnOnce(&http::Request) -> Result<http::Response>) -> Result<String> {
        if token.is_empty() || !token.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(NetError::Protocol("invalid OAuth access token".into()));
        }
        let req = http::Request::get(&self.address, MAX_XML).header("Accept", "application/json").header("Authorization", &format!("Bearer {token}"));
        let response = send(&req)?;
        let invalid = || NetError::Auth("could not determine the authorized account identity".into());
        if response.status != 200 || !is_json(&response) || response.body.len() > MAX_XML {
            return Err(invalid());
        }
        let doc: Value = serde_json::from_slice(&response.body).map_err(|_| invalid())?;
        // Until full NFC validation is available, accept the ASCII subset only.
        // Never normalize a server's username or compare it case-insensitively.
        doc.get("username")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_graphic()))
            .map(str::to_string)
            .ok_or_else(invalid)
    }
}

/// Match HTTP resource paths at segment boundaries and prefer the longest
/// matching path. Bare DNS names are for non-HTTP protocols only.
pub(crate) fn resource_match(entry: &str, endpoint: &str) -> Option<usize> {
    if endpoint.starts_with("https://") {
        let target = https(endpoint.split('#').next()?, false)?;
        let resource = https(entry, true)?;
        if !resource.host.eq_ignore_ascii_case(&target.host) || resource.port != target.port {
            return None;
        }
        let prefix = resource.path.trim_end_matches('/');
        let path = target.path.split('?').next()?;
        (path == prefix || path.strip_prefix(prefix).is_some_and(|tail| tail.starts_with('/'))).then_some(prefix.len())
    } else {
        let canonical = |host: &str| {
            if host.contains(['/', ':', '@', '?', '#']) || host.parse::<std::net::IpAddr>().is_ok() {
                return None;
            }
            jmap_host(host)
        };
        let resource = canonical(entry)?;
        let target = canonical(endpoint)?;
        resource.eq_ignore_ascii_case(&target).then_some(0)
    }
}

pub const MAIL: &str = "urn:ietf:params:oauth:scope:mail";
pub const CALENDARS: &str = "urn:ietf:params:oauth:scope:calendars";
pub const CONTACTS: &str = "urn:ietf:params:oauth:scope:contacts";

/// RFC 8252 loopback port is assigned at authorization time, not registration.
pub const LOOPBACK: &str = "http://127.0.0.1/";

/// Public client registration, not a credential or authorization grant.
#[derive(Clone, PartialEq, Eq)]
pub struct Registration {
    issuer: String,
    client_id: String,
    scope: String,
}

impl Registration {
    pub fn issuer(&self) -> &str {
        &self.issuer
    }

    pub fn client_id(&self) -> &str {
        &self.client_id
    }

    pub fn scope(&self) -> &str {
        &self.scope
    }
}

impl std::fmt::Debug for Registration {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Registration(<redacted>)")
    }
}

fn registration_response(response: &http::Response, issuer: &str, required: &[String]) -> Result<Registration> {
    let invalid = || NetError::Protocol("invalid OAuth public-client registration response".into());
    if response.status != 201 || !is_json(response) || response.body.len() > MAX_XML {
        return Err(NetError::Refused(format!("OAuth client registration did not succeed (HTTP {})", response.status)));
    }
    let doc: Value = serde_json::from_slice(&response.body).map_err(|_| invalid())?;
    let client_id = doc
        .get("client_id")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty() && s.len() <= 8192 && s.bytes().all(|b| b.is_ascii_graphic()))
        .ok_or_else(invalid)?;
    let scope = doc.get("scope").and_then(Value::as_str).ok_or_else(invalid)?;
    let includes = |key, wanted: &[&str]| strings(&doc, key).is_some_and(|values| wanted.iter().all(|v| values.contains(v)));
    if !includes("redirect_uris", &[LOOPBACK])
        || !includes("grant_types", &["authorization_code", "refresh_token"])
        || !includes("response_types", &["code"])
        || doc.get("token_endpoint_auth_method").and_then(Value::as_str) != Some("none")
        || doc.get("dpop_bound_access_tokens").is_some_and(|v| v.as_bool() != Some(false))
        || !required.iter().all(|s| scope.split_ascii_whitespace().any(|v| v == s))
    {
        return Err(invalid());
    }
    // Never use a returned client_secret or registration access token. Do not
    // request any additional scope merely because the server registered it.
    Ok(Registration { issuer: issuer.into(), client_id: client_id.into(), scope: required.join(" ") })
}

/// Try OIDC only if RFC 8414 is unavailable/non-JSON, not if the successful
/// metadata fails issuer or mandatory-property validation.
fn metadata_with(issuer: &str, fetch: &mut impl FnMut(&str) -> Option<http::Response>) -> Option<Metadata> {
    for url in metadata_urls(issuer)? {
        if let Some(response) = fetch(&url)
            && response.status == 200
            && is_json(&response)
        {
            if !valid_metadata(issuer, &response.body) {
                return None;
            }
            let doc: Value = serde_json::from_slice(&response.body).ok()?;
            let endpoint = |key| doc.get(key).and_then(Value::as_str).map(str::to_string);
            let list = |key| strings(&doc, key).map(|values| values.into_iter().map(str::to_string).collect());
            return Some(Metadata {
                issuer: issuer.into(),
                registration_endpoint: endpoint("registration_endpoint")?,
                authorization_endpoint: endpoint("authorization_endpoint")?,
                token_endpoint: endpoint("token_endpoint")?,
                scopes: list("scopes_supported")?,
                protected_resources: list("protected_resources"),
            });
        }
    }
    None
}

fn metadata_available(issuer: &str, fetch: &mut impl FnMut(&str) -> Option<http::Response>) -> bool {
    metadata_with(issuer, fetch).is_some()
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


/// A digest-checked OAuth-only or mixed PACC advertisement, with validated
/// authorization metadata and resolved username endpoint. Still a candidate:
/// its services must be explicitly selected before registration or resume.
#[derive(Debug)]
pub struct Discovery {
    services: super::Settings,
    metadata: Metadata,
    identity: UsernameEndpoint,
}

/// Selected endpoints and service scopes in deterministic order. Bare names
/// are used only for the PACC implicit-TLS native mail protocols.
pub struct Selection {
    pub endpoints: Vec<String>,
    pub scopes: Vec<&'static str>,
}

impl Discovery {
    /// Fresh discovery does not register a client or send any credentials.
    pub fn discover(email: &str, rules: &mailcraft_model::DiscoverRules) -> crate::Result<Self> {
        Self::discover_with(
            email,
            rules,
            &mut crate::dns::lookup,
            &mut |url| super::super::fetch_json(url, true),
            http::send_pacc_once,
        )
    }

    fn discover_with(
        email: &str,
        rules: &mailcraft_model::DiscoverRules,
        lookup: &mut impl FnMut(&str, u16) -> Vec<crate::dns::Record>,
        fetch: &mut impl FnMut(&str) -> Option<http::Response>,
        identity_fetch: impl FnMut(&http::Request) -> crate::Result<http::Response>,
    ) -> crate::Result<Self> {
        let missing = || NetError::Refused("no validated PACC public-client OAuth advertisement".into());
        let (_, body) = super::verified_document(email, rules, lookup, fetch).ok_or_else(missing)?;
        let document: Value = serde_json::from_slice(&body).map_err(|_| missing())?;
        let services = super::parse_protocols(&document).ok_or_else(missing)?;
        let oauth = document.get("authentication").and_then(|a| a.get("oauth-public")).ok_or_else(missing)?;
        let issuer = oauth.get("issuer").and_then(Value::as_str).ok_or_else(missing)?;
        let username = oauth.get("usernameEndpoint").and_then(Value::as_str).ok_or_else(missing)?;
        let metadata = metadata_with(issuer, fetch).ok_or_else(missing)?;
        let identity = metadata.username_endpoint_with(username, identity_fetch)?;
        Ok(Self { services, metadata, identity })
    }

    pub fn metadata(&self) -> &Metadata {
        &self.metadata
    }

    pub fn identity(&self) -> &UsernameEndpoint {
        &self.identity
    }

    /// Displayable, exact approval of the authorization server and resolved
    /// identity endpoint. The worker compares it again before registration.
    pub fn approval(&self) -> String {
        let server = |value: &Option<mailcraft_model::ServerConfig>| {
            value.as_ref().map(|s| format!("{}:{} ({})", s.host, s.port, s.security.code())).unwrap_or_default()
        };
        format!(
            "PACC OAuth: issuer {}; authorization {}; token {}; registration {}; identity {}; scopes {}; resources {}; \
             JMAP {}; IMAP {}; POP3 {}; SMTP {}; CalDAV {}; CardDAV {}",
            self.metadata.issuer,
            self.metadata.authorization_endpoint,
            self.metadata.token_endpoint,
            self.metadata.registration_endpoint,
            self.identity.address(),
            self.metadata.scopes.join(", "),
            self.metadata.protected_resources.as_deref().unwrap_or_default().join(", "),
            self.services.jmap.as_deref().unwrap_or_default(),
            server(&self.services.imap),
            server(&self.services.pop),
            server(&self.services.submit),
            self.services.caldav.as_deref().unwrap_or_default(),
            self.services.carddav.as_deref().unwrap_or_default()
        )
    }

    /// Build a conservative candidate for the existing account discovery UI.
    /// Retain all independently permitted mail choices and explicit DAV
    /// endpoints with their own advertised scope and resource.
    /// No authenticated check, registration or credential is performed.
    pub fn candidate(&self, email: &str) -> Result<crate::autoconfig::Found> {
        use mailcraft_model::{AccountConfig, DavSettings, ServerConfig};

        let mut config = AccountConfig::guess(email);
        config.oauth = Some(crate::oauth::public_client::PROVIDER.into());
        config.imap = ServerConfig::default();
        config.smtp = ServerConfig::default();
        config.pop = None;
        config.jmap = None;
        config.dav = None;
        let mail = self.metadata.selected_scopes(&[MAIL]).is_ok();
        if mail {
            if let Some(url) = self.services.jmap.as_ref().filter(|url| self.metadata.permits_resource(&crate::jmap::session_url(url))) {
                config.jmap = Some(url.clone());
                config.jmap_tls13 = true;
            }
            if let Some(submit) = self.services.submit.as_ref().filter(|server| self.metadata.permits_resource(&server.host)) {
                if let Some(imap) = self.services.imap.as_ref().filter(|server| self.metadata.permits_resource(&server.host)) {
                    config.imap = imap.clone();
                    config.pacc_mail_tls13.push(imap.clone());
                }
                if let Some(pop) = self.services.pop.as_ref().filter(|server| self.metadata.permits_resource(&server.host)) {
                    config.pop = Some(pop.clone());
                    config.pacc_mail_tls13.push(pop.clone());
                }
                if !config.pacc_mail_tls13.is_empty() {
                    config.smtp = submit.clone();
                    config.pacc_mail_tls13.push(submit.clone());
                }
            }
        }
        let service = |scope, address: &Option<String>| {
            address.as_ref().filter(|url| self.metadata.selected_scopes(&[scope]).is_ok() && self.metadata.permits_resource(url)).cloned()
        };
        let dav = DavSettings {
            caldav: service(CALENDARS, &self.services.caldav).unwrap_or_default(),
            carddav: service(CONTACTS, &self.services.carddav).unwrap_or_default(),
            username: None,
        };
        if !dav.caldav.is_empty() || !dav.carddav.is_empty() {
            config.dav = Some(dav.clone());
            config.pacc_dav_tls13 = Some(dav);
        }
        if config.jmap.is_some() {
            let offered = (self.metadata.selected_scopes(&[CALENDARS]).is_ok(), self.metadata.selected_scopes(&[CONTACTS]).is_ok());
            config.public_jmap_pim = (offered != (false, false)).then_some(offered);
        }
        // Validate the default mail and DAV candidate without treating the
        // offered JMAP scopes as selected; the wizard selects them explicitly.
        let choices = config.public_mail_choices();
        if choices.is_empty() {
            return Err(NetError::Refused("no approved public-client service choice".into()));
        }
        for choice in choices {
            let mut selected = config.select_public_mail(choice).ok_or_else(|| NetError::Refused("invalid public-client service choice".into()))?;
            selected.public_jmap_pim = None;
            self.selection(&selected)?;
        }
        Ok(crate::autoconfig::Found { config, source: self.approval() })
    }

    /// Check the exact selected service addresses against fresh discovery.
    /// No replacement service, fallback or same-origin path substitution is
    /// accepted, even when the issuer lists a broader protected resource.
    pub fn selection(&self, account: &mailcraft_model::AccountConfig) -> crate::Result<Selection> {
        let denied = || NetError::Refused("selected OAuth service no longer matches the PACC advertisement".into());
        if account.graph.is_some() || account.ews.is_some() {
            return Err(denied());
        }
        let mut endpoints = Vec::new();
        let mut scopes = Vec::new();
        if let Some(jmap) = &account.jmap {
            if !account.jmap_tls13 || account.pop.is_some() || self.services.jmap.as_ref() != Some(jmap) {
                return Err(denied());
            }
            endpoints.push(crate::jmap::session_url(jmap));
            scopes.push(MAIL);
        } else if !account.is_calendar_only() {
            let (incoming, advertised) = match &account.pop {
                Some(pop) => (pop, &self.services.pop),
                None => (&account.imap, &self.services.imap),
            };
            if advertised.as_ref() != Some(incoming)
                || self.services.submit.as_ref() != Some(&account.smtp)
                || !account.pacc_mail_tls13.contains(incoming)
                || !account.pacc_mail_tls13.contains(&account.smtp)
                || account.smtp_username.is_some()
                || !account.sign_in.is_automatic()
                || !account.smtp_sign_in.is_automatic()
            {
                return Err(denied());
            }
            endpoints.extend([incoming.host.clone(), account.smtp.host.clone()]);
            scopes.push(MAIL);
        }
        if let Some(dav) = &account.dav {
            if dav.username.is_some() || (!dav.caldav.is_empty() || !dav.carddav.is_empty()) && account.pacc_dav_tls13.as_ref() != Some(dav) {
                return Err(denied());
            }
            for (address, advertised, scope) in [(&dav.caldav, &self.services.caldav, CALENDARS), (&dav.carddav, &self.services.carddav, CONTACTS)] {
                if address.is_empty() {
                    continue;
                }
                if advertised.as_ref() != Some(address) {
                    return Err(denied());
                }
                endpoints.push(address.clone());
                scopes.push(scope);
            }
        }
        if let Some((calendars, contacts)) = account.public_jmap_pim {
            if account.jmap.is_none()
                || account.dav.as_ref().is_some_and(|dav| (calendars && !dav.caldav.is_empty()) || (contacts && !dav.carddav.is_empty()))
            {
                return Err(denied());
            }
            if calendars {
                scopes.push(CALENDARS);
            }
            if contacts {
                scopes.push(CONTACTS);
            }
        }
        self.metadata.selected_scopes(&scopes)?;
        let mut checked: Vec<&str> = endpoints.iter().map(String::as_str).collect();
        checked.push(self.identity.address());
        self.metadata.resource_indicators(&checked)?;
        Ok(Selection { endpoints, scopes })
    }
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
        http::Response { status: 200, headers: vec![("Content-Type".into(), "application/json".into())], body: value.to_string().into_bytes() }
    }

    fn registration() -> Value {
        json!({
            "client_id": "swc1.example",
            "redirect_uris": [LOOPBACK],
            "token_endpoint_auth_method": "none",
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
            "scope": format!("{MAIL} offline_access"),
            "client_secret": "must be ignored"
        })
    }

    fn registered(value: &Value) -> http::Response {
        http::Response { status: 201, ..response(value) }
    }

    #[test]
    fn public_discovery_requires_digest_and_exact_selected_services() {
        let issuer = "https://auth.example.org";
        let document = json!({
            "protocols": { "jmap": { "url": "https://mail.example.org/jmap/session" } },
            "authentication": { "password": false, "oauth-public": { "issuer": issuer, "usernameEndpoint": "https://mail.example.org/jmap" } }
        });
        let digest = mailcraft_model::base64::encode(ring::digest::digest(&ring::digest::SHA256, &response(&document).body).as_ref());
        let mut lookup = |_: &str, _: u16| vec![crate::dns::Record::Txt(vec![format!("v=UAAC1; a=sha256; d={digest}")])];
        let mut fetch = |url: &str| {
            if url.starts_with("https://ua-auto-config.example.org/") { Some(response(&document)) } else { Some(response(&metadata(issuer))) }
        };
        let discovered = Discovery::discover_with("alice@example.org", &Default::default(), &mut lookup, &mut fetch, |req| {
            assert_eq!(req.url, "https://mail.example.org/jmap");
            assert!(req.headers.iter().all(|(name, _)| !name.eq_ignore_ascii_case("Authorization")));
            Ok(http::Response { status: 401, ..Default::default() })
        })
        .unwrap();
        let mut account = mailcraft_model::AccountConfig {
            jmap: Some("https://mail.example.org/jmap/session".into()),
            jmap_tls13: true,
            ..Default::default()
        };
        let candidate = discovered.candidate("alice@example.org").unwrap();
        assert_eq!(candidate.config.oauth.as_deref(), Some("public-client"));
        assert_eq!(candidate.config.jmap, account.jmap);
        assert!(candidate.source.contains(issuer));
        assert!(candidate.source.contains("identity https://mail.example.org/jmap"));
        let selected = discovered.selection(&account).unwrap();
        assert_eq!(selected.endpoints, ["https://mail.example.org/jmap/session"]);
        assert_eq!(selected.scopes, [MAIL]);
        account.jmap = Some("https://mail.example.org/jmap/other".into());
        assert!(discovered.selection(&account).is_err());
        assert!(
            Discovery::discover_with(
                "alice@example.org",
                &Default::default(),
                &mut |_, _| Vec::new(),
                &mut |_| panic!("no verified document"),
                |_| panic!("no verified identity"),
            )
            .is_err()
        );
    }

    #[test]
    fn public_mail_choices_retain_only_selected_resource_endpoints() {
        use mailcraft_model::{Security, ServerConfig};

        let mut metadata = Metadata::test_metadata();
        metadata.protected_resources = Some(vec!["https://mail.example.org/jmap".into(), "mail.example.org".into()]);
        let server = |port| ServerConfig { host: "mail.example.org".into(), port, security: Security::Tls };
        let mut discovery = Discovery {
            services: super::super::Settings {
                jmap: Some("https://mail.example.org/jmap/session".into()),
                imap: Some(server(993)),
                pop: Some(server(995)),
                submit: Some(server(465)),
                ..Default::default()
            },
            metadata,
            identity: UsernameEndpoint::test_endpoint(),
        };
        let candidate = discovery.candidate("alice@example.org").unwrap();
        assert_eq!(candidate.config.public_mail_choices(), ["jmap", "imap", "pop"]);
        let jmap = candidate.config.select_public_mail("jmap").unwrap();
        assert!(jmap.pop.is_none() && jmap.imap.host.is_empty() && jmap.smtp.host.is_empty());
        assert_eq!(discovery.selection(&jmap).unwrap().endpoints, ["https://mail.example.org/jmap/session"]);
        for (choice, incoming) in [("imap", 993), ("pop", 995)] {
            let selected = candidate.config.select_public_mail(choice).unwrap();
            assert!(selected.jmap.is_none() && selected.public_jmap_pim.is_none());
            assert_eq!(selected.pop.as_ref().unwrap_or(&selected.imap).port, incoming);
            assert_eq!(selected.pacc_mail_tls13, [server(incoming), server(465)]);
            assert_eq!(discovery.selection(&selected).unwrap().endpoints, ["mail.example.org", "mail.example.org"]);
        }
        assert!(candidate.config.select_public_mail("none").is_none());
        let approved = candidate.source;
        discovery.services.imap.as_mut().unwrap().host = "other.example.org".into();
        assert_ne!(discovery.approval(), approved);
        assert!(discovery.selection(&candidate.config.select_public_mail("imap").unwrap()).is_err());
        assert_eq!(discovery.candidate("alice@example.org").unwrap().config.public_mail_choices(), ["jmap", "pop"]);
    }

    #[test]
    fn jmap_pim_scope_selection_does_not_infer_consent_or_dav_fallback() {
        let mut metadata = Metadata::test_metadata();
        metadata.scopes.push(CALENDARS.into());
        let discovery = Discovery {
            services: super::super::Settings { jmap: Some("https://mail.example.org/jmap/session".into()), ..Default::default() },
            metadata,
            identity: UsernameEndpoint::test_endpoint(),
        };
        let mut account = discovery.candidate("alice@example.org").unwrap().config;
        assert_eq!(account.public_jmap_pim, Some((true, false)));
        account.public_jmap_pim = None;
        assert_eq!(discovery.selection(&account).unwrap().scopes, [MAIL]);
        account.public_jmap_pim = Some((true, false));
        let selected = discovery.selection(&account).unwrap();
        assert_eq!(selected.scopes, [MAIL, CALENDARS]);
        assert_eq!(selected.endpoints, ["https://mail.example.org/jmap/session"]);
        account.public_jmap_pim = Some((true, true));
        assert!(discovery.selection(&account).is_err());
    }

    #[test]
    fn username_probe_is_anonymous_and_checks_each_redirect_before_sending() {
        let issuer = "https://auth.example.org";
        let m = metadata_with(issuer, &mut |_| Some(response(&metadata(issuer)))).unwrap();
        let mut asked = Vec::new();
        let endpoint = m
            .username_endpoint_with("https://mail.example.org/jmap", |req| {
                assert!(req.headers.iter().all(|(k, _)| !k.eq_ignore_ascii_case("Authorization")));
                asked.push(req.url.clone());
                Ok(if asked.len() == 1 {
                    http::Response { status: 307, headers: vec![("Location".into(), "/jmap/session".into())], ..Default::default() }
                } else {
                    http::Response { status: 401, ..Default::default() }
                })
            })
            .unwrap();
        assert_eq!(endpoint.address(), "https://mail.example.org/jmap/session");
        assert_eq!(endpoint.issuer(), issuer);
        let mut asked = 0;
        assert!(
            m.username_endpoint_with("https://mail.example.org/jmap", |_| {
                asked += 1;
                Ok(http::Response { status: 307, headers: vec![("Location".into(), "/unlisted".into())], ..Default::default() })
            })
            .is_err()
        );
        assert_eq!(asked, 1);
    }

    #[test]
    fn username_verification_requires_exact_final_json_identity() {
        let endpoint = UsernameEndpoint { issuer: "https://auth.example.org".into(), address: "https://mail.example.org/jmap".into() };
        let username = endpoint
            .verify_with("test-token", |req| {
                assert_eq!(req.url, endpoint.address());
                assert!(req.headers.iter().any(|(k, v)| k == "Authorization" && v == "Bearer test-token"));
                Ok(response(&json!({"username":"Alice@example.org","other":true})))
            })
            .unwrap();
        assert_eq!(username, "Alice@example.org");
        for bad in [json!({}), json!({"username":""}), json!({"username":"a b"}), json!({"username":"a\n"}), json!({"username":"é"})] {
            assert!(endpoint.verify_with("test-token", |_| Ok(response(&bad))).is_err());
        }
        assert!(endpoint.verify_with("test-token", |_| Ok(http::Response { status: 302, ..Default::default() })).is_err());
    }

    #[test]
    fn selects_longest_resource_at_path_boundaries_and_deduplicates() {
        let issuer = "https://auth.example.org";
        let mut document = metadata(issuer);
        document["protected_resources"] = json!([
            "https://mail.example.org",
            "https://MAIL.example.org:443/dav/",
            "https://mail.example.org/dav/cal",
            "mail.example.org",
            "xn--bcher-kva.example"
        ]);
        let m = metadata_with(issuer, &mut |_| Some(response(&document))).unwrap();
        let endpoints = [
            "https://mail.example.org/dav/cal/one?x=1",
            "https://mail.example.org/dav/card/#fragment",
            "https://mail.example.org/dav/cal/two",
            "https://mail.example.org/davenport",
            "MAIL.example.org",
            "bücher.example",
        ];
        assert_eq!(
            m.resource_indicators(&endpoints).unwrap(),
            [
                "https://mail.example.org/dav/cal",
                "https://MAIL.example.org:443/dav/",
                "https://mail.example.org",
                "mail.example.org",
                "xn--bcher-kva.example"
            ]
        );
    }

    #[test]
    fn refuses_counterfeit_resources_and_missing_metadata_list() {
        let issuer = "https://auth.example.org";
        let m = metadata_with(issuer, &mut |_| Some(response(&metadata(issuer)))).unwrap();
        for target in [
            "https://mail.example.org.evil.example/jmap",
            "https://mail.example.org@evil.example/jmap",
            "https://mail.example.org:8443/jmap",
            "https://mail.example.org/jmap-other",
            "https://mail.example.org/jmap/../other",
            "https://mail.example.org/jmap/%2e%2e/other",
            "http://mail.example.org/jmap",
            "mail.example.org:993",
            "mail.example.org.evil.example",
        ] {
            assert!(!m.permits_resource(target), "{target}");
        }
        assert!(m.permits_resource("https://mail.example.org/jmap/session"));
        assert!(m.resource_indicators(&["mail.example.org", "other.example.org"]).is_err());
        let mut document = metadata(issuer);
        document.as_object_mut().unwrap().remove("protected_resources");
        let m = metadata_with(issuer, &mut |_| Some(response(&document))).unwrap();
        assert!(!m.permits_resource("https://auth.example.org/jmap"));
    }

    #[test]
    fn registration_is_explicit_and_requests_only_selected_services() {
        let issuer = "https://auth.example.org";
        let metadata = metadata_with(issuer, &mut |_| Some(response(&metadata(issuer)))).unwrap();
        let mut requests = 0;
        assert!(
            metadata
                .register_with(&[CONTACTS], |_| {
                    requests += 1;
                    Ok(registered(&registration()))
                })
                .is_err()
        );
        assert_eq!(requests, 0);
        let got = metadata
            .register_with(&[MAIL, MAIL], |req| {
                assert_eq!(req.url, "https://auth.example.org/auth/register");
                assert_eq!(req.method, "POST");
                assert!(!req.headers.iter().any(|(name, _)| name.eq_ignore_ascii_case("Authorization")));
                let body: Value = serde_json::from_slice(&req.body).unwrap();
                assert_eq!(body["redirect_uris"], json!([LOOPBACK]));
                assert_eq!(body["scope"], format!("{MAIL} offline_access"));
                assert_eq!(body["token_endpoint_auth_method"], "none");
                assert!(body.get("client_secret").is_none());
                Ok(registered(&registration()))
            })
            .unwrap();
        assert_eq!(got.client_id, "swc1.example");
        assert_eq!(got.scope, format!("{MAIL} offline_access"));
        assert!(!format!("{got:?}").contains("swc1"));
    }

    #[test]
    fn refuses_missing_scope_changed_callback_and_incompatible_registration() {
        let required = vec![MAIL.to_string(), "offline_access".into()];
        assert!(registration_response(&registered(&registration()), "https://auth.example.org", &required).is_ok());
        for (key, value) in [
            ("client_id", json!("")),
            ("redirect_uris", json!(["https://other.example.org/callback"])),
            ("scope", json!(MAIL)),
            ("token_endpoint_auth_method", json!("client_secret_basic")),
            ("dpop_bound_access_tokens", json!(true)),
            ("grant_types", json!(["authorization_code"])),
        ] {
            let mut bad = registration();
            bad[key] = value;
            assert!(registration_response(&registered(&bad), "https://auth.example.org", &required).is_err(), "{key}");
        }
        assert!(registration_response(&response(&registration()), "https://auth.example.org", &required).is_err());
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

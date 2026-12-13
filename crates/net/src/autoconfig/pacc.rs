//! Domain-wide PACC configuration (draft-ietf-mailmaint-pacc-05).
//! A matching DNS digest is required; the result remains a set of untrusted candidates.
//! Only the existing password-compatible setup paths are wired here. OAuth public-client
//! authorization, WebDAV file storage and ManageSieve are not configured by this module.

use super::{AccountConfig, DavSettings, DiscoverRules, Found, MAX_XML, Security, ServerConfig, jmap_host};
use crate::{dns, http};

pub mod oauth_public;

#[derive(Debug, Default)]
pub(super) struct Settings {
    pub(super) jmap: Option<String>,
    imap: Option<ServerConfig>,
    pop: Option<ServerConfig>,
    submit: Option<ServerConfig>,
    caldav: Option<String>,
    carddav: Option<String>,
    webdav: Option<String>,
    managesieve: Option<String>,
    /// A metadata probe is not an authorization grant or permission to send tokens.
    oauth_metadata: Option<&'static str>,
}

/// Read the mandatory PACC TXT tags (draft-ietf-mailmaint-pacc). Unknown tags are
/// ignored; duplicate or missing mandatory tags invalidate the record.
fn digest_tag(record: &str) -> Option<&str> {
    let (mut version, mut algorithm, mut digest) = (None, None, None);
    for tag in record.split(';').map(str::trim).filter(|tag| !tag.is_empty()) {
        let (key, value) = tag.split_once('=')?;
        let slot = match key.trim() {
            "v" => &mut version,
            "a" => &mut algorithm,
            "d" => &mut digest,
            _ => continue,
        };
        if slot.replace(value.trim()).is_some() {
            return None;
        }
    }
    (version == Some("UAAC1") && algorithm == Some("sha256")).then_some(digest?)
}

/// A PACC HTTP service must use HTTPS on the default port.
fn https_url(address: &str) -> Option<String> {
    if address.len() > 2048 || address.contains(['#', '\\']) || address.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return None;
    }
    let mut url = http::Url::parse(address).ok()?;
    if !url.https || url.port != 443 {
        return None;
    }
    url.host = jmap_host(&url.host)?;
    Some(format!("{}{}", url.origin(), url.path))
}

/// A provider may publish both old and new digests during a configuration rotation
/// (PACC §5.2.2.3). Treat each TXT record independently.
fn expected_digests(records: Vec<dns::Record>) -> Vec<String> {
    records
        .into_iter()
        .filter_map(|record| match record {
            dns::Record::Txt(parts) => digest_tag(&parts.concat()).map(str::to_owned),
            _ => None,
        })
        .filter(|d| d.len() == 44 && d.strip_suffix('=').is_some_and(|s| s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/'))))
        .collect()
}

fn parse(expected: &str, body: &[u8]) -> Option<Settings> {
    if body.len() > MAX_XML || expected != mailcraft_model::base64::encode(ring::digest::digest(&ring::digest::SHA256, body).as_ref()) {
        return None;
    }
    let document: serde_json::Value = serde_json::from_slice(body).ok()?;
    // The existing wizard does not implement the OAuth public-client profile.
    // Do not propose password setup using a document that explicitly disallows it.
    if let Some(auth) = document.get("authentication")
        && auth.get("password").and_then(serde_json::Value::as_bool) != Some(true)
    {
        return None;
    }
    parse_protocols(&document)
}

/// Shared service validation, independent of the selected authentication profile.
fn parse_protocols(document: &serde_json::Value) -> Option<Settings> {
    let protocols = document.get("protocols")?.as_object()?;
    let url = |kind: &str| {
        let address = protocols.get(kind)?.get("url")?.as_str()?;
        // Published service URLs must omit even an explicit default HTTPS port.
        let (_, rest) = address.split_once("://")?;
        let authority = rest.split(['/', '?', '#']).next()?;
        if authority.contains(':') {
            return None;
        }
        https_url(address)
    };
    let host = |kind: &str| jmap_host(protocols.get(kind)?.get("host")?.as_str()?);
    let server = |kind: &str, port| Some(ServerConfig { host: host(kind)?, port, security: Security::Tls });
    Some(Settings {
        jmap: url("jmap"),
        imap: server("imap", 993),
        pop: server("pop3", 995),
        submit: server("submit", 465),
        caldav: url("caldav"),
        carddav: url("carddav"),
        webdav: url("webdav"),
        managesieve: host("managesieve"),
        oauth_metadata: None,
    })
}

/// Validate the declared media type instead of sniffing a matching body as JSON.
/// Parameters (such as charset) do not change the media type.
fn is_json(response: &http::Response) -> bool {
    let mut types = response.headers.iter().filter(|(name, _)| name.eq_ignore_ascii_case("Content-Type"));
    types.next().is_some_and(|(_, value)| value.split(';').next().is_some_and(|media| media.trim().eq_ignore_ascii_case("application/json")))
        && types.next().is_none()
}

pub(super) fn discover(
    email: &str,
    rules: &DiscoverRules,
    lookup: &mut impl FnMut(&str, u16) -> Vec<dns::Record>,
    fetch: &mut impl FnMut(&str) -> Option<http::Response>,
) -> Option<Settings> {
    let (matching, body) = verified_document(email, rules, lookup, fetch)?;
    // Only a digest-matching document may nominate an OAuth issuer.
    // Probe metadata even for OAuth-only advertisements, but do not
    // turn those into password candidates until authorization is wired.
    let oauth_metadata = oauth_public::probe_advertisement(&body, fetch);
    let mut settings = parse(&matching, &body);
    if let Some(settings) = &mut settings {
        settings.oauth_metadata = oauth_metadata;
    } else {
        log::debug!("PACC discovery: invalid document or unsupported authentication profile");
    }
    if let Some(status) = oauth_metadata {
        log::debug!("PACC OAuth: {status}");
    }
    settings
}

/// Fetch the exact digest-checked document, including OAuth-only documents.
/// No credentials, registration or token requests are made here.
fn verified_document(
    email: &str,
    rules: &DiscoverRules,
    lookup: &mut impl FnMut(&str, u16) -> Vec<dns::Record>,
    fetch: &mut impl FnMut(&str) -> Option<http::Response>,
) -> Option<(String, Vec<u8>)> {
    if !rules.dns || !rules.domain {
        return None;
    }
    let (local, domain) = email.trim().rsplit_once('@')?;
    if local.is_empty() || local.contains('@') {
        return None;
    }
    let domain = jmap_host(domain)?;
    let expected = expected_digests(lookup(&format!("_ua-auto-config.{domain}"), dns::TXT));
    if expected.is_empty() {
        log::debug!("PACC discovery: no valid UAAC1 SHA-256 TXT record");
        return None;
    }
    let mut address = format!("https://ua-auto-config.{domain}/.well-known/user-agent-configuration.json");
    for _ in 0..=http::MAX_REDIRECTS {
        let Some(response) = fetch(&address) else {
            log::debug!("PACC discovery: HTTPS request failed");
            return None;
        };
        match http::next_hop(&http::Url::parse(&address).ok()?, &response) {
            Ok(Some(next)) => {
                let Some(next) = https_url(&format!("{}{}", next.origin(), next.path)) else {
                    log::debug!("PACC discovery: unsafe redirect");
                    return None;
                };
                address = next;
                continue;
            }
            Err(_) => {
                log::debug!("PACC discovery: invalid redirect");
                return None;
            }
            Ok(None) => {}
        }
        if response.status == 200 && is_json(&response) && response.body.len() <= MAX_XML {
            let actual = mailcraft_model::base64::encode(ring::digest::digest(&ring::digest::SHA256, &response.body).as_ref());
            let Some(matching) = expected.iter().find(|digest| digest.as_str() == actual) else {
                log::debug!("PACC discovery: document digest mismatch");
                return None;
            };
            return Some((matching.clone(), response.body));
        }
        log::debug!("PACC discovery: HTTP status {}, unexpected media type or document too large", response.status);
        return None;
    }
    log::debug!("PACC discovery: redirect limit reached");
    None
}

/// Retain organisation-specific settings and non-email login names. Prefer complete
/// PACC mail pairs over guesses. A PACC URL is never itself a verified JMAP session.
pub(super) fn merge(email: &str, found: Option<Found>, settings: &Settings, legacy: bool) -> Option<Found> {
    let complete = settings.submit.is_some() && (settings.imap.is_some() || settings.pop.is_some());
    let has_mail = settings.imap.is_some() || settings.pop.is_some() || settings.submit.is_some();
    let partial = has_mail && !complete && !legacy;
    let mut found = match found {
        Some(found) => found,
        None if has_mail => Found { config: AccountConfig::guess(email), source: "PACC".into() },
        None => return None,
    };
    if found.source.starts_with("your organisation") || !found.config.username.eq_ignore_ascii_case(email.trim()) {
        return Some(found);
    }
    let c = &mut found.config;
    // The same Session can have been found through SRV or well-known first.
    // Once the verified PACC document names it too, require TLS 1.3 before sign-in.
    if c.jmap.is_some() && c.jmap == settings.jmap {
        c.jmap_tls13 = true;
    }
    if partial {
        // With no discovered legacy pair, do not mix verified endpoints with guesses.
        // Leave unknown server names empty; the wizard must ask for the missing settings.
        c.imap = settings.imap.clone().unwrap_or_default();
        c.pop = settings.pop.clone();
        c.smtp = settings.submit.clone().unwrap_or_default();
        found.source = if found.source.starts_with("guessed IMAP/SMTP settings") {
            found.source.replacen("guessed IMAP/SMTP settings", "PACC (partial)", 1)
        } else {
            "PACC (partial)".into()
        };
    } else if let Some(submit) = &settings.submit {
        if let Some(imap) = &settings.imap {
            if &c.smtp != submit {
                c.pop = None;
            }
            c.imap = imap.clone();
            c.smtp = submit.clone();
        } else if settings.pop.is_some() && !legacy {
            // A POP-only provider must not be presented as having discovered IMAP.
            c.imap = ServerConfig::default();
            c.smtp = submit.clone();
        }
        if let Some(pop) = &settings.pop
            && submit == &c.smtp
        {
            c.pop = Some(pop.clone());
        }
    }
    // Record only endpoints that actually came from, or match, the verified
    // document. The engine retains the entries for the selected protocol.
    c.pacc_mail_tls13.clear();
    for server in [&settings.imap, &settings.pop, &settings.submit].into_iter().flatten() {
        if (server == &c.imap || c.pop.as_ref() == Some(server) || server == &c.smtp) && !c.pacc_mail_tls13.contains(server) {
            c.pacc_mail_tls13.push(server.clone());
        }
    }
    // Discovered DAV addresses aren't shown in the traditional mail wizard. Limit
    // them to the incoming mail host rather than forwarding credentials to a new host.
    let mail_host = if c.imap.host.is_empty() { c.pop.as_ref().map_or("", |pop| pop.host.as_str()) } else { c.imap.host.as_str() };
    let own_url =
        |address: &Option<String>| address.as_ref().filter(|a| http::Url::parse(a).is_ok_and(|u| u.host == mail_host)).cloned().unwrap_or_default();
    let (caldav, carddav) = (own_url(&settings.caldav), own_url(&settings.carddav));
    // Stalwart also advertises its DAV paths in Mozilla autoconfig, without the
    // final slash. Promote those same endpoints to the verified PACC policy,
    // but do not replace unrelated legacy DAV addresses or a separate login.
    let matches = |old: &str, new: &str| old.is_empty() || (!new.is_empty() && old.trim_end_matches('/') == new.trim_end_matches('/'));
    let compatible = c.dav.as_ref().is_none_or(|old| old.username.is_none() && matches(&old.caldav, &caldav) && matches(&old.carddav, &carddav));
    if (!caldav.is_empty() || !carddav.is_empty()) && compatible {
        let dav = DavSettings { caldav, carddav, username: None };
        c.pacc_dav_tls13 = Some(dav.clone());
        c.dav = Some(dav);
    }
    // Keep the DAV alternatives for JMAP separate from traditional mail setup.
    // The JMAP wizard approves the final Session origin, not arbitrary DAV hosts.
    if let Some(origin) = c.jmap.as_deref().and_then(|url| http::Url::parse(url).ok()).filter(|u| u.https).map(|u| u.origin()) {
        let same_origin = |address: &Option<String>| {
            address.as_ref().filter(|a| http::Url::parse(a).is_ok_and(|u| u.https && u.origin() == origin)).cloned().unwrap_or_default()
        };
        let (caldav, carddav) = (same_origin(&settings.caldav), same_origin(&settings.carddav));
        if !caldav.is_empty() || !carddav.is_empty() {
            c.jmap_dav_fallback = Some(DavSettings { caldav, carddav, username: None });
        }
    }
    if found.source != "PACC" && !found.source.ends_with("JMAP PACC") && complete {
        found.source.push_str("; PACC");
    }
    if settings.webdav.is_some() {
        found.source.push_str("; WebDAV advertised");
    }
    if settings.managesieve.is_some() {
        found.source.push_str("; ManageSieve advertised");
    }
    if let Some(status) = settings.oauth_metadata {
        found.source.push_str(&format!("; OAuth: {status}"));
    }
    Some(found)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn json_response(body: &[u8]) -> http::Response {
        http::Response { status: 200, headers: vec![("Content-Type".into(), "application/json".into())], body: body.to_vec() }
    }

    fn digest(body: &[u8]) -> String {
        mailcraft_model::base64::encode(ring::digest::digest(&ring::digest::SHA256, body).as_ref())
    }

    const FULL: &[u8] = br#"{
        "protocols":{
            "jmap":{"url":"https://mail.example.org/jmap/session"},
            "imap":{"host":"mail.example.org"},
            "pop3":{"host":"mail.example.org"},
            "submit":{"host":"mail.example.org"},
            "caldav":{"url":"https://mail.example.org/dav/cal/"},
            "carddav":{"url":"https://mail.example.org/dav/card/"},
            "webdav":{"url":"https://mail.example.org/dav/file/"},
            "managesieve":{"host":"mail.example.org"}
        },
        "authentication":{"password":true}
    }"#;

    #[test]
    fn all_advertised_services_and_implicit_tls() {
        let settings = parse(&digest(FULL), FULL).unwrap();
        assert_eq!(settings.jmap.as_deref(), Some("https://mail.example.org/jmap/session"));
        assert_eq!(settings.webdav.as_deref(), Some("https://mail.example.org/dav/file/"));
        assert_eq!(settings.managesieve.as_deref(), Some("mail.example.org"));
        let found = merge("alice@example.org", None, &settings, false).unwrap();
        assert_eq!(found.config.imap, ServerConfig { host: "mail.example.org".into(), port: 993, security: Security::Tls });
        assert_eq!(found.config.smtp, ServerConfig { host: "mail.example.org".into(), port: 465, security: Security::Tls });
        assert_eq!(found.config.pop, Some(ServerConfig { host: "mail.example.org".into(), port: 995, security: Security::Tls }));
        assert_eq!(found.config.pacc_mail_tls13.len(), 3);
        let dav = found.config.dav.unwrap();
        assert_eq!(found.config.pacc_dav_tls13.as_ref(), Some(&dav));
        assert_eq!(dav.caldav, "https://mail.example.org/dav/cal/");
        assert_eq!(dav.carddav, "https://mail.example.org/dav/card/");
        assert!(found.config.jmap.is_none(), "JMAP still needs a probe");
    }

    #[test]
    fn internationalized_pacc_uses_ascii_dns_and_service_origins() {
        let body = r#"{"protocols":{"jmap":{"url":"https://bücher.example/session"},"imap":{"host":"bücher.example"}}}"#.as_bytes();
        let record = dns::Record::Txt(vec![format!("v=UAAC1; a=sha256; d={}", digest(body))]);
        let settings = discover(
            "alice@bücher.example",
            &DiscoverRules::default(),
            &mut |name, kind| {
                assert_eq!((name, kind), ("_ua-auto-config.xn--bcher-kva.example", dns::TXT));
                vec![record.clone()]
            },
            &mut |url| {
                assert_eq!(url, "https://ua-auto-config.xn--bcher-kva.example/.well-known/user-agent-configuration.json");
                Some(json_response(body))
            },
        )
        .unwrap();
        assert_eq!(settings.jmap.as_deref(), Some("https://xn--bcher-kva.example/session"));
        assert_eq!(settings.imap.unwrap().host, "xn--bcher-kva.example");
    }

    #[test]
    fn pop_only_provider_does_not_invent_imap_or_combine_different_submission_servers() {
        let body = br#"{"protocols":{"pop3":{"host":"pop.example.org"},"submit":{"host":"smtp.example.org"}}}"#;
        let settings = parse(&digest(body), body).unwrap();
        let found = merge("alice@example.org", None, &settings, false).unwrap();
        assert!(found.config.imap.host.is_empty());
        assert_eq!(found.config.smtp.host, "smtp.example.org");
        assert_eq!(found.config.pop.unwrap().host, "pop.example.org");
        let original = Found { config: AccountConfig::guess("alice@example.org"), source: "DNS".into() };
        let merged = merge("alice@example.org", Some(original.clone()), &settings, true).unwrap();
        assert_eq!(merged.config, original.config, "do not combine POP with a different provider's submission server");
    }

    #[test]
    fn partial_mail_advertisements_do_not_invent_servers_or_replace_legacy_pairs() {
        let email = "alice@example.org";
        for (body, imap, pop, smtp) in [
            (r#"{"protocols":{"imap":{"host":"mail.example.org"}}}"#, true, false, false),
            (r#"{"protocols":{"pop3":{"host":"mail.example.org"}}}"#, false, true, false),
            (r#"{"protocols":{"submit":{"host":"mail.example.org"}}}"#, false, false, true),
        ] {
            let settings = parse(&digest(body.as_bytes()), body.as_bytes()).unwrap();
            let found = merge(email, None, &settings, false).unwrap();
            assert_eq!(found.source, "PACC (partial)");
            assert_eq!(!found.config.imap.host.is_empty(), imap);
            assert_eq!(found.config.pop.is_some(), pop);
            assert_eq!(!found.config.smtp.host.is_empty(), smtp);
            assert_eq!(found.config.pacc_mail_tls13.len(), 1);
            // An existing complete pair stays intact. A matching advertised
            // endpoint still acquires the stricter verified PACC TLS policy.
            let mut original = Found { config: AccountConfig::guess(email), source: "DNS".into() };
            let merged = merge(email, Some(original.clone()), &settings, true).unwrap();
            if imap {
                original.config.pacc_mail_tls13.push(original.config.imap.clone());
            }
            if smtp {
                original.config.pacc_mail_tls13.push(original.config.smtp.clone());
            }
            assert_eq!(merged, original);

            // A different existing provider's endpoints must not be changed
            // or acquire PACC provenance from a partial advertisement.
            original.config.imap.host = "imap.other.example".into();
            original.config.smtp.host = "smtp.other.example".into();
            original.config.pacc_mail_tls13.clear();
            assert_eq!(merge(email, Some(original.clone()), &settings, true).unwrap(), original);
        }
        let body = br#"{"protocols":{"submit":{"host":"mail.example.org"}}}"#;
        let settings = parse(&digest(body), body).unwrap();
        let mut config = AccountConfig::guess(email);
        config.jmap = Some("https://mail.example.org/session".into());
        let original = Found { config, source: "guessed IMAP/SMTP settings; JMAP DNS".into() };
        let merged = merge(email, Some(original), &settings, false).unwrap();
        assert_eq!(merged.source, "PACC (partial); JMAP DNS");
        assert_eq!(merged.config.jmap.as_deref(), Some("https://mail.example.org/session"));
        assert!(merged.config.imap.host.is_empty());
    }

    #[test]
    fn verified_pacc_strengthens_matching_legacy_endpoints() {
        let settings = parse(&digest(FULL), FULL).unwrap();
        let email = "alice@example.org";
        let mut config = AccountConfig::guess(email);
        config.jmap = Some("https://mail.example.org/jmap/session".into());
        config.dav = Some(DavSettings {
            caldav: "https://mail.example.org/dav/cal".into(),
            carddav: "https://mail.example.org/dav/card".into(),
            username: None,
        });
        let original = Found { config, source: "provider autoconfig; JMAP DNS".into() };
        let merged = merge(email, Some(original.clone()), &settings, true).unwrap().config;
        assert!(merged.jmap_tls13);
        assert_eq!(merged.pacc_dav_tls13, merged.dav);
        assert_eq!(merged.dav.unwrap().caldav, "https://mail.example.org/dav/cal/");

        let mut other = original;
        other.config.jmap = Some("https://other.example.org/session".into());
        other.config.dav.as_mut().unwrap().caldav = "https://other.example.org/cal/".into();
        let merged = merge(email, Some(other.clone()), &settings, true).unwrap().config;
        assert!(!merged.jmap_tls13);
        assert!(merged.pacc_dav_tls13.is_none());
        assert_eq!(merged.dav, other.config.dav);
    }

    #[test]
    fn jmap_dav_candidates_are_separate_and_bound_to_the_session_origin() {
        let settings = parse(&digest(FULL), FULL).unwrap();
        let mut found = Found { config: AccountConfig::guess("alice@example.org"), source: "JMAP DNS".into() };
        found.config.jmap = Some("https://mail.example.org/jmap/session".into());
        let merged = merge("alice@example.org", Some(found.clone()), &settings, false).unwrap();
        let fallback = merged.config.jmap_dav_fallback.unwrap();
        assert_eq!(fallback.caldav, "https://mail.example.org/dav/cal/");
        assert_eq!(fallback.carddav, "https://mail.example.org/dav/card/");
        found.config.jmap = Some("https://mail.example.org:8443/session".into());
        assert!(merge("alice@example.org", Some(found), &settings, false).unwrap().config.jmap_dav_fallback.is_none());
    }

    #[test]
    fn rejects_bad_digest_and_password_incompatible_documents() {
        assert!(parse("wrong", FULL).is_none());
        for body in [
            br#"{"protocols":{},"authentication":{"password":false}}"#.as_slice(),
            br#"{"protocols":{},"authentication":{}}"#.as_slice(),
            br#"{"authentication":{"password":true}}"#.as_slice(),
        ] {
            assert!(parse(&digest(body), body).is_none());
        }
        let body = br#"{"protocols":{"imap":{"host":"mail.example.org"}}}"#;
        assert!(parse(&digest(body), body).unwrap().imap.is_some());
        for record in ["v=UAAC1; a=sha256", "v=UAAC1; a=SHA256; d=x", "v=UAAC1; v=UAAC1; a=sha256; d=x"] {
            assert!(digest_tag(record).is_none());
        }
        assert_eq!(digest_tag("d=x; extra=y; a = sha256; v=UAAC1"), Some("x"));
        let valid = digest(FULL);
        let record = dns::Record::Txt(vec!["v=UAAC1; a=sha256; ".into(), format!("d={valid}")]);
        assert_eq!(expected_digests(vec![record.clone()]), vec![valid.clone()]);
        assert_eq!(expected_digests(vec![record.clone(), record]), vec![valid.clone(), valid]);
        assert!(expected_digests(Vec::new()).is_empty());
        assert!(expected_digests(vec![dns::Record::Txt(vec!["v=UAAC1; a=sha256; d=x".into()])]).is_empty());
    }

    #[test]
    fn rejects_unsafe_endpoints_and_preserves_existing_choices() {
        for url in ["http://mail.example.org/session", "https://user@mail.example.org/session", "https://mail.example.org:8443/session"] {
            assert!(https_url(url).is_none());
        }
        let settings = parse(&digest(FULL), FULL).unwrap();
        let original = Found { config: AccountConfig::guess("alice@example.org"), source: "your organisation".into() };
        assert_eq!(merge("alice@example.org", Some(original.clone()), &settings, true), Some(original));
        let body = br#"{"protocols":{"caldav":{"url":"https://other.example.net/dav"},"pop3":{"host":"bad.example/path"}}}"#;
        let settings = parse(&digest(body), body).unwrap();
        assert!(settings.pop.is_none());
        assert!(merge("alice@example.org", None, &settings, false).is_none());
        let original = Found { config: AccountConfig::guess("alice@example.org"), source: "DNS".into() };
        assert_eq!(merge("alice@example.org", Some(original.clone()), &settings, true), Some(original));
    }

    #[test]
    fn accepts_either_digest_during_rotation_but_not_unpublished_content() {
        let old = br#"{"protocols":{}}"#;
        let record = |body: &[u8]| dns::Record::Txt(vec![format!("v=UAAC1; a=sha256; d={}", digest(body))]);
        let mut lookup = |_: &str, _: u16| vec![dns::Record::Txt(vec!["v=UAAC1; a=sha256; d=invalid".into()]), record(old), record(FULL)];
        let rules = DiscoverRules::default();
        for body in [old.as_slice(), FULL] {
            let mut fetch = |_: &str| Some(json_response(body));
            assert!(discover("alice@example.org", &rules, &mut lookup, &mut fetch).is_some());
        }
        let mut fetch = |_: &str| Some(json_response(b"{}"));
        assert!(discover("alice@example.org", &rules, &mut lookup, &mut fetch).is_none());
    }

    #[test]
    fn rejects_wrong_or_ambiguous_content_type_even_with_matching_digest() {
        let record = dns::Record::Txt(vec![format!("v=UAAC1; a=sha256; d={}", digest(FULL))]);
        let mut lookup = |_: &str, _: u16| vec![record.clone()];
        let rules = DiscoverRules::default();
        for media in [None, Some("text/plain"), Some("application/jsonp"), Some("application/json, text/plain")] {
            let mut response = json_response(FULL);
            response.headers = media.into_iter().map(|value| ("Content-Type".into(), value.into())).collect();
            assert!(discover("alice@example.org", &rules, &mut lookup, &mut |_| Some(response.clone())).is_none());
        }
        let mut response = json_response(FULL);
        response.headers[0].1 = "Application/JSON; charset=utf-8".into();
        assert!(discover("alice@example.org", &rules, &mut lookup, &mut |_| Some(response.clone())).is_some());
        response.headers.push(("content-type".into(), "text/plain".into()));
        assert!(discover("alice@example.org", &rules, &mut lookup, &mut |_| Some(response.clone())).is_none());
    }

    #[test]
    fn published_urls_must_omit_explicit_ports() {
        for url in ["https://mail.example.org:443/session", "https://mail.example.org:8443/session"] {
            let body = serde_json::json!({"protocols": {"jmap": {"url": url}}}).to_string();
            assert!(parse(&digest(body.as_bytes()), body.as_bytes()).unwrap().jmap.is_none());
        }
    }

    #[test]
    fn verifies_original_domain_digest_across_bounded_https_redirects() {
        let record = dns::Record::Txt(vec![format!("v=UAAC1; a=sha256; d={}", digest(FULL))]);
        let mut lookup = |name: &str, kind| {
            assert_eq!((name, kind), ("_ua-auto-config.example.org", dns::TXT));
            vec![record.clone()]
        };
        let redirect = |target: &str| http::Response { status: 302, headers: vec![("Location".into(), target.into())], ..http::Response::default() };
        let mut fetch = |url: &str| match url {
            "https://ua-auto-config.example.org/.well-known/user-agent-configuration.json" => Some(redirect("https://provider.example/config")),
            "https://provider.example/config" => Some(json_response(FULL)),
            _ => panic!("unexpected fetch"),
        };
        let rules = DiscoverRules::default();
        assert!(discover("alice@example.org", &rules, &mut lookup, &mut fetch).is_some());
        assert!(discover("alice@example.org", &rules, &mut lookup, &mut |_| Some(redirect("http://provider.example/config"))).is_none());
        assert!(discover("alice@example.org", &rules, &mut lookup, &mut |_| Some(redirect("/loop"))).is_none());
        assert!(discover("alice@example.org", &rules, &mut |_, _| Vec::new(), &mut |_| panic!("no digest")).is_none());
        let off = DiscoverRules { dns: false, ..rules };
        assert!(discover("alice@example.org", &off, &mut |_, _| panic!("DNS disabled"), &mut |_| panic!("DNS disabled")).is_none());
    }
}

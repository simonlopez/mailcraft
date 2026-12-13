//! Finding an account's server settings from its address, the way mail clients have agreed to:
//!
//! 1. the domain's own configuration: `https://autoconfig.<domain>/mail/config-v1.1.xml` and
//!    `https://<domain>/.well-known/autoconfig/mail/config-v1.1.xml` (Mozilla's autoconfig
//!    format, the de-facto standard);
//! 2. the public ISP database (`https://autoconfig.thunderbird.net/v1.1/<domain>`);
//! 3. for the domain of its mail exchanger (MX), which covers domains hosted by Google,
//!    Microsoft, Spacemail and the like: the same database, then that provider's own
//!    configuration (`https://autoconfig.<provider>/mail/config-v1.1.xml`);
//! 4. the host an `_autodiscover._tcp` SRV record names (where Outlook looks), for the same
//!    configuration file;
//! 5. DNS SRV records (RFC 6186: `_imaps._tcp`, `_imap._tcp`, `_submissions._tcp`,
//!    `_submission._tcp`).
//!
//! The first answer wins; a POP server offered alongside is kept (`pop`) for POP accounts, and the
//! calendar and address book servers a file names (`<calendar type="caldav">`, `<addressBook
//! type="carddav">`, issue #176) for the account's calendars and contacts. Only
//! the domain's own server is told the address; the others are asked about the domain, and
//! only when the user types an address into the account dialog. Everything fetched is hostile input: sizes are capped and
//! a bad file is simply skipped.

use mailcraft_model::{AccountConfig, DavSettings, DiscoverRules, Security, ServerConfig};

use crate::xml::{self, El};

mod pacc;
pub use pacc::oauth_public;

/// Largest configuration file read.
const MAX_XML: usize = 256 << 10;

/// Settings found for an address, and where they came from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Found {
    pub config: AccountConfig,
    pub source: String,
}

/// The text of the first `<tag>` in `block`, trimmed.
fn text_of<'a>(block: &'a El, tag: &str) -> Option<&'a str> {
    block.find(tag).map(|e| e.text.trim())
}

fn server(block: &El, email: &str) -> Option<(ServerConfig, String)> {
    let host = text_of(block, "hostname")?;
    let port: u16 = text_of(block, "port")?.parse().ok()?;
    let security = match text_of(block, "socketType").unwrap_or_default().to_ascii_uppercase().as_str() {
        "SSL" | "TLS" => Security::Tls,
        "STARTTLS" => Security::StartTls,
        _ => Security::None,
    };
    let (local, domain) = email.rsplit_once('@').unwrap_or((email, ""));
    let user = text_of(block, "username").unwrap_or("%EMAILADDRESS%");
    let user = user.replace("%EMAILADDRESS%", email).replace("%EMAILLOCALPART%", local).replace("%EMAILDOMAIN%", domain);
    let host = host.replace("%EMAILDOMAIN%", domain);
    let ok = !host.is_empty() && port != 0 && host.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-'));
    ok.then_some((ServerConfig { host: host.to_ascii_lowercase(), port, security }, user))
}

/// The best IMAP and SMTP servers of a Mozilla autoconfig file, and its POP server when it has
/// one (in `pop`). Encrypted servers are preferred; one without encryption is only taken when
/// nothing else is offered.
pub fn parse_config(xml: &str, email: &str) -> Option<AccountConfig> {
    let doc = xml::parse(xml);
    let pick = |tag: &str, kind: &str| -> Option<(ServerConfig, String)> {
        let mut blocks = Vec::new();
        doc.all(tag, &mut blocks);
        let mut all: Vec<(ServerConfig, String)> =
            blocks.into_iter().filter(|b| b.attr("type") == Some(kind)).filter_map(|b| server(b, email)).collect();
        all.sort_by_key(|(s, _)| match s.security {
            Security::Tls => 0,
            Security::StartTls => 1,
            Security::None => 2,
        });
        all.into_iter().next()
    };
    let (imap, user) = pick("incomingServer", "imap")?;
    let (smtp, _) = pick("outgoingServer", "smtp")?;
    let mut c = AccountConfig::guess(email);
    c.imap = imap;
    c.smtp = smtp;
    c.username = user;
    c.pop = pick("incomingServer", "pop3").map(|(s, _)| s);
    // Calendars and contacts (issue #176), where the file names them: signed in to as the mail
    // server is (the file's own user name is the same address in every one seen).
    let dav = |tag: &str, kind: &str| -> String {
        let mut blocks = Vec::new();
        doc.all(tag, &mut blocks);
        blocks.into_iter().filter(|b| b.attr("type") == Some(kind)).find_map(|b| dav_url(text_of(b, "serverURL")?, email)).unwrap_or_default()
    };
    let (caldav, carddav) = (dav("calendar", "caldav"), dav("addressBook", "carddav"));
    if !caldav.is_empty() || !carddav.is_empty() {
        c.dav = Some(DavSettings { caldav, carddav, username: None });
    }
    Some(c)
}

/// A calendar or address book server's address from a configuration file: https alone (the file
/// came from the network, and the password goes there), with the address's parts put in.
fn dav_url(given: &str, email: &str) -> Option<String> {
    let (local, domain) = email.rsplit_once('@').unwrap_or((email, ""));
    let url = given.trim().replace("%EMAILADDRESS%", email).replace("%EMAILLOCALPART%", local).replace("%EMAILDOMAIN%", domain);
    let host = url.get(..8).filter(|s| s.eq_ignore_ascii_case("https://")).and_then(|_| url.get(8..))?.split(['/', '?', '#']).next()?;
    let ok = url.len() <= 2048 && !host.is_empty() && !url.chars().any(|c| c.is_whitespace() || c.is_control());
    ok.then_some(url)
}

/// The registrable part of a host name (`aspmx.l.google.com` → `google.com`; two-letter country
/// domains keep one more label: `mx.example.co.uk` → `example.co.uk`).
pub fn base_domain(host: &str) -> String {
    let labels: Vec<&str> = host.trim_end_matches('.').split('.').filter(|l| !l.is_empty()).collect();
    let n = labels.len();
    let keep = if n >= 3
        && labels.get(n - 1).is_some_and(|t| t.len() == 2)
        && labels.get(n - 2).is_some_and(|s| ["co", "com", "net", "org", "ac", "gov", "edu", "ne", "or"].contains(s))
    {
        3
    } else {
        2
    };
    labels[n.saturating_sub(keep)..].join(".")
}

/// The lookups, injectable for tests.
pub struct Lookups<'a> {
    /// GET a URL; the body when it answered 200.
    pub fetch: &'a mut dyn FnMut(&str) -> Option<String>,
    pub mx: &'a mut dyn FnMut(&str) -> Vec<String>,
    pub srv: &'a mut dyn FnMut(&str) -> Option<(String, u16)>,
}

/// Find settings for `email` (see the module docs for the order).
pub fn discover_with(email: &str, l: &mut Lookups<'_>) -> Option<Found> {
    discover_ruled(email, l, &DiscoverRules::default())
}

/// [`discover_with`] the ways `rules` allow (an organisation's, issue #245): its own autoconfig
/// file first, then each way it hasn't turned off.
pub fn discover_ruled(email: &str, l: &mut Lookups<'_>, rules: &DiscoverRules) -> Option<Found> {
    let email = email.trim();
    let domain = jmap_host(email.rsplit_once('@')?.1)?;
    let enc = crate::http::pct(email);
    let try_url = |l: &mut Lookups<'_>, url: &str| (l.fetch)(url).and_then(|x| parse_config(&x, email));
    // The organisation's own file, asked about the address.
    if let Some(url) = rules.autoconfig.as_deref().filter(|u| u.starts_with("https://")) {
        let asked = if url.contains('?') { format!("{url}&emailaddress={enc}") } else { format!("{url}?emailaddress={enc}") };
        if let Some(c) = try_url(l, &asked) {
            return Some(Found { config: c, source: "your organisation".into() });
        }
    }
    if rules.domain {
        for url in [
            format!("https://autoconfig.{domain}/mail/config-v1.1.xml?emailaddress={enc}"),
            format!("https://{domain}/.well-known/autoconfig/mail/config-v1.1.xml"),
        ] {
            if let Some(c) = try_url(l, &url) {
                return Some(Found { config: c, source: domain.clone() });
            }
        }
    }
    if rules.thunderbird
        && let Some(c) = try_url(l, &format!("https://autoconfig.thunderbird.net/v1.1/{domain}"))
    {
        return Some(Found { config: c, source: "the ISP database".into() });
    }
    if rules.mx
        && let Some(mx) = (l.mx)(&domain).into_iter().next()
    {
        let base = base_domain(&mx);
        if base != domain {
            if rules.thunderbird
                && let Some(c) = try_url(l, &format!("https://autoconfig.thunderbird.net/v1.1/{base}"))
            {
                return Some(Found { config: c, source: format!("the ISP database ({base} handles this domain's mail)") });
            }
            // The mail provider's own configuration (asked about the domain, not the address).
            if let Some(c) = try_url(l, &format!("https://autoconfig.{base}/mail/config-v1.1.xml?emaildomain={domain}")) {
                return Some(Found { config: c, source: base });
            }
        }
    }
    if !rules.dns {
        return None;
    }
    // Where Outlook looks: the host an `_autodiscover._tcp` record names, which providers point
    // at their configuration server.
    if let Some((host, _)) = (l.srv)(&format!("_autodiscover._tcp.{domain}"))
        && host.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-'))
        && let Some(c) = try_url(l, &format!("https://{host}/mail/config-v1.1.xml?emaildomain={domain}"))
    {
        return Some(Found { config: c, source: base_domain(&host) });
    }
    let imap = (l.srv)(&format!("_imaps._tcp.{domain}"))
        .map(|(h, p)| ServerConfig { host: h, port: p, security: Security::Tls })
        .or_else(|| (l.srv)(&format!("_imap._tcp.{domain}")).map(|(h, p)| ServerConfig { host: h, port: p, security: Security::StartTls }));
    let smtp = (l.srv)(&format!("_submissions._tcp.{domain}"))
        .map(|(h, p)| ServerConfig { host: h, port: p, security: Security::Tls })
        .or_else(|| (l.srv)(&format!("_submission._tcp.{domain}")).map(|(h, p)| ServerConfig { host: h, port: p, security: Security::StartTls }));
    if let (Some(imap), Some(smtp)) = (imap, smtp) {
        let mut c = AccountConfig::guess(email);
        c.imap = imap;
        c.smtp = smtp;
        return Some(Found { config: c, source: "DNS (SRV records)".into() });
    }
    None
}

/// The servers an address's mail service gives, each where a certificate made out to `names` is
/// for it (issue #402): `None` for a kind it isn't, or that wasn't found.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProviderServers {
    pub imap: Option<ServerConfig>,
    pub pop: Option<ServerConfig>,
    pub smtp: Option<ServerConfig>,
}

/// The servers the ISP database gives for `email`'s domain, then for its mail exchanger's, the
/// ways `rules` allow, where a certificate made out to `names` is for them (issue #402): what a
/// domain's own name for its mail service's server can be changed to, the connection then
/// checked in full. The ISP database alone, over HTTPS: a network that answers for the domain's
/// own names (its autoconfig file, its SRV records, a provider named by its MX) could name a
/// server of its own, with a certificate for it.
pub fn provider_servers_ruled(email: &str, names: &[String], l: &mut Lookups<'_>, rules: &DiscoverRules) -> ProviderServers {
    let mut found = ProviderServers::default();
    let Some(domain) = email.trim().rsplit_once('@').map(|(_, d)| d.trim().to_ascii_lowercase()) else { return found };
    if !rules.thunderbird || !domain.contains('.') || !domain.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-')) {
        return found;
    }
    let mut domains = vec![domain.clone()];
    if rules.mx
        && let Some(mx) = (l.mx)(&domain).into_iter().next()
    {
        let base = base_domain(&mx);
        if base != domain && base.contains('.') && base.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-')) {
            domains.push(base);
        }
    }
    let covered = |s: Option<ServerConfig>| s.filter(|s| s.security != Security::None && crate::stream::trust::names_host(names, &s.host));
    for d in domains {
        let Some(c) = (l.fetch)(&format!("https://autoconfig.thunderbird.net/v1.1/{d}")).and_then(|x| parse_config(&x, email)) else { continue };
        found.imap = found.imap.or_else(|| covered(Some(c.imap.clone())));
        found.pop = found.pop.or_else(|| covered(c.pop.clone()));
        found.smtp = found.smtp.or_else(|| covered(Some(c.smtp.clone())));
    }
    found
}

/// [`provider_servers_ruled`] over the network.
pub fn provider_servers(email: &str, names: &[String], rules: &DiscoverRules) -> ProviderServers {
    live(|l| provider_servers_ruled(email, names, l, rules))
}

/// Find settings for `email` over the network.
pub fn discover(email: &str) -> Option<Found> {
    discover_by(email, &DiscoverRules::default())
}

/// [`discover`] the ways `rules` allow.
pub fn discover_by(email: &str, rules: &DiscoverRules) -> Option<Found> {
    live(|l| discover_ruled(email, l, rules))
}

/// Discover both traditional settings and a JMAP candidate for the account wizard.
/// Preserve the traditional servers when both protocols are available. An unauthenticated
/// JMAP result is never itself an instruction to connect or persist an account.
pub fn discover_all(email: &str, rules: &DiscoverRules) -> Option<Found> {
    let traditional = discover_by(email, rules);
    let legacy = traditional.is_some();
    let mut document = None;
    let jmap = discover_jmap_cached(email, rules, &mut document, traditional.as_ref());
    let found = with_jmap_candidate(email, traditional, jmap);
    match document.unwrap_or_else(|| pacc::discover(email, rules, &mut crate::dns::lookup, &mut |url| fetch_json(url, true))) {
        Some(settings) => pacc::merge(email, found, &settings, legacy),
        None => found,
    }
}

fn with_jmap_candidate(email: &str, traditional: Option<Found>, jmap: Option<JmapCandidate>) -> Option<Found> {
    let Some(candidate) = jmap else { return traditional };
    let mut found = traditional.unwrap_or_else(|| Found { config: AccountConfig::guess(email), source: "guessed IMAP/SMTP settings".into() });
    found.config.jmap_tls13 = candidate.source == "JMAP PACC";
    found.config.jmap = Some(candidate.session_url);
    found.source = format!("{}; {}", found.source, candidate.source);
    Some(found)
}

/// An unauthenticated JMAP discovery result (RFC 8620 §2.2). This is only a candidate:
/// the account must still be checked with the JMAP client, and the user must approve the
/// destination before any password or token is sent. A 401 is not proof of JMAP support.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JmapCandidate {
    pub session_url: String,
    pub source: &'static str,
    pub requires_authentication: bool,
}

const JMAP_WELL_KNOWN: &str = "/.well-known/jmap";
const MAX_JMAP_SESSION: usize = 1 << 20;
const MAX_JMAP_TARGETS: usize = 4;
#[cfg(test)]
const JMAP_CORE: &str = "urn:ietf:params:jmap:core";
#[cfg(test)]
const JMAP_MAIL: &str = "urn:ietf:params:jmap:mail";

/// Only DNS host names, never a URL, user info, path or port supplied by a DNS answer.
/// Accept a trailing root label, but not an empty name (the SRV service-unavailable marker).
fn jmap_host(name: &str) -> Option<String> {
    let host = mailcraft_jmap::url::ascii_hostname(name)?;
    let valid = host.contains('.')
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        });
    valid.then_some(host)
}

fn jmap_well_known(host: &str, port: u16) -> String {
    if port == 443 { format!("https://{host}{JMAP_WELL_KNOWN}") } else { format!("https://{host}:{port}{JMAP_WELL_KNOWN}") }
}

/// A random choice from 0 through max, inclusive. Failure to obtain randomness must not
/// prevent discovery; the first eligible target can still be tried.
fn jmap_draw(max: u32) -> u32 {
    use ring::rand::{SecureRandom, SystemRandom};
    let mut bytes = [0; 4];
    if SystemRandom::new().fill(&mut bytes).is_err() {
        return 0;
    }
    u32::from_le_bytes(bytes) % (max + 1)
}

/// SRV ordering follows RFC 2782: lower priority first, weighted selection within a
/// priority group without replacement. Bound the number of hosts tried over the network.
fn jmap_targets(records: Vec<crate::dns::Record>, draw: &mut impl FnMut(u32) -> u32) -> Vec<String> {
    let mut targets: Vec<_> = records
        .into_iter()
        .take(64)
        .filter_map(|record| match record {
            crate::dns::Record::Srv { priority, weight, port, target } if port != 0 => Some((priority, weight, port, jmap_host(&target)?)),
            _ => None,
        })
        .collect();
    targets.sort();
    let mut urls = Vec::new();
    while !targets.is_empty() && urls.len() < MAX_JMAP_TARGETS {
        let priority = targets[0].0;
        let count = targets.iter().take_while(|t| t.0 == priority).count();
        let sum: u32 = targets.iter().take(count).map(|t| u32::from(t.1)).sum();
        let index = if sum == 0 {
            usize::try_from(draw(u32::try_from(count.saturating_sub(1)).unwrap_or(0))).unwrap_or(0).min(count - 1)
        } else {
            let choice = draw(sum).min(sum);
            let mut running = 0u32;
            targets
                .iter()
                .take(count)
                .position(|t| {
                    running += u32::from(t.1);
                    running >= choice
                })
                .unwrap_or(0)
        };
        let (_, _, port, host) = targets.remove(index);
        let url = jmap_well_known(&host, port);
        if !urls.contains(&url) {
            urls.push(url);
        }
    }
    urls
}

/// Probe a Session resource without credentials. A valid-looking public Session or a
/// challenge with WWW-Authenticate is a candidate; an arbitrary web page is not.
/// Follow at most the HTTP layer's redirect limit, retaining the final destination so
/// a caller can show the actual host and port before authenticating.
fn probe_jmap(
    start: &str,
    source: &'static str,
    require_basic: bool,
    fetch: &mut impl FnMut(&str) -> Option<crate::http::Response>,
) -> Option<JmapCandidate> {
    let mut url = crate::http::Url::parse(start).ok()?;
    for _ in 0..=crate::http::MAX_REDIRECTS {
        if !url.https || (require_basic && url.port != 443) {
            return None;
        }
        url.host = jmap_host(&url.host)?;
        let address = format!("{}{}", url.origin(), url.path);
        if address.len() > 2048 {
            return None;
        }
        let response = fetch(&address)?;
        if let Some(next) = crate::http::next_hop(&url, &response).ok()? {
            url = next;
            continue;
        }
        // PACC's password flow must not select a server advertising only OAuth or
        // Digest: the current JMAP client can send Basic or a pre-existing bearer token.
        let requires_authentication = response.status == 401
            && response.headers.iter().filter(|(name, _)| name.eq_ignore_ascii_case("WWW-Authenticate")).any(|(_, value)| {
                if require_basic {
                    crate::http::auth::challenges(value).iter().any(|(scheme, _)| scheme == "basic")
                } else {
                    !value.trim().is_empty()
                }
            });
        let looks_like_session = response.ok() && mailcraft_jmap::discovery::looks_like_mail_session(&response.body);
        return (requires_authentication || looks_like_session).then_some(JmapCandidate { session_url: address, source, requires_authentication });
    }
    None
}

/// Discover a JMAP candidate separately from traditional autoconfiguration. The organisation's
/// DNS and domain switches apply. No username, password, cookie or bearer token is sent, and
/// a failure leaves the existing IMAP/POP/Exchange discovery paths untouched.
pub fn discover_jmap(email: &str, rules: &DiscoverRules) -> Option<JmapCandidate> {
    discover_jmap_cached(email, rules, &mut None, None)
}

fn fetch_json(url: &str, pacc: bool) -> Option<crate::http::Response> {
    let request = crate::http::Request::get(url, MAX_JMAP_SESSION).header("Accept", "application/json").header("Accept-Encoding", "identity");
    let mut conn = if pacc { crate::http::Conn::open_tls13(url) } else { crate::http::Conn::open(url) }.ok()?;
    conn.send(&request).ok()
}

fn discover_jmap_cached(
    email: &str,
    rules: &DiscoverRules,
    document: &mut Option<Option<pacc::Settings>>,
    provider: Option<&Found>,
) -> Option<JmapCandidate> {
    discover_jmap_with(email, rules, &mut crate::dns::lookup, &mut fetch_json, &mut jmap_draw, document, provider)
}

fn discover_jmap_with(
    email: &str,
    rules: &DiscoverRules,
    lookup: &mut impl FnMut(&str, u16) -> Vec<crate::dns::Record>,
    fetch: &mut impl FnMut(&str, bool) -> Option<crate::http::Response>,
    draw: &mut impl FnMut(u32) -> u32,
    document: &mut Option<Option<pacc::Settings>>,
    provider: Option<&Found>,
) -> Option<JmapCandidate> {
    let (local, domain) = email.trim().rsplit_once('@')?;
    if local.is_empty() || local.contains('@') {
        return None;
    }
    let domain = jmap_host(domain)?;
    if rules.dns {
        let records = lookup(&format!("_jmap._tcp.{domain}"), crate::dns::SRV);
        // DNS represents the root target as an empty string. An explicit no-service
        // answer must not be interpreted as a server on the email domain.
        if records.iter().any(|r| matches!(r, crate::dns::Record::Srv { target, .. } if target.is_empty() || target == ".")) {
            return None;
        }
        for address in jmap_targets(records, draw) {
            if let Some(candidate) = probe_jmap(&address, "JMAP DNS (SRV records)", false, &mut |url| fetch(url, false)) {
                return Some(candidate);
            }
        }
    }
    if rules.domain {
        if let Some(candidate) = probe_jmap(&jmap_well_known(&domain, 443), "JMAP well-known", false, &mut |url| fetch(url, false)) {
            return Some(candidate);
        }
        let settings = document.get_or_insert_with(|| pacc::discover(email, rules, lookup, &mut |url| fetch(url, true)));
        if let Some(url) = settings.as_ref().and_then(|settings| settings.jmap.as_deref()) {
            return probe_jmap(url, "JMAP PACC", true, &mut |url| fetch(url, true));
        }
        // Some providers serve all protocols on the same host but publish only
        // traditional autoconfig for the email domain. Probe the actual encrypted
        // mail hosts, not guessed names or arbitrary MX servers. Never send credentials.
        // An explicit no-service SRV answer has already returned above.
        if let Some(found) = provider {
            let config = &found.config;
            let mut tried = vec![domain];
            for server in std::iter::once(&config.imap).chain(config.pop.iter()).chain(std::iter::once(&config.smtp)) {
                if server.security == Security::None {
                    continue;
                }
                let Some(host) = jmap_host(&server.host) else { continue };
                if tried.contains(&host) {
                    continue;
                }
                let address = jmap_well_known(&host, 443);
                tried.push(host);
                if let Some(candidate) = probe_jmap(&address, "JMAP discovered mail host", false, &mut |url| fetch(url, false)) {
                    return Some(candidate);
                }
            }
        }
    }
    None
}

#[cfg(test)]
mod jmap_discovery_tests {
    use super::*;
    use crate::{dns::Record, http::Response};

    fn srv(priority: u16, weight: u16, port: u16, target: &str) -> Record {
        Record::Srv { priority, weight, port, target: target.into() }
    }

    fn challenge() -> Response {
        Response { status: 401, headers: vec![("WWW-Authenticate".into(), "Basic realm=\"JMAP\"".into())], ..Response::default() }
    }

    fn redirect(location: &str) -> Response {
        Response { status: 302, headers: vec![("Location".into(), location.into())], ..Response::default() }
    }

    #[test]
    fn jmap_candidate_preserves_traditional_settings() {
        let email = "alice@example.org";
        let mut traditional = AccountConfig::guess(email);
        traditional.imap.host = "imap.provider.example".into();
        traditional.smtp.host = "smtp.provider.example".into();
        let found = Found { config: traditional.clone(), source: "ISP".into() };
        assert_eq!(with_jmap_candidate(email, Some(found.clone()), None), Some(found.clone()));
        let candidate = JmapCandidate {
            session_url: "https://jmap.provider.example/.well-known/jmap".into(),
            source: "JMAP DNS (SRV records)",
            requires_authentication: true,
        };
        let merged = with_jmap_candidate(email, Some(found), Some(candidate.clone())).unwrap();
        assert_eq!(merged.config.imap, traditional.imap);
        assert_eq!(merged.config.smtp, traditional.smtp);
        assert_eq!(merged.config.jmap.as_deref(), Some(candidate.session_url.as_str()));
        assert!(!merged.config.jmap_tls13);
        let pacc = JmapCandidate { source: "JMAP PACC", ..candidate.clone() };
        assert!(with_jmap_candidate(email, None, Some(pacc)).unwrap().config.jmap_tls13);
        let only = with_jmap_candidate(email, None, Some(candidate)).unwrap();
        assert_eq!(only.config.imap, AccountConfig::guess(email).imap);
        assert!(only.source.contains("guessed IMAP/SMTP"));
        assert!(with_jmap_candidate(email, None, None).is_none());
    }

    #[test]
    fn jmap_srv_priority_weight_port_and_https_redirect() {
        let mut asked = Vec::new();
        let candidate = discover_jmap_with(
            "alice@example.org",
            &DiscoverRules::default(),
            &mut |name, kind| {
                assert_eq!(kind, crate::dns::SRV);
                assert_eq!(name, "_jmap._tcp.example.org");
                vec![srv(10, 100, 443, "backup.example.org"), srv(0, 0, 443, "low.example.org"), srv(0, 5, 8443, "mail.example.org.")]
            },
            &mut |url, strict| {
                assert!(!strict, "SRV remains compatible with TLS 1.2");
                asked.push(url.to_string());
                match url {
                    "https://mail.example.org:8443/.well-known/jmap" => Some(redirect("/jmap/session")),
                    "https://mail.example.org:8443/jmap/session" => Some(challenge()),
                    _ => None,
                }
            },
            &mut |max| max,
            &mut None,
            None,
        )
        .unwrap();
        assert_eq!(candidate.session_url, "https://mail.example.org:8443/jmap/session");
        assert!(candidate.requires_authentication);
        assert_eq!(candidate.source, "JMAP DNS (SRV records)");
        assert_eq!(asked.len(), 2);
    }

    #[test]
    fn jmap_falls_back_to_domain_and_checks_public_session() {
        let mut asked = Vec::new();
        let candidate = discover_jmap_with(
            "alice@Example.ORG",
            &DiscoverRules::default(),
            &mut |_, _| vec![srv(0, 1, 443, "bad.example.org")],
            &mut |url, strict| {
                assert!(!strict);
                asked.push(url.to_string());
                let body = if url.contains("bad.example.org") {
                    b"<html>not JMAP</html>".to_vec()
                } else {
                    serde_json::json!({
                        "capabilities": { (JMAP_CORE): {}, (JMAP_MAIL): {} },
                        "apiUrl": "/jmap",
                        "primaryAccounts": { (JMAP_MAIL): "mail" }
                    })
                    .to_string()
                    .into_bytes()
                };
                Some(Response { status: 200, body, ..Response::default() })
            },
            &mut |_| 0,
            &mut None,
            None,
        )
        .unwrap();
        assert_eq!(asked, ["https://bad.example.org/.well-known/jmap", "https://example.org/.well-known/jmap"]);
        assert_eq!(candidate.session_url, "https://example.org/.well-known/jmap");
        assert!(!candidate.requires_authentication);
    }

    #[test]
    fn jmap_rejects_bad_targets_downgrades_and_redirect_loops() {
        for host in ["evil.example/path", "user@evil.example", "evil.example:443", "-bad.example", "bad..example"] {
            assert!(jmap_targets(vec![srv(0, 1, 443, host)], &mut |_| 0).is_empty());
        }
        let start = "https://example.org/.well-known/jmap";
        assert!(probe_jmap(start, "test", false, &mut |_| Some(redirect("http://example.org/jmap"))).is_none());
        assert!(probe_jmap(start, "test", false, &mut |_| Some(redirect(start))).is_none());
        assert!(probe_jmap(start, "test", false, &mut |_| Some(Response { status: 401, ..Response::default() })).is_none());
        assert!(probe_jmap(start, "test", false, &mut |_| Some(Response { status: 200, body: b"{}".to_vec(), ..Response::default() })).is_none());
        // Discovery retains a cross-domain destination only as an untrusted candidate.
        let found = probe_jmap(start, "test", false, &mut |url| {
            if url == start { Some(redirect("https://provider.example/jmap")) } else { Some(challenge()) }
        })
        .unwrap();
        assert_eq!(found.session_url, "https://provider.example/jmap");
        assert!(found.requires_authentication);
    }

    #[test]
    fn discovery_uses_ascii_dns_names_for_idn_addresses() {
        let found = discover_jmap_with(
            "alice@bücher.example",
            &DiscoverRules::default(),
            &mut |name, kind| {
                assert_eq!((name, kind), ("_jmap._tcp.xn--bcher-kva.example", crate::dns::SRV));
                vec![srv(0, 1, 443, "bücher.example")]
            },
            &mut |url, strict| {
                assert_eq!(url, "https://xn--bcher-kva.example/.well-known/jmap");
                assert!(!strict);
                Some(challenge())
            },
            &mut |_| 0,
            &mut None,
            None,
        )
        .unwrap();
        assert_eq!(found.session_url, "https://xn--bcher-kva.example/.well-known/jmap");
    }

    #[test]
    fn pacc_jmap_probe_requires_supported_password_authentication() {
        let start = "https://mail.example.org/jmap/session";
        let probe = |headers: Vec<(String, String)>| {
            probe_jmap(start, "JMAP PACC", true, &mut |_| Some(Response { status: 401, headers: headers.clone(), ..Response::default() }))
        };
        let auth = |value: &str| ("WWW-Authenticate".into(), value.into());
        assert!(probe(vec![auth("Bearer realm=\"mail\"")]).is_none());
        assert!(probe(vec![auth("Digest realm=\"mail\", nonce=\"n\"")]).is_none());
        assert!(probe(vec![auth("Bearer realm=\"Basic\"")]).is_none());
        assert!(probe(vec![auth("Bearer realm=\"mail\""), auth("Basic realm=\"mail\"")]).is_some());
        assert!(probe(vec![auth("Bearer realm=\"mail\", bAsIc realm=\"mail\"")]).is_some());
        assert!(probe_jmap(start, "JMAP PACC", true, &mut |_| Some(redirect("https://mail.example.org:8443/session"))).is_none());
    }

    fn pacc_record(body: &[u8]) -> Record {
        let digest = mailcraft_model::base64::encode(ring::digest::digest(&ring::digest::SHA256, body).as_ref());
        Record::Txt(vec!["v=UAAC1; a=sha256; ".into(), format!("d={digest}")])
    }

    #[test]
    fn pacc_fallback_probes_the_advertised_session() {
        let body = br#"{"protocols":{"jmap":{"url":"https://mail.example.org/jmap/session"}}}"#;
        let mut asked = Vec::new();
        let found = discover_jmap_with(
            "alice@example.org",
            &DiscoverRules::default(),
            &mut |name, kind| match (name, kind) {
                ("_jmap._tcp.example.org", crate::dns::SRV) => Vec::new(),
                ("_ua-auto-config.example.org", crate::dns::TXT) => vec![pacc_record(body)],
                _ => panic!("unexpected DNS query"),
            },
            &mut |url, strict| {
                assert_eq!(strict, url != "https://example.org/.well-known/jmap");
                asked.push(url.to_string());
                match url {
                    "https://ua-auto-config.example.org/.well-known/user-agent-configuration.json" => {
                        Some(Response { status: 200, headers: vec![("Content-Type".into(), "application/json".into())], body: body.to_vec() })
                    }
                    "https://mail.example.org/jmap/session" => Some(challenge()),
                    _ => None,
                }
            },
            &mut |_| 0,
            &mut None,
            None,
        )
        .unwrap();
        assert_eq!(found.session_url, "https://mail.example.org/jmap/session");
        assert_eq!(found.source, "JMAP PACC");
        assert!(found.requires_authentication);
        assert_eq!(asked.len(), 3);
    }

    #[test]
    fn discovers_jmap_on_the_configured_mail_host_after_domain_discovery_fails() {
        let email = "alice@example.org";
        let mut config = AccountConfig::guess(email);
        config.imap = ServerConfig { host: "mail.provider.example".into(), port: 993, security: Security::Tls };
        config.smtp = ServerConfig { host: "mail.provider.example".into(), port: 465, security: Security::Tls };
        let provider = Found { config, source: "provider autoconfig".into() };
        let body = serde_json::json!({"capabilities": {(JMAP_CORE): {}, (JMAP_MAIL): {}}}).to_string().into_bytes();
        let mut asked = Vec::new();
        let candidate = discover_jmap_with(
            email,
            &DiscoverRules::default(),
            &mut |_, _| Vec::new(),
            &mut |url, strict| {
                assert!(!strict);
                asked.push(url.to_string());
                match url {
                    "https://example.org/.well-known/jmap" => None,
                    "https://mail.provider.example/.well-known/jmap" => Some(redirect("/jmap/session")),
                    "https://mail.provider.example/jmap/session" => Some(Response { status: 200, body: body.clone(), ..Response::default() }),
                    _ => panic!("unexpected probe"),
                }
            },
            &mut |_| 0,
            &mut None,
            Some(&provider),
        )
        .unwrap();
        assert_eq!(candidate.session_url, "https://mail.provider.example/jmap/session");
        assert_eq!(candidate.source, "JMAP discovered mail host");
        let merged = with_jmap_candidate(email, Some(provider.clone()), Some(candidate)).unwrap();
        assert_eq!(merged.config.jmap.as_deref(), Some("https://mail.provider.example/jmap/session"));
        assert_eq!(merged.config.imap, provider.config.imap);
        assert_eq!(asked.len(), 3);

        assert!(
            discover_jmap_with(
                email,
                &DiscoverRules::default(),
                &mut |_, _| vec![srv(0, 0, 0, "")],
                &mut |_, _| panic!("explicit no-service must not probe the mail host"),
                &mut |_| 0,
                &mut None,
                Some(&provider),
            )
            .is_none()
        );
    }

    #[test]
    fn jmap_respects_discovery_rules_and_no_service_record() {
        let off = DiscoverRules { dns: false, domain: false, ..DiscoverRules::default() };
        assert!(
            discover_jmap_with(
                "alice@example.org",
                &off,
                &mut |_, _| panic!("DNS disabled"),
                &mut |_, _| panic!("domain disabled"),
                &mut |_| 0,
                &mut None,
                None,
            )
            .is_none()
        );
        assert!(
            discover_jmap_with(
                "alice@example.org",
                &DiscoverRules::default(),
                &mut |_, _| vec![srv(0, 0, 0, "")],
                &mut |_, _| panic!("service explicitly unavailable"),
                &mut |_| 0,
                &mut None,
                None,
            )
            .is_none()
        );
        assert!(
            discover_jmap_with(
                "alice@bad.example/path",
                &DiscoverRules::default(),
                &mut |_, _| panic!("invalid domain"),
                &mut |_, _| panic!("invalid domain"),
                &mut |_| 0,
                &mut None,
                None,
            )
            .is_none()
        );
    }
}

/// `f` with the network's lookups.
fn live<T>(f: impl FnOnce(&mut Lookups<'_>) -> T) -> T {
    let mut fetch = |url: &str| {
        crate::http::get(url, MAX_XML)
            .ok()
            .filter(|r| r.ok() && r.header("content-type").is_none_or(|t| t.contains("xml") || t.contains("text")))
            .map(|r| String::from_utf8_lossy(&r.body).to_string())
    };
    let mut mx = crate::dns::mx;
    let mut srv = crate::dns::srv;
    f(&mut Lookups { fetch: &mut fetch, mx: &mut mx, srv: &mut srv })
}

#[cfg(test)]
mod tests {
    use super::*;

    const XML: &str = r#"<?xml version="1.0"?>
<clientConfig version="1.1">
  <emailProvider id="example.org">
    <incomingServer type="pop3"><hostname>pop.example.org</hostname><port>995</port><socketType>SSL</socketType></incomingServer>
    <incomingServer type="imap"><hostname>plain.example.org</hostname><port>143</port><socketType>plain</socketType><username>%EMAILADDRESS%</username></incomingServer>
    <incomingServer type='imap'>
      <hostname>imap.example.org</hostname>
      <port>993</port>
      <socketType>SSL</socketType>
      <username>%EMAILLOCALPART%</username>
    </incomingServer>
    <outgoingServer type="smtp"><hostname>smtp.%EMAILDOMAIN%</hostname><port>587</port><socketType>STARTTLS</socketType></outgoingServer>
  </emailProvider>
</clientConfig>"#;

    #[test]
    fn reads_mozilla_autoconfig() {
        let c = parse_config(XML, "zoe@example.org").unwrap();
        assert_eq!(c.imap, ServerConfig { host: "imap.example.org".into(), port: 993, security: Security::Tls }, "encrypted IMAP wins");
        assert_eq!(c.smtp, ServerConfig { host: "smtp.example.org".into(), port: 587, security: Security::StartTls });
        assert_eq!(c.username, "zoe");
        assert!(parse_config("<html>nope</html>", "a@b.c").is_none());
        assert!(
            parse_config(&XML.replace("<port>993</port>", "<port>x</port>").replace("<port>143</port>", "<port>0</port>"), "z@example.org").is_none()
        );
        let evil = XML.replace("imap.example.org", "imap.example.org/../x");
        assert_eq!(parse_config(&evil, "z@example.org").unwrap().imap.host, "plain.example.org", "bad host names are skipped");
    }

    /// A provider's file is read as XML: a server in a comment isn't offered, and character
    /// references and CDATA are read as such.
    /// Issue #176: the calendar and address book servers a file names come with the mail
    /// servers; one that isn't https, or is junk, is left out.
    #[test]
    fn reads_calendar_and_contacts_servers() {
        let xml = XML.replace(
            "</emailProvider>",
            r#"</emailProvider>
  <addressBook type="carddav"><username>%EMAILADDRESS%</username><authentication>http-basic</authentication>
    <serverURL>https://cloud.example.org/remote.php/dav</serverURL></addressBook>
  <calendar type="caldav"><serverURL>https://cloud.%EMAILDOMAIN%/remote.php/dav/calendars/%EMAILLOCALPART%/</serverURL></calendar>"#,
        );
        let c = parse_config(&xml, "zoe@example.org").unwrap();
        let dav = c.dav.unwrap();
        assert_eq!(dav.carddav, "https://cloud.example.org/remote.php/dav");
        assert_eq!(dav.caldav, "https://cloud.example.org/remote.php/dav/calendars/zoe/");
        assert_eq!(dav.username, None, "signed in to as the mail server is");
        assert_eq!(parse_config(XML, "zoe@example.org").unwrap().dav, None, "none named");
        for bad in ["http://cloud.example.org/dav", "ftp://x", "https://", "https:// spaced.example/", "javascript:alert(1)", ""] {
            let xml = XML.replace("</emailProvider>", &format!(r#"</emailProvider><calendar type="caldav"><serverURL>{bad}</serverURL></calendar>"#));
            assert_eq!(parse_config(&xml, "zoe@example.org").unwrap().dav, None, "{bad}");
        }
        assert_eq!(dav_url(&format!("https://x.example/{}", "a".repeat(3000)), "z@x.example"), None, "too long");
    }

    #[test]
    fn reads_comments_references_and_cdata_as_xml() {
        const FILE: &str = r#"<clientConfig version="1.1"><emailProvider id="example.org">
            <!-- Retired: <incomingServer type="imap"><hostname>old.example.org</hostname><port>993</port><socketType>SSL</socketType></incomingServer> -->
            <incomingServer type="imap"><hostname><![CDATA[imap.example.org]]></hostname><port>&#57;93</port><socketType>SSL</socketType><username>&#37;EMAILLOCALPART&#x25;</username></incomingServer>
            <outgoingServer type="smtp"><hostname>smtp.example.org</hostname><port>465</port><socketType>SSL</socketType></outgoingServer>
        </emailProvider></clientConfig>"#;
        let c = parse_config(FILE, "zoe@example.org").unwrap();
        assert_eq!(c.imap, ServerConfig { host: "imap.example.org".into(), port: 993, security: Security::Tls });
        assert_eq!(c.username, "zoe");
    }

    /// Live: real DNS and the real ISP database (only domain names are sent). Run by hand with
    /// `cargo test -p mailcraft-net -- --ignored live_`.
    #[test]
    #[ignore = "needs the internet"]
    fn live_discovery() {
        assert!(!crate::dns::mx("gmail.com").is_empty(), "MX lookup through the system resolver");
        let f = discover("someone@gmail.com").unwrap();
        assert_eq!(f.config.imap.host, "imap.gmail.com");
        println!("gmail.com: {} ({}); smtp {}:{}", f.config.imap.host, f.source, f.config.smtp.host, f.config.smtp.port);
    }

    /// A domain hosted by a provider that publishes its own configuration (not in the ISP
    /// database) and points Outlook at it with an `_autodiscover._tcp` record.
    #[test]
    fn hosted_domains_find_their_provider() {
        const HOSTED: &str = r#"<clientConfig version="1.1"><emailProvider id="mailhost.example">
            <incomingServer type="imap"><hostname>mail.mailhost.example</hostname><port>993</port><socketType>SSL</socketType><username>%EMAILADDRESS%</username></incomingServer>
            <incomingServer type="pop3"><hostname>mail.mailhost.example</hostname><port>995</port><socketType>SSL</socketType><username>%EMAILADDRESS%</username></incomingServer>
            <outgoingServer type="smtp"><hostname>mail.mailhost.example</hostname><port>587</port><socketType>STARTTLS</socketType></outgoingServer>
            <outgoingServer type="smtp"><hostname>mail.mailhost.example</hostname><port>465</port><socketType>SSL</socketType></outgoingServer>
        </emailProvider></clientConfig>"#;
        // Through the mail exchanger's provider.
        let mut asked = Vec::new();
        let mut fetch = |url: &str| {
            asked.push(url.to_string());
            url.starts_with("https://autoconfig.mailhost.example/").then(|| HOSTED.to_string())
        };
        let mut mx = |_: &str| vec!["mx1.mailhost.example".to_string()];
        let mut srv = |_: &str| None;
        let f = discover_with("zoe@studio.example", &mut Lookups { fetch: &mut fetch, mx: &mut mx, srv: &mut srv }).unwrap();
        assert_eq!(f.source, "mailhost.example");
        assert_eq!((f.config.imap.host.as_str(), f.config.smtp.port, f.config.smtp.security), ("mail.mailhost.example", 465, Security::Tls));
        assert_eq!(f.config.pop, Some(ServerConfig { host: "mail.mailhost.example".into(), port: 995, security: Security::Tls }));
        assert_eq!(f.config.username, "zoe@studio.example");
        assert!(
            asked.iter().filter(|u| !u.contains("autoconfig.studio.example")).all(|u| !u.contains("zoe")),
            "only the domain's own server is told the address"
        );
        // Through the `_autodiscover._tcp` record, when the mail exchanger says nothing.
        let mut fetch = |url: &str| url.starts_with("https://autoconfig.mailhost.example/").then(|| HOSTED.to_string());
        let mut no_mx = |_: &str| Vec::new();
        let mut srv = |name: &str| (name == "_autodiscover._tcp.studio.example").then(|| ("autoconfig.mailhost.example".to_string(), 443));
        let f = discover_with("zoe@studio.example", &mut Lookups { fetch: &mut fetch, mx: &mut no_mx, srv: &mut srv }).unwrap();
        assert_eq!((f.source.as_str(), f.config.pop.map(|p| p.port)), ("mailhost.example", Some(995)));
        // A record naming something that isn't a host name is ignored.
        let mut fetch = |_: &str| None;
        let mut srv = |name: &str| name.starts_with("_autodiscover").then(|| ("evil/../x".to_string(), 443));
        assert!(discover_with("zoe@studio.example", &mut Lookups { fetch: &mut fetch, mx: &mut no_mx, srv: &mut srv }).is_none());
    }

    /// A domain's own name for its mail service's server shows the service's certificate (issue
    /// #402): the servers the ISP database gives for the service, which that certificate is for,
    /// are what to use instead, for each kind. Only the database is asked, never a server the
    /// domain's DNS names; a certificate for other names finds none.
    #[test]
    fn a_mail_service_s_own_servers_are_found_for_its_certificate() {
        const SERVICE: &str = r#"<clientConfig version="1.1"><emailProvider id="mailhost.example">
            <incomingServer type="imap"><hostname>imap.mailhost.example</hostname><port>993</port><socketType>SSL</socketType></incomingServer>
            <incomingServer type="pop3"><hostname>pop.elsewhere.example</hostname><port>995</port><socketType>SSL</socketType></incomingServer>
            <outgoingServer type="smtp"><hostname>smtp.mailhost.example</hostname><port>465</port><socketType>SSL</socketType></outgoingServer>
        </emailProvider></clientConfig>"#;
        let names = |list: &[&str]| list.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let run = |names: &[String], rules: &DiscoverRules, asked: &mut Vec<String>| {
            let mut fetch = |url: &str| {
                asked.push(url.to_string());
                (url == "https://autoconfig.thunderbird.net/v1.1/mailhost.example").then(|| SERVICE.to_string())
            };
            let mut mx = |d: &str| if d == "studio.example" { vec!["mx1.mailhost.example".to_string()] } else { Vec::new() };
            let mut srv = |_: &str| Some(("evil.example".to_string(), 993));
            provider_servers_ruled("zoe@studio.example", names, &mut Lookups { fetch: &mut fetch, mx: &mut mx, srv: &mut srv }, rules)
        };
        let mut asked = Vec::new();
        let found = run(&names(&["*.mailhost.example", "mailhost.example"]), &DiscoverRules::default(), &mut asked);
        assert_eq!(found.imap, Some(ServerConfig { host: "imap.mailhost.example".into(), port: 993, security: Security::Tls }));
        assert_eq!(found.smtp, Some(ServerConfig { host: "smtp.mailhost.example".into(), port: 465, security: Security::Tls }));
        assert_eq!(found.pop, None, "a server the certificate isn't for");
        assert!(asked.iter().all(|u| u.starts_with("https://autoconfig.thunderbird.net/v1.1/")), "{asked:?}");
        // A certificate for other names: nothing.
        assert_eq!(run(&names(&["*.evil.example"]), &DiscoverRules::default(), &mut Vec::new()), ProviderServers::default());
        // Where the organisation turned the ISP database off, nothing is asked.
        let mut asked = Vec::new();
        let off = DiscoverRules { thunderbird: false, ..DiscoverRules::default() };
        assert_eq!(run(&names(&["*.mailhost.example"]), &off, &mut asked), ProviderServers::default());
        assert!(asked.is_empty());
    }

    #[test]
    fn lookups_in_order() {
        let mut asked: Vec<String> = Vec::new();
        let mut fetch = |url: &str| {
            asked.push(url.to_string());
            (url == "https://autoconfig.thunderbird.net/v1.1/google.com").then(|| XML.to_string())
        };
        let mut mx = |d: &str| if d == "studio.example" { vec!["aspmx.l.google.com".to_string()] } else { Vec::new() };
        let mut srv = |_: &str| None;
        let f = discover_with("zoe@studio.example", &mut Lookups { fetch: &mut fetch, mx: &mut mx, srv: &mut srv }).unwrap();
        assert!(f.source.contains("google.com"), "{}", f.source);
        assert_eq!(
            asked,
            vec![
                "https://autoconfig.studio.example/mail/config-v1.1.xml?emailaddress=zoe%40studio.example".to_string(),
                "https://studio.example/.well-known/autoconfig/mail/config-v1.1.xml".into(),
                "https://autoconfig.thunderbird.net/v1.1/studio.example".into(),
                "https://autoconfig.thunderbird.net/v1.1/google.com".into(),
            ]
        );

        // SRV when nothing else answers.
        let mut none = |_: &str| None;
        let mut no_mx = |_: &str| Vec::new();
        let mut srv = |name: &str| match name {
            "_imaps._tcp.x.example" => Some(("mail.x.example".to_string(), 993)),
            "_submission._tcp.x.example" => Some(("mail.x.example".to_string(), 587)),
            _ => None,
        };
        let f = discover_with("a@x.example", &mut Lookups { fetch: &mut none, mx: &mut no_mx, srv: &mut srv }).unwrap();
        assert_eq!((f.config.imap.port, f.config.imap.security, f.config.smtp.security), (993, Security::Tls, Security::StartTls));
        let mut srv_none = |_: &str| None;
        assert!(discover_with("nobody", &mut Lookups { fetch: &mut none, mx: &mut no_mx, srv: &mut srv_none }).is_none());
        assert_eq!(base_domain("aspmx.l.google.com"), "google.com");
        assert_eq!(base_domain("mx1.mail.example.co.uk."), "example.co.uk");
    }
}

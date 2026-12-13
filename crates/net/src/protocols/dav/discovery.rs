//! DAV service discovery: anonymous PACC probes, authenticated principal and home
//! resolution, and discovery of the collections in a home.

use super::*;

/// PACC discovery uses the same initial property as DAV bootstrapping, but without
/// credentials, cookies or a user-specific resource. The final path is still a
/// candidate; authenticated discovery checks the actual principal and home.
pub(crate) fn probe_pacc(address: &str) -> Result<(String, &'static str)> {
    probe_pacc_with(address, http::send_pacc_once)
}

fn probe_pacc_with(address: &str, mut send: impl FnMut(&Request) -> Result<Response>) -> Result<(String, &'static str)> {
    let mut url = Url::parse(address)?;
    if !url.https || url.port != 443 {
        return Err(NetError::Tls("PACC DAV requires HTTPS on port 443".into()));
    }
    let origin = url.origin();
    for _ in 0..=http::MAX_REDIRECTS {
        let address = format!("{}{}", url.origin(), url.path);
        let req = Request {
            method: "PROPFIND".into(),
            url: address.clone(),
            headers: vec![
                ("Depth".into(), "0".into()),
                ("Content-Type".into(), "application/xml; charset=utf-8".into()),
                ("Accept".into(), "application/xml, text/xml".into()),
            ],
            body: b"<?xml version=\"1.0\"?><propfind xmlns=\"DAV:\"><prop><current-user-principal/></prop></propfind>".to_vec(),
            max: 1 << 20,
        };
        let response = send(&req)?;
        if let Some(next) = http::next_hop(&url, &response)? {
            if !next.https || next.port != 443 || next.path.contains(['?', '#', '\\']) {
                return Err(NetError::Refused("PACC DAV redirect requires a safe HTTPS address on port 443".into()));
            }
            url = next;
            continue;
        }
        let status = match response.status {
            401 => {
                let basic = response
                    .headers
                    .iter()
                    .filter(|(k, _)| k.eq_ignore_ascii_case("WWW-Authenticate"))
                    .any(|(_, v)| crate::http::auth::challenges(v).iter().any(|(scheme, _)| scheme == "basic"));
                if basic || digest::challenge(&response.headers).is_some() { "password available" } else { "no compatible password" }
            }
            207 => "anonymous DAV response",
            _ => return Err(NetError::No(format!("DAV probe answered HTTP {}", response.status))),
        };
        if url.origin() != origin && status != "password available" {
            return Err(NetError::Refused("redirected DAV destination did not advertise compatible password authentication".into()));
        }
        return Ok((address, status));
    }
    Err(NetError::Protocol("too many DAV discovery redirects".into()))
}

impl Dav {
    /// The home of the user's calendars or address books, found from the account's domain.
    pub fn discover(&self, kind: Kind, email: &str, imap_host: &str) -> Result<Option<String>> {
        if self.public_kind().is_some() {
            return Err(NetError::Refused("public-client DAV requires an explicitly approved address".into()));
        }
        if let Some(origin) = &self.origin {
            // A missing service can only be looked for on the already approved origin.
            return self.home_from(kind, &format!("{origin}{}", kind.well_known()));
        }
        let domain = email.rsplit_once('@').map(|(_, d)| d.trim().to_ascii_lowercase()).unwrap_or_default();
        let srv = if domain.is_empty() {
            None
        } else {
            let name = format!("{}.{domain}", kind.srv());
            crate::dns::srv(&name).map(|(host, port)| (host, port, crate::dns::txt_path(&name)))
        };
        let mut starts = srv_starts(kind, srv);
        let service = if kind == Kind::Calendars { "caldav" } else { "carddav" };
        for host in [domain.clone(), format!("{service}.{domain}"), imap_host.replacen("imap.", &format!("{service}."), 1), imap_host.to_string()] {
            if !host.is_empty() && !host.contains(['/', ' ']) {
                let u = format!("https://{host}{}", kind.well_known());
                if !starts.contains(&u) {
                    starts.push(u);
                }
            }
        }
        // A refused sign-in while looking (Google's servers want OAuth) means "not here".
        self.looking_for(email, imap_host);
        let home = starts.iter().find_map(|start| self.home_from(kind, start).ok().flatten());
        self.found();
        Ok(home)
    }

    /// The home at an address the user gave: the server's own address (its principal found from
    /// there or its `/.well-known/` one), the home itself, or one calendar or address book in it
    /// (Posteo's settings give `https://posteo.de:8443/calendars/<user>/default`), whose parent is
    /// the home. A refused sign-in is said; an address that holds none says so too.
    pub fn home_given(&self, kind: Kind, given: &str) -> Result<String> {
        self.check_kind(kind)?;
        let start = given_url(given).ok_or_else(|| NetError::No(format!("`{}` isn't an https:// address", given.trim())))?;
        let mut tries = vec![start.clone()];
        if let Ok(u) = Url::parse(&start)
            && (u.path.is_empty() || u.path == "/")
        {
            tries.push(format!("{}{}", u.origin(), kind.well_known()));
        }
        // A server that answers but has nothing there says `No`; anything else (no connection, a
        // timeout, a certificate refused) is said as it is, and tried again at the next sync.
        // What it answered at the address itself (a 403 or 404 where it didn't let these
        // credentials look) is said with the `No`: "no calendars were found" alone didn't say
        // why (#147).
        let mut failed = None;
        let mut answered: Option<String> = None;
        for t in &tries {
            match self.home_from(kind, t) {
                Ok(Some(h)) => return Ok(h),
                Err(e @ NetError::Auth(_)) => return Err(e),
                Ok(None) => {}
                Err(NetError::No(e)) => {
                    log::info!("no principal at {t}: {e}");
                    if t == &start {
                        answered.get_or_insert(e);
                    }
                }
                Err(e) => failed = Some(e),
            }
        }
        // The address is a home, or a collection in one.
        let mut holds = |url: &str| match self.collections(kind, url) {
            Ok(c) => !c.is_empty(),
            Err(NetError::No(e)) => {
                log::info!("no collections at {url}: {e}");
                if url == start {
                    answered.get_or_insert(e);
                }
                false
            }
            Err(e) => {
                failed.get_or_insert(e);
                false
            }
        };
        if holds(&start) {
            return Ok(start);
        }
        if let Some(parent) = parent_of(&start)
            && holds(&parent)
        {
            return Ok(parent);
        }
        if let Some(e) = failed {
            return Err(e);
        }
        let what = if kind == Kind::Calendars { "calendars" } else { "address books" };
        Err(NetError::No(match answered {
            Some(a) => format!("no {what} were found at {start} ({a})"),
            None => format!("no {what} were found at {start}"),
        }))
    }

    /// From a starting address: the principal, then its home.
    pub fn home_from(&self, kind: Kind, start: &str) -> Result<Option<String>> {
        self.check_kind(kind)?;
        let (items, at) = self.propfind(start, "0", "<d:current-user-principal/>")?;
        let Some(principal) = items.iter().find_map(|i| i.hrefs.get("current-user-principal").and_then(|h| h.first())).cloned() else {
            return Ok(None);
        };
        let principal = absolute(&at, &principal)?;
        let prop = if kind == Kind::Calendars { "<c:calendar-home-set/>" } else { "<card:addressbook-home-set/>" };
        let (items, at) = self.propfind(&principal, "0", prop)?;
        let home = items.iter().find_map(|i| i.hrefs.get(kind.home()).and_then(|h| h.first())).cloned();
        home.map(|h| {
            let home = absolute(&at, &h)?;
            self.check_href(&home)?;
            Ok(home)
        })
        .transpose()
    }

    /// The collections in a home (calendars that hold events, or address books). One whose
    /// `owner` is known and is neither the home's owner nor the signed-in user is marked
    /// someone else's (SOGo lists the calendars subscribed to in the user's home, issue #30).
    pub fn collections(&self, kind: Kind, home: &str) -> Result<Vec<Item>> {
        let all = self.all_collections(kind, home)?;
        Ok(all.into_iter().filter(|i| kind != Kind::Calendars || holds_events(i)).collect())
    }

    /// Every collection of a kind in a home: for calendars, those of events and the task lists
    /// alike (issue #201), each to be taken as what it holds ([`holds_events`], [`holds_tasks`]).
    pub fn all_collections(&self, kind: Kind, home: &str) -> Result<Vec<Item>> {
        self.check_kind(kind)?;
        let props = "<d:resourcetype/><d:displayname/><cs:getctag/><d:sync-token/><a:calendar-color/><c:supported-calendar-component-set/><d:current-user-privilege-set/><d:owner/><d:current-user-principal/>";
        let (mut items, at) = self.propfind(home, "1", props)?;
        let want = if kind == Kind::Calendars { "calendar" } else { "addressbook" };
        mark_foreign(&mut items, &at, home);
        let mut out = Vec::new();
        for mut i in items.into_iter().filter(|i| i.kinds.iter().any(|k| k == want)) {
            i.href = absolute(&at, &i.href)?;
            self.check_href(&i.href)?;
            out.push(i);
        }
        Ok(out)
    }
}

/// Mark the collections of a home listing (read at `at`) that are someone else's: an `owner`
/// that is neither the home's owner nor the signed-in user (`current-user-principal`). Nothing
/// is marked when the server names neither.
pub(super) fn mark_foreign(items: &mut [Item], at: &str, home: &str) {
    let path = |h: &str| absolute(at, h).map(|u| path_of(&u).trim_end_matches('/').to_string()).unwrap_or_default();
    let home_path = path(home);
    let mut mine: Vec<String> = items.iter().flat_map(|i| i.hrefs.get("current-user-principal").into_iter().flatten()).map(|h| path(h)).collect();
    mine.extend(items.iter().filter(|i| path(&i.href) == home_path).flat_map(|i| i.hrefs.get("owner").into_iter().flatten()).map(|h| path(h)));
    mine.retain(|m| !m.is_empty());
    for i in items.iter_mut().filter(|i| path(&i.href) != home_path) {
        let owner = i.hrefs.get("owner").and_then(|o| o.first()).map(|h| path(h)).filter(|o| !o.is_empty());
        i.foreign = !mine.is_empty() && owner.is_some_and(|o| !mine.contains(&o));
    }
}

/// Where to look first for a service its SRV record names (`host`, `port`, and its TXT record's
/// path): that path, its `/.well-known/` address, then the server's own root (Posteo publishes
/// `path=/` on port 8443, where `/.well-known/caldav` isn't found).
pub(super) fn srv_starts(kind: Kind, srv: Option<(String, u16, Option<String>)>) -> Vec<String> {
    let Some((host, port, path)) = srv else { return Vec::new() };
    let base = if port == 443 { format!("https://{host}") } else { format!("https://{host}:{port}") };
    let mut starts: Vec<String> = Vec::new();
    for p in [path.as_deref(), Some(kind.well_known()), Some("/")].into_iter().flatten() {
        let u = format!("{base}{p}");
        if !starts.contains(&u) {
            starts.push(u);
        }
    }
    starts
}

/// The collection an address is in (`…/calendars/me/default` → `…/calendars/me/`); none above a
/// server's root.
pub(super) fn parent_of(url: &str) -> Option<String> {
    let u = Url::parse(url).ok()?;
    let trimmed = u.path.trim_end_matches('/');
    let cut = trimmed.rfind('/')?;
    let parent = trimmed.get(..=cut)?;
    (!parent.is_empty() && parent != u.path).then(|| format!("{}{parent}", u.origin()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn redirect(location: &str) -> Response {
        Response { status: 307, headers: vec![("Location".into(), location.into())], ..Default::default() }
    }

    #[test]
    fn anonymous_probe_retains_method_and_final_same_origin_path() {
        let mut asked = Vec::new();
        let result = probe_pacc_with("https://mail.example.org/.well-known/caldav", |req| {
            assert_eq!(req.method, "PROPFIND");
            assert!(req.headers.iter().any(|(k, v)| k == "Depth" && v == "0"));
            assert!(!req.headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("Authorization") || k.eq_ignore_ascii_case("Cookie")));
            assert!(String::from_utf8_lossy(&req.body).contains("current-user-principal"));
            asked.push(req.url.clone());
            Ok(if asked.len() == 1 {
                redirect("/dav/cal/")
            } else {
                Response { status: 401, headers: vec![("WWW-Authenticate".into(), "Basic realm=\"mail\"".into())], ..Default::default() }
            })
        })
        .unwrap();
        assert_eq!(asked.len(), 2);
        assert_eq!(result, ("https://mail.example.org/dav/cal/".into(), "password available"));
    }

    #[test]
    fn rejects_unsafe_redirects_and_bounds_redirects() {
        for target in ["https://mail.example.org:8443/dav/", "http://mail.example.org/dav/", "https://other.example.org/dav/?secret=1"] {
            let mut asked = 0;
            assert!(
                probe_pacc_with("https://mail.example.org/dav/", |_| {
                    asked += 1;
                    Ok(redirect(target))
                })
                .is_err()
            );
            assert_eq!(asked, 1);
        }
        assert!(probe_pacc_with("https://mail.example.org/dav/", |_| Ok(redirect("/loop"))).is_err());
    }

    #[test]
    fn cross_origin_probe_remains_anonymous_until_final_password_challenge() {
        let start = "https://mail.example.org/.well-known/caldav";
        let target = "https://dav.example.org/cal/";
        let mut asked = Vec::new();
        let resolved = probe_pacc_with(start, |req| {
            assert_eq!(req.method, "PROPFIND");
            assert!(req.headers.iter().all(|(k, _)| !k.eq_ignore_ascii_case("Authorization") && !k.eq_ignore_ascii_case("Cookie")));
            asked.push(req.url.clone());
            Ok(if req.url == start {
                redirect(target)
            } else {
                Response { status: 401, headers: vec![("WWW-Authenticate".into(), "Basic realm=\"dav\"".into())], ..Default::default() }
            })
        })
        .unwrap();
        assert_eq!(asked, [start, target]);
        assert_eq!(resolved, (target.into(), "password available"));
        assert!(
            probe_pacc_with(start, |req| { Ok(if req.url == start { redirect(target) } else { Response { status: 207, ..Default::default() } }) })
                .is_err()
        );
    }

    #[test]
    fn only_compatible_challenges_are_reported_as_password_support() {
        for (challenge, expected) in [
            ("Bearer realm=\"Basic\"", "no compatible password"),
            ("Bearer realm=\"mail\", Basic realm=\"mail\"", "password available"),
            ("Digest realm=\"mail\", nonce=\"n\", algorithm=SHA-256, qop=\"auth\"", "password available"),
            ("Digest realm=\"mail\", nonce=\"n\", qop=\"auth-int\"", "no compatible password"),
        ] {
            let response = Response { status: 401, headers: vec![("WWW-Authenticate".into(), challenge.into())], ..Default::default() };
            assert_eq!(probe_pacc_with("https://mail.example.org/dav/", |_| Ok(response.clone())).unwrap().1, expected);
        }
    }
}

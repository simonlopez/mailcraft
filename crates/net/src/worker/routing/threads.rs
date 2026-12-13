//! What the pool runs on threads of its own, so it never waits behind a sync: browser sign-in,
//! a message's pictures, calendars read from their links, Outlook data files written
//! (`imports.rs` reads them), the check for updates and a new account's servers looked for.

use super::*;

/// Run `f` on a thread of its own, named `name`. When it can't start (the computer out of
/// threads, or a test's [`NO_THREADS`]), the caller answers the job with its failure: nothing is
/// left waiting for an answer that never comes.
pub(in crate::worker) fn spawn(name: &str, f: impl FnOnce() + Send + 'static) -> std::io::Result<()> {
    #[cfg(test)]
    if NO_THREADS.with(std::cell::Cell::get) {
        return Err(std::io::Error::other("no thread could be started"));
    }
    std::thread::Builder::new().name(name.into()).spawn(f).map(drop)
}

#[cfg(test)]
thread_local! {
    /// On this (test) thread, [`spawn`] starts no thread.
    pub(in crate::worker) static NO_THREADS: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Probe here rather than from autoconfig: protocol clients already depend on
/// discovery, and the worker must not introduce a reverse module dependency.
fn probe_password(protocol: &str, server: &mailcraft_model::ServerConfig) -> crate::Result<bool> {
    let trust = crate::stream::Trusted { tls13: true, ..Default::default() };
    match protocol {
        "IMAP" => {
            let mut client = crate::imap::Client::connect_trusting(server, trust)?;
            let available = client.pacc_password_available(mailcraft_model::SignInMethod::Automatic);
            client.logout();
            available
        }
        "POP3" => {
            let mut client = crate::pop::Client::connect_trusting(server, trust)?;
            let available = client.pacc_password_available();
            client.quit()?;
            available
        }
        "SMTP" => crate::smtp::probe_pacc_password(server),
        _ => Err(crate::NetError::Protocol("unknown PACC mail protocol".into())),
    }
}

/// Record the result of anonymous probes in the discovery source, without copying
/// untrusted server replies into the UI/log. Retain the advertised candidates so
/// a temporary outage cannot be mistaken for an instruction to guess another host.
fn probe_pacc_mail(found: &mut crate::autoconfig::Found, mut probe: impl FnMut(&str, &mailcraft_model::ServerConfig) -> crate::Result<bool>) {
    let c = &found.config;
    let endpoints = [("IMAP", Some(&c.imap)), ("POP3", c.pop.as_ref()), ("SMTP", Some(&c.smtp))];
    for (protocol, endpoint) in endpoints {
        let Some(server) = endpoint.filter(|server| c.pacc_mail_tls13.contains(server)) else { continue };
        let status = match probe(protocol, server) {
            Ok(true) => "password available",
            Ok(false) => "no compatible password",
            Err(_) => "probe failed",
        };
        found.source.push_str(&format!("; {protocol}: {status}"));
    }
}

/// Probe the actual PACC DAV candidates, not guessed/manual addresses.
fn probe_pacc_dav(found: &mut crate::autoconfig::Found, mut probe: impl FnMut(&str) -> crate::Result<(String, &'static str)>) {
    let c = &mut found.config;
    let mut results = std::collections::HashMap::<String, (Option<String>, &'static str)>::new();
    let origin = |url: &str| crate::http::Url::parse(url).ok().filter(|u| u.https && u.port == 443).map(|u| u.origin());
    // Resolve each distinct advertised front door only once, without any
    // account credentials. Traditional and JMAP fallback policies differ.
    for settings in [&c.pacc_dav_tls13, &c.jmap_dav_fallback].into_iter().flatten() {
        for (name, address) in [("CalDAV", &settings.caldav), ("CardDAV", &settings.carddav)] {
            if address.is_empty() {
                continue;
            }
            let (_, status) = results.entry(address.clone()).or_insert_with(|| match probe(address) {
                Ok((url, status)) => (Some(url), status),
                Err(_) => (None, "probe failed"),
            });
            found.source.push_str(&format!("; {name}: {status}"));
        }
    }
    let resolve = |address: &str| results.get(address).and_then(|(url, _)| url.as_ref());
    let mut traditional = c.pacc_dav_tls13.clone();
    if let Some(settings) = &mut traditional {
        let original = settings.clone();
        for address in [&mut settings.caldav, &mut settings.carddav] {
            if let Some(final_url) = resolve(address) {
                *address = final_url.clone();
            }
        }
        let changed_origin = [(&original.caldav, &settings.caldav), (&original.carddav, &settings.carddav)]
            .into_iter()
            .any(|(before, after)| !before.is_empty() && origin(before) != origin(after));
        if changed_origin {
            let incoming = if c.imap.host.is_empty() { c.pop.as_ref().unwrap_or(&c.imap) } else { &c.imap };
            let same_origin = {
                let mut origins = [&settings.caldav, &settings.carddav].into_iter().filter(|a| !a.is_empty()).map(|a| origin(a));
                let common = origins.next().flatten();
                common.is_some() && origins.all(|o| o == common)
            };
            let valid = same_origin
                && c.pacc_mail_tls13.contains(incoming)
                && settings.username.is_none()
                && c.dav.as_ref() == Some(&original);
            if valid {
                c.pacc_dav_redirect_from = Some(incoming.clone());
                found.source.push_str("; DAV redirected: approve the final address");
            } else {
                *settings = original;
                found.source.push_str("; DAV cross-origin redirect requires separate configuration");
            }
        }
    }
    if c.dav == c.pacc_dav_tls13 {
        c.dav.clone_from(&traditional);
    } else if let (Some(dav), Some(verified)) = (&mut c.dav, &traditional) {
        for (address, final_url) in [(&mut dav.caldav, &verified.caldav), (&mut dav.carddav, &verified.carddav)] {
            if resolve(address) == Some(final_url) && origin(address) == origin(final_url) {
                *address = final_url.clone();
            }
        }
    }
    c.pacc_dav_tls13 = traditional;
    // The JMAP fallback has only Session-origin approval, never independent
    // cross-origin approval. Retain the original path if the origin changed.
    if let Some(settings) = &mut c.jmap_dav_fallback {
        for address in [&mut settings.caldav, &mut settings.carddav] {
            if let Some(final_url) = resolve(address).filter(|url| origin(address) == origin(url)) {
                *address = final_url.clone();
            }
        }
    }
}

impl Pool {
    /// Browser sign-in for an OAuth account, on its own thread: the page opens through the UI
    /// (`Event::OpenUrl`), the refresh token goes to the keychain, then the account starts.
    pub(super) fn sign_in(&mut self, account: AccountConfig) {
        let Some(p) = crate::oauth::provider_for_account(&account) else {
            let error = format!("signing in with {} isn't set up in this copy of MailCraft", account.oauth.as_deref().unwrap_or("that provider"));
            return self.sink.emit(Event::Status { account: account.id, status: SyncStatus::NeedsPassword { error } });
        };
        let (sink, creds, id) = (self.sink.clone(), self.creds.clone(), account.id.clone());
        let spawned = spawn("mail-sign-in", move || {
            let mut open = |url: &str| -> std::result::Result<(), String> {
                sink.emit(Event::OpenUrl { url: url.to_string() });
                Ok(())
            };
            match crate::oauth::authorize(&p, &account.email, &mut open, Duration::from_secs(5 * 60)) {
                Ok(t) => match t.refresh {
                    Some(r) => match creds.set(&account, &r) {
                        Ok(()) => sink.emit(Event::SignedIn { account: account.id, user: t.user }),
                        Err(e) => sink.emit(Event::Status {
                            account: account.id,
                            status: SyncStatus::NeedsPassword { error: format!("the sign-in couldn't be kept in the keychain: {e}") },
                        }),
                    },
                    None => sink.emit(Event::Status {
                        account: account.id,
                        status: SyncStatus::NeedsPassword { error: format!("{} gave no lasting sign-in; try again", p.name) },
                    }),
                },
                Err(e) => sink.emit(Event::Status { account: account.id, status: SyncStatus::NeedsPassword { error: e.to_string() } }),
            }
        });
        if let Err(e) = spawned {
            log::warn!("sign-in: {e}");
            let error = format!("the sign-in couldn't begin: {e}");
            self.sink.emit(Event::Status { account: id, status: SyncStatus::NeedsPassword { error } });
        }
    }

    /// Issue #9, online: ask the user in the browser to let an Exchange Online account search its
    /// organisation's directory, a sign-in for those permissions alone; its refresh token is kept
    /// apart from the mail's, which stays as it was whatever the answer.
    pub(super) fn allow_directory(&mut self, account: AccountConfig) {
        let Some(p) = crate::oauth::directory_provider(&account) else {
            let error = "only an Exchange Online account signed in with Microsoft asks for this".to_string();
            return self.sink.emit(Event::DirectoryAllowed { account: account.id, error: Some(error) });
        };
        let (sink, creds, id) = (self.sink.clone(), self.creds.clone(), account.id.clone());
        let spawned = spawn("mail-directory-consent", move || {
            let mut open = |url: &str| -> std::result::Result<(), String> {
                sink.emit(Event::OpenUrl { url: url.to_string() });
                Ok(())
            };
            let error = match crate::oauth::authorize(&p, &account.email, &mut open, Duration::from_secs(5 * 60)) {
                Ok(t) => match t.refresh {
                    Some(r) => creds
                        .set_secret(&account, DIRECTORY_SECRET, &r)
                        .err()
                        .map(|e| format!("the permission couldn't be kept in the keychain: {e}")),
                    None => Some(format!("{} gave no lasting permission; try again", p.name)),
                },
                Err(e) => Some(e.to_string()),
            };
            sink.emit(Event::DirectoryAllowed { account: account.id, error });
        });
        if let Err(e) = spawned {
            log::warn!("directory consent: {e}");
            self.sink.emit(Event::DirectoryAllowed { account: id, error: Some(format!("the permission couldn't be asked for: {e}")) });
        }
    }

    pub(super) fn fetch_url(&mut self, url: String) {
        if self.fetcher.is_none() {
            let (tx, rx) = mpsc::channel::<String>();
            let sink = self.sink.clone();
            let spawned = std::thread::Builder::new().name("mail-pictures".into()).spawn(move || {
                for url in rx {
                    // A message's picture: from the internet only, never this computer's network.
                    let r = crate::http::get_public(&url, MAX_PICTURE);
                    let e = match r {
                        Ok(resp) if resp.ok() => Event::Fetched { url, data: Some(resp.body), error: None },
                        Ok(resp) => Event::Fetched { url, data: None, error: Some(format!("HTTP {}", resp.status)) },
                        Err(e) => Event::Fetched { url, data: None, error: Some(e.to_string()) },
                    };
                    sink.emit(e);
                }
            });
            match spawned {
                Ok(_) => self.fetcher = Some(tx),
                Err(e) => return self.sink.emit(Event::Fetched { url, data: None, error: Some(e.to_string()) }),
            }
        }
        if let Some(tx) = &self.fetcher {
            let _ = tx.send(url);
        }
    }

    /// Read a calendar subscribed to by its link (issue #7) on a thread of its own: the link the
    /// user gave (their network's too: a calendar server at home), HTTPS never left for HTTP.
    pub(super) fn fetch_calendar(&mut self, account: String, calendar: String, url: String, etag: String, modified: String) {
        let sink = self.sink.clone();
        let (acc, cal) = (account.clone(), calendar.clone());
        let spawned = std::thread::Builder::new().name("mail-calendar".into()).spawn(move || {
            let e = match crate::web_calendar::fetch(&url, &etag, &modified) {
                Ok(crate::web_calendar::Fetched::Unchanged) => {
                    Event::CalendarFetched { account, calendar, ics: None, etag, modified, unchanged: true, error: None }
                }
                Ok(crate::web_calendar::Fetched::Calendar { ics, etag, modified }) => {
                    Event::CalendarFetched { account, calendar, ics: Some(ics), etag, modified, unchanged: false, error: None }
                }
                Err(e) => Event::CalendarFetched {
                    account,
                    calendar,
                    ics: None,
                    etag: String::new(),
                    modified: String::new(),
                    unchanged: false,
                    error: Some(e.to_string()),
                },
            };
            sink.emit(e);
        });
        if let Err(e) = spawned {
            self.sink.emit(Event::CalendarFetched {
                account: acc,
                calendar: cal,
                ics: None,
                etag: String::new(),
                modified: String::new(),
                unchanged: false,
                error: Some(e.to_string()),
            });
        }
    }

    /// Export to a data file on a thread of its own.
    pub(super) fn export_pst(&mut self, account: String, path: String, name: String, follow_up: mailcraft_model::organize::FollowUpDays) {
        // With the changes made just before it.
        self.edits.flush();
        let (sink, store, id) = (self.sink.clone(), self.store.clone(), account.clone());
        let spawned = spawn("mail-export", move || {
            let mut progress = |messages| {
                sink.emit(Event::Exported {
                    account: account.clone(),
                    messages,
                    skipped: 0,
                    already: 0,
                    occurrences: 0,
                    replaced: 0,
                    folders_skipped: 0,
                    done: false,
                    error: None,
                })
            };
            let event = match crate::pst_export::export(&store, &account, &name, std::path::Path::new(&path), &follow_up, &mut progress) {
                Ok(done) => Event::Exported {
                    account,
                    messages: done.messages,
                    skipped: done.skipped,
                    already: done.already,
                    occurrences: done.occurrences,
                    replaced: done.pim_replaced,
                    folders_skipped: done.folders_skipped,
                    done: true,
                    error: None,
                },
                Err(e) => Event::Exported {
                    account,
                    messages: 0,
                    skipped: 0,
                    already: 0,
                    occurrences: 0,
                    replaced: 0,
                    folders_skipped: 0,
                    done: true,
                    error: Some(e),
                },
            };
            sink.emit(event);
        });
        if let Err(e) = spawned {
            self.sink.emit(Event::Exported {
                account: id,
                messages: 0,
                skipped: 0,
                already: 0,
                occurrences: 0,
                replaced: 0,
                folders_skipped: 0,
                done: true,
                error: Some(format!("export: {e}")),
            });
        }
    }

    /// Archive old mail to a data file on a thread of its own.
    pub(super) fn archive_pst(
        &mut self,
        account: String,
        path: String,
        pick: crate::pst_export::Pick,
        follow_up: mailcraft_model::organize::FollowUpDays,
    ) {
        // With the changes made just before it.
        self.edits.flush();
        let (sink, store) = (self.sink.clone(), self.store.clone());
        let failed = |account: String, path: String, error: String| Event::Archived {
            account,
            path,
            messages: 0,
            archived: Vec::new(),
            skipped: 0,
            folders_skipped: 0,
            done: true,
            error: Some(error),
        };
        let (id, file) = (account.clone(), path.clone());
        let spawned = spawn("mail-archive", move || {
            let mut progress = |messages| {
                sink.emit(Event::Archived {
                    account: account.clone(),
                    path: path.clone(),
                    messages,
                    archived: Vec::new(),
                    skipped: 0,
                    folders_skipped: 0,
                    done: false,
                    error: None,
                })
            };
            let event = match crate::pst_export::archive(&store, &account, "Archive", std::path::Path::new(&path), &pick, &follow_up, &mut progress) {
                Ok(done) => Event::Archived {
                    account,
                    path,
                    messages: done.messages,
                    archived: done.archived,
                    skipped: done.skipped,
                    folders_skipped: done.folders_skipped,
                    done: true,
                    error: None,
                },
                Err(e) => failed(account, path, e),
            };
            sink.emit(event);
        });
        if let Err(e) = spawned {
            self.sink.emit(failed(id, file, format!("archive: {e}")));
        }
    }

    /// The releases MailCraft could update to, read on a thread of its own.
    pub(super) fn check_updates(&self) {
        let sink = self.sink.clone();
        let spawned = std::thread::Builder::new().name("mail-updates".into()).spawn(move || {
            let (releases, error) = match crate::updates::releases(&crate::updates::Feed::current()) {
                Ok(r) => (r, None),
                Err(e) => (Vec::new(), Some(e.to_string())),
            };
            sink.emit(Event::Releases { releases, error });
        });
        if let Err(e) = spawned {
            self.sink.emit(Event::Releases { releases: Vec::new(), error: Some(e.to_string()) });
        }
    }

    /// The servers for an address being set up (autoconfiguration), looked for on a thread of
    /// its own.
    pub(super) fn discover(&self, email: String, rules: mailcraft_model::DiscoverRules) {
        let (sink, asked) = (self.sink.clone(), email.clone());
        let spawned = spawn("mail-discover", move || {
            // Prefer a verified native public-client candidate, without
            // probing it with a password or guessing additional services.
            if let Ok(discovery) = crate::autoconfig::oauth_public::Discovery::discover(&email, &rules)
                && let Ok(found) = discovery.candidate(&email)
            {
                sink.emit(Event::Discovered { email, config: Some(Box::new(found.config)), source: found.source });
                return;
            }
            let mut found = crate::autoconfig::discover_all(&email, &rules);
            if let Some(f) = &mut found {
                probe_pacc_mail(f, probe_password);
                probe_pacc_dav(f, crate::dav::probe_pacc);
            }
            let (config, source) = match found {
                Some(f) => (Some(Box::new(f.config)), f.source),
                None => (None, String::new()),
            };
            sink.emit(Event::Discovered { email, config, source });
        });
        if let Err(e) = spawned {
            // Nothing found: the user fills the servers in.
            log::warn!("autoconfiguration: {e}");
            self.sink.emit(Event::Discovered { email: asked, config: None, source: String::new() });
        }
    }

    /// The servers an account's mail service gives where its certificate is for them (issue
    /// #402), looked for on a thread of its own: the account's may be busy failing to connect.
    pub(super) fn find_provider_servers(
        &self,
        account: String,
        email: String,
        host: String,
        names: Vec<String>,
        rules: mailcraft_model::DiscoverRules,
    ) {
        let (sink, asked) = (self.sink.clone(), (account.clone(), host.clone()));
        let spawned = spawn("mail-provider", move || {
            let found = crate::autoconfig::provider_servers(&email, &names, &rules);
            sink.emit(Event::ProviderServers { account, host, imap: found.imap, pop: found.pop, smtp: found.smtp });
        });
        if let Err(e) = spawned {
            log::warn!("the mail service's servers: {e}");
            let (account, host) = asked;
            self.sink.emit(Event::ProviderServers { account, host, imap: None, pop: None, smtp: None });
        }
    }
}

#[cfg(test)]
mod pacc_tests {
    use super::*;

    #[test]
    fn dav_probe_updates_matching_candidates_without_changing_manual_settings() {
        let mut config = AccountConfig::guess("alice@example.org");
        let dav = mailcraft_model::DavSettings {
            caldav: "https://mail.example.org/.well-known/caldav".into(),
            carddav: "https://mail.example.org/.well-known/carddav".into(),
            username: None,
        };
        config.dav = Some(dav.clone());
        config.pacc_dav_tls13 = Some(dav.clone());
        config.jmap_dav_fallback = Some(dav);
        let mut found = crate::autoconfig::Found { config, source: "PACC".into() };
        let mut asked = Vec::new();
        probe_pacc_dav(&mut found, |url| {
            asked.push(url.to_string());
            if url.ends_with("/caldav") {
                Ok(("https://mail.example.org/dav/cal/".into(), "password available"))
            } else {
                Err(crate::NetError::Tls("refused".into()))
            }
        });
        assert_eq!(asked.len(), 2);
        let c = &found.config;
        assert_eq!(c.dav, c.pacc_dav_tls13);
        assert_eq!(c.dav, c.jmap_dav_fallback);
        assert_eq!(c.dav.as_ref().unwrap().caldav, "https://mail.example.org/dav/cal/");
        assert_eq!(c.dav.as_ref().unwrap().carddav, "https://mail.example.org/.well-known/carddav");
        assert!(found.source.contains("CardDAV: probe failed"));

        found.config.dav.as_mut().unwrap().caldav = "https://manual.example.org/cal/".into();
        probe_pacc_dav(&mut found, |_| Ok(("https://mail.example.org/other/".into(), "password available")));
        assert_eq!(found.config.dav.unwrap().caldav, "https://manual.example.org/cal/");
    }

    #[test]
    fn cross_origin_password_dav_candidate_is_bound_to_mail_and_not_jmap_fallback() {
        let mut config = AccountConfig::guess("alice@example.org");
        config.imap.host = "mail.example.org".into();
        config.pacc_mail_tls13 = vec![config.imap.clone()];
        let dav = mailcraft_model::DavSettings {
            caldav: "https://mail.example.org/cal/".into(),
            carddav: "https://mail.example.org/card/".into(),
            username: None,
        };
        config.dav = Some(dav.clone());
        config.pacc_dav_tls13 = Some(dav.clone());
        config.jmap_dav_fallback = Some(dav.clone());
        let mut found = crate::autoconfig::Found { config: config.clone(), source: "PACC".into() };
        probe_pacc_dav(&mut found, |url| Ok((url.replace("mail.example.org", "dav.example.org"), "password available")));
        assert_eq!(found.config.pacc_dav_redirect_from, Some(config.imap.clone()));
        assert_eq!(found.config.dav, found.config.pacc_dav_tls13);
        assert_eq!(found.config.dav.as_ref().unwrap().caldav, "https://dav.example.org/cal/");
        assert_eq!(found.config.jmap_dav_fallback, Some(dav.clone()));
        let mut mixed = crate::autoconfig::Found { config, source: "PACC".into() };
        probe_pacc_dav(&mut mixed, |url| {
            let host = if url.ends_with("/cal/") { "dav.example.org" } else { "card.example.org" };
            Ok((url.replace("mail.example.org", host), "password available"))
        });
        assert!(mixed.config.pacc_dav_redirect_from.is_none());
        assert_eq!(mixed.config.dav, Some(dav));
    }

    #[test]
    fn only_verified_mail_endpoints_are_probed_and_failures_do_not_change_settings() {
        let mut config = AccountConfig::guess("alice@example.org");
        config.pacc_mail_tls13 = vec![config.imap.clone()];
        let mut found = crate::autoconfig::Found { config: config.clone(), source: "PACC".into() };
        probe_pacc_mail(&mut found, |protocol, server| {
            assert_eq!(protocol, "IMAP");
            assert_eq!(server, &config.imap);
            Ok(false)
        });
        assert_eq!(found.source, "PACC; IMAP: no compatible password");
        assert_eq!(found.config, config);
        probe_pacc_mail(&mut found, |_, _| Err(crate::NetError::Tls("certificate refused".into())));
        assert!(found.source.ends_with("; IMAP: probe failed"));
        assert_eq!(found.config, config);
    }
}

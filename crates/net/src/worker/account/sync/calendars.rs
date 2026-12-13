//! An account's worker: calendars, contacts and tasks with their server (CalDAV and CardDAV, Graph,
//! EWS), and the whole of a calendar-only account's work (issue #61).

use super::*;

/// How often a calendar-only account looks at its calendars, unless asked to look at set times.
const CALENDAR_MINUTES: u32 = 15;
/// How long a colleague's Exchange calendar found shared for its free/busy time alone is taken as
/// that, not asked for again (issue #208); MailCraft started again asks at once.
const TIMES_ALONE_FOR: Duration = Duration::from_secs(3600);
/// The longest a calendar-only account waits to try again after its server couldn't be reached.
const MOST_BACKOFF: Duration = Duration::from_secs(300);
/// Where a Google account's access token may go for its calendars and contacts: Google's CalDAV
/// and CardDAV servers.
const GOOGLE_DAV: &[&str] = &["apidata.googleusercontent.com", "www.googleapis.com"];

impl Worker {
    /// Sync calendars and address books with the account's CalDAV / CardDAV server (password
    /// accounts, and Google's signed in with OAuth). An Exchange account's are read a step at a
    /// time, its mail looked at between ([`Worker::between_pim_steps`]; jobs too, from `rx`).
    pub(in crate::worker) fn sync_dav(&mut self, rx: Option<&Receiver<Job>>) {
        if crate::worker::public_oauth::is_public(&self.acc) {
            if let Err(e) = self.public_dav_pass() {
                self.notice(format!("calendars, contacts and tasks: {e}"));
            }
            return;
        }
        // Exchange Online: its calendars, contacts and tasks through Graph.
        if matches!(self.conn, Some(Conn::Graph(_))) {
            let pim = self.pim_taken_in();
            let Some(Conn::Graph(c)) = &self.conn else { return };
            let read = crate::graph_pim::sync(c, &pim, now());
            self.exchange_read(read, &pim);
            return;
        }
        // On-premises Exchange: its calendar and contacts through EWS.
        if matches!(self.conn, Some(Conn::Ews(_))) {
            self.ews_pass(rx, None);
            return;
        }
        // Google's calendars take its access token (issue #262); another OAuth account's token is
        // for mail only, so its calendars, as an EWS account's, need a sign-in of their own.
        let own = self.acc.dav.as_ref().is_some_and(|d| d.username.is_some());
        let google = self.acc.oauth.as_deref() == Some("google");
        if !google && (self.acc.oauth.is_some() || self.acc.ews.is_some()) && !own {
            return;
        }
        if let Err(e) = self.dav_pass() {
            log::info!("{}: calendars, contacts and tasks: {e}", self.acc.id);
            if matches!(e, NetError::Auth(_)) {
                self.notice(format!("calendars, contacts and tasks: {e}"));
            }
        }
    }

    /// An Exchange (EWS) account's calendars and contacts, a step at a time: all of them, or
    /// (`only`) those of the mailbox's own folders the server said changed (issue #388).
    pub(in crate::worker) fn ews_pass(&mut self, rx: Option<&Receiver<Job>>, only: Option<&[crate::ews::PimFolder]>) {
        let began = Instant::now();
        // What the server said changed so far is read by this pass (issue #388).
        match only {
            None => self.pim_changed.clear(),
            Some(o) => self.pim_changed.retain(|f| !o.contains(f)),
        }
        let pim = self.pim_taken_in();
        let alone = self.sharing_times_alone(&pim);
        let mut pass = match only {
            None => crate::ews_pim::Pass::new(now()).sharing_times_alone(alone.clone()),
            Some(o) => crate::ews_pim::Pass::of(now(), o),
        };
        self.in_pim = true;
        let read = loop {
            let step = match &self.conn {
                Some(Conn::Ews(c)) => pass.step(c, &pim),
                _ => Err(NetError::Closed("the connection was lost".into())),
            };
            match step {
                Ok(Some(done)) => break Ok(done),
                Ok(None) => {
                    // What it sent, told at once (issue #385).
                    if let Some(sent) = pass.sent() {
                        self.sink.emit(Event::DavSynced { account: self.id(), sync: Box::new(sent) });
                    }
                    self.between_pim_steps(rx);
                    // Changes noticed meanwhile: read by this pass where it can (issue #388).
                    let changed = std::mem::take(&mut self.pim_changed);
                    self.pim_changed = pass.again(&changed);
                }
                Err(e) => break Err(e),
            }
            if self.closed {
                break Err(NetError::Closed("the account was closed".into()));
            }
        };
        self.in_pim = false;
        // Colleagues' calendars are read by a whole pass alone: one of the user's own folders
        // lists them as they were.
        if let (Ok(sync), None) = (&read, only) {
            self.note_times_alone(sync, &alone);
        }
        if let Some(o) = only {
            log::info!("{}: {o:?} read in {:?}", self.acc.id, began.elapsed());
        }
        self.exchange_read(read, &pim);
    }

    /// The calendars of people just opened (issue #208), read on their own: an Exchange (EWS)
    /// account's at once, between the steps of a pass under way too; another account's with the
    /// next whole sync, as before.
    pub(in crate::worker) fn read_shared(&mut self, people: Vec<String>) {
        let Some(Conn::Ews(c)) = &self.conn else {
            let account = self.id();
            push_job(&mut self.queue, Job::SyncDav { account });
            return;
        };
        let pim: mailcraft_model::pim::Pim = self.store.load_account_doc(&self.acc.id, mailcraft_model::pim::PIM_DOC).unwrap_or_default();
        let sync = crate::ews_pim::read_people(c, &pim, &people, now());
        self.note_times_alone(&sync, &[]);
        self.sink.emit(Event::DavSynced { account: self.id(), sync: Box::new(sync) });
    }

    /// The colleagues open in `pim` whose calendars were found shared for their free/busy time
    /// alone lately ([`TIMES_ALONE_FOR`]): not asked for again.
    fn sharing_times_alone(&self, pim: &mailcraft_model::pim::Pim) -> Vec<String> {
        let lately = |e: &String| self.times_alone.get(&e.to_ascii_lowercase()).is_some_and(|at| at.elapsed() < TIMES_ALONE_FOR);
        pim.shared.iter().filter(|e| lately(e)).cloned().collect()
    }

    /// What a read of colleagues' calendars found: those shared for their free/busy time alone
    /// noted (but `skipped`, which weren't asked), those that can be read forgotten.
    fn note_times_alone(&mut self, sync: &mailcraft_model::pim::DavSync, skipped: &[String]) {
        for c in sync.calendars.iter().flatten() {
            let Some(email) = mailcraft_model::pim::shared_calendar_owner(&c.id).map(str::to_ascii_lowercase) else { continue };
            if !c.free_busy {
                self.times_alone.remove(&email);
            } else if !skipped.iter().any(|s| s.eq_ignore_ascii_case(&email)) && self.times_alone.len() < 1000 {
                self.times_alone.insert(email, Instant::now());
            }
        }
    }

    /// An Exchange account's calendars and contacts, read or not. What the server wouldn't give
    /// is said with why, once and not at every sync (issue #80: the calendar stayed empty and
    /// nothing said so); a server that couldn't be reached is the mail's to say.
    fn exchange_read(&mut self, read: Result<mailcraft_model::pim::DavSync>, pim: &mailcraft_model::pim::Pim) {
        match read {
            Ok(mut sync) => {
                self.stamp(&mut sync, pim);
                let said = (!sync.errors.is_empty()).then(|| sync.errors.join("; "));
                // A change refused for good is said each time, never taken for the same trouble
                // again (issue #312): it isn't sent again, so each is a change of the user's lost,
                // and a second change to the same appointment, refused the same way, was lost
                // with nothing said.
                if said.is_some() && said == self.dav_said && sync.refused.is_empty() {
                    sync.errors.clear();
                }
                self.dav_said = said;
                self.sink.emit(Event::DavSynced { account: self.id(), sync: Box::new(sync) });
            }
            Err(e) => {
                log::warn!("{}: calendars, contacts and tasks: {e}", self.acc.id);
                let why = e.to_string();
                if !matches!(e, NetError::Io(_) | NetError::Closed(_)) && self.dav_said.as_deref() != Some(why.as_str()) {
                    self.notice(format!("calendars, contacts and tasks: {why}"));
                    self.dav_said = Some(why);
                }
            }
        }
    }

    /// Whether the account's calendars and contacts have ever been read from its server.
    pub(in crate::worker) fn calendars_read_before(&self) -> bool {
        let pim: mailcraft_model::pim::Pim = self.store.load_account_doc(&self.acc.id, mailcraft_model::pim::PIM_DOC).unwrap_or_default();
        pim.dav_checked.is_some()
    }

    /// A client for the account's calendar server, signed in as its settings say: as the mail
    /// server is, with the calendar server's own user name and password, or with an OAuth Bearer token.
    pub(in crate::worker) fn dav_client(&mut self) -> Result<crate::dav::Dav> {
        if crate::worker::public_oauth::is_public(&self.acc) {
            let (_, dav) = self.public_use(|grant| self.public_dav_client(crate::dav::Kind::Calendars, grant))?;
            return dav.ok_or_else(|| NetError::Refused("no approved public-client calendar resource".into()));
        }
        // Google: the mail's access token (refreshed as for mail), to Google's servers alone.
        if self.acc.oauth.as_deref() == Some("google") && self.acc.dav.as_ref().and_then(|d| d.username.as_ref()).is_none() {
            let token = self.secret()?;
            return Ok(crate::dav::Dav::bearer(&token, GOOGLE_DAV));
        }
        // Password auth: the DAV username's password, or the mail password.
        let given = self.acc.dav.clone().unwrap_or_default();
        let (user, password) = match &given.username {
            Some(u) => (u.clone(), self.creds.as_ref().and_then(|c| c.get_secret(&self.acc, DAV_SECRET)).unwrap_or_default()),
            None => (self.acc.login_name().to_string(), Auth::held(&self.auth).secret.clone()),
        };
        let mut dav = crate::dav::Dav::new(&user, &password).with_digest(self.dav_digest.take());
        if let Some(origin) = pacc_mail_dav_origin(&self.acc)? {
            dav = dav.with_origin(origin);
        } else if self.acc.oauth.is_none()
            && let (Some(endpoint), Some(fallback)) = (self.acc.jmap.as_deref(), self.acc.jmap_dav_fallback.as_ref())
        {
            // Auxiliary DAV operations must obey the same origin and TLS policy.
            let pim: mailcraft_model::pim::Pim = self.store.load_account_doc(&self.acc.id, mailcraft_model::pim::PIM_DOC).unwrap_or_default();
            if let Some((origin, _)) = scoped_dav_fallback(endpoint, fallback, &given, &pim, (false, false)) {
                dav = dav.with_origin(origin);
            }
        }
        Ok(dav)
    }

    /// One sync with the CalDAV and CardDAV server: the addresses given by hand (issue #7), or
    /// those found from the account's address; signed in with their own user name, the mail's password,
    /// or an OAuth Bearer token (Google).
    fn dav_pass(&mut self) -> Result<()> {
        if crate::worker::public_oauth::is_public(&self.acc) {
            return self.public_dav_pass();
        }
        let given = self.acc.dav.clone().unwrap_or_default();
        let pim = self.pim_taken_in();
        // Decide independently for each collaboration service from the authenticated
        // Session. An explicit DAV address, separate sign-in or existing DAV data
        // remains authoritative, even if the JMAP server offers the service.
        let capabilities = match &self.conn {
            Some(Conn::Jmap(client)) => (
                client.capabilities().primary("urn:ietf:params:jmap:calendars").is_some(),
                client.capabilities().primary("urn:ietf:params:jmap:contacts").is_some(),
            ),
            _ => (false, false),
        };
        let prefer = jmap_first(capabilities, &given, &pim);
        let mut sync = if prefer == (true, true) {
            without_dav(now(), None)
        } else {
            match self.dav_only_pass(&given, &pim, prefer) {
                Ok(sync) => sync,
                Err(e) if prefer.0 || prefer.1 => without_dav(now(), Some(e)),
                Err(e) => return Err(e),
            }
        };
        self.jmap_pim_pass(&pim, prefer, &mut sync);
        self.stamp(&mut sync, &pim);
        self.sink.emit(Event::DavSynced { account: self.id(), sync: Box::new(sync) });
        Ok(())
    }

    /// One shared JMAP collaboration pass, for both legacy and approved
    /// public-client sessions. Returns whether the access token was refused.
    fn jmap_pim_pass(&self, pim: &mailcraft_model::pim::Pim, prefer: (bool, bool), sync: &mut mailcraft_model::pim::DavSync) -> bool {
        // A failed JMAP read does not trigger a DAV fallback. Keep each backend's
        // data separate; a DAV error on one service need not prevent the other's preview.
        let mut refused = false;
        if let Some(Conn::Jmap(client)) = &self.conn
            && let Some(endpoint) = self.acc.jmap.as_deref()
        {
            use mailcraft_model::pim::{JmapEditAck, JmapEditStatus};
            let mut preview = mailcraft_model::pim::JmapPreview::default();
            let (calendar_allowed, contact_allowed) = prefer;
            // The queue is loaded from the last durable PIM document, not from
            // an unsaved GUI edit. Process at most one intent per pass.
            if let Some(edit) = pim.jmap_edits.iter().find(|e| e.status == JmapEditStatus::Pending) {
                let allowed = if edit.field.calendar() { calendar_allowed } else { contact_allowed };
                let result = if allowed {
                    client.deliver_pim_edit(endpoint, &self.acc.username, edit)
                } else {
                    Ok(Some(JmapEditAck { edit: edit.clone(), status: Some(JmapEditStatus::ScopeChanged) }))
                };
                match result {
                    Ok(Some(ack)) => {
                        if ack.status.is_some() {
                            sync.errors.push("JMAP edit needs attention; the pending intent was retained".into());
                        }
                        sync.jmap_edit_acks.push(ack);
                    }
                    Ok(None) => {}
                    Err(e) => {
                        refused |= matches!(e, NetError::Auth(_));
                        sync.errors.push("JMAP edit could not be confirmed; it remains pending for reconciliation".into());
                    }
                }
            }
            if calendar_allowed
                && let Err(e) = client.refresh_calendar_preview(
                    endpoint,
                    &self.acc.username,
                    pim.jmap_raw.calendars.as_ref(),
                    system_zone(),
                    &mut preview,
                    &mut sync.jmap_raw,
                )
            {
                refused |= matches!(e, NetError::Auth(_));
                sync.errors.push(format!("JMAP calendar preview: {e}"));
            }
            if contact_allowed
                && let Err(e) =
                    client.refresh_contact_preview(endpoint, &self.acc.username, pim.jmap_raw.contacts.as_ref(), &mut preview, &mut sync.jmap_raw)
            {
                refused |= matches!(e, NetError::Auth(_));
                sync.errors.push(format!("JMAP contacts preview: {e}"));
            }
            if preview.calendars.is_some() || preview.contacts.is_some() {
                sync.jmap_preview = Some(Box::new(preview));
            }
        }
        refused
    }

    /// Public-client PIM uses only explicitly approved endpoints and scopes.
    fn public_dav_pass(&mut self) -> Result<()> {
        use crate::dav::Kind;

        let settings = self.acc.dav.clone().unwrap_or_default();
        let selected = self.acc.public_jmap_pim.unwrap_or_default();
        if settings.caldav.is_empty() && settings.carddav.is_empty() && selected == (false, false) {
            return Ok(());
        }
        let pim = self.pim_taken_in();
        let (generation, (calendars, contacts)) =
            self.public_use(|grant| Ok((self.public_dav_client(Kind::Calendars, grant)?, self.public_dav_client(Kind::Contacts, grant)?)))?;
        let at = crate::dav::Where {
            email: &self.acc.email,
            username: &self.acc.username,
            others: &self.acc.identities,
            imap_host: "",
            caldav: None,
            carddav: None,
            mails: !self.acc.is_calendar_only(),
        };
        let clients = (calendars.as_ref().map(|dav| (dav, settings.caldav.as_str())), contacts.as_ref().map(|dav| (dav, settings.carddav.as_str())));
        let prefer = match &self.conn {
            Some(Conn::Jmap(client)) if self.public_generation == Some(generation) && self.public_connection_current() => {
                let allowed = client.pim_permissions();
                jmap_first(
                    (
                        selected.0 && allowed.0 && client.capabilities().primary("urn:ietf:params:jmap:calendars").is_some(),
                        selected.1 && allowed.1 && client.capabilities().primary("urn:ietf:params:jmap:contacts").is_some(),
                    ),
                    &settings,
                    &pim,
                )
            }
            _ => (false, false),
        };
        let mut refused = false;
        let mut sync = match crate::dav::sync_public(clients, &at, &pim, now(), system_zone()) {
            Ok(sync) => sync,
            Err(e) if prefer.0 || prefer.1 => {
                refused = matches!(e, NetError::Auth(_));
                without_dav(now(), Some(e))
            }
            Err(e) => {
                if matches!(e, NetError::Auth(_)) {
                    self.renew_public(generation)?;
                }
                return Err(e);
            }
        };
        // Do not mark edits out of scope just because a connection was
        // replaced or a DAV request was refused. Never replay a mutation.
        if !refused && self.public_generation == Some(generation) && self.public_connection_current() {
            refused = self.jmap_pim_pass(&pim, prefer, &mut sync);
        }
        self.stamp(&mut sync, &pim);
        self.sink.emit(Event::DavSynced { account: self.id(), sync: Box::new(sync) });
        if refused {
            self.renew_public(generation)?;
        }
        Ok(())
    }

    /// Run only the DAV portion of a mixed collaboration pass.
    fn dav_only_pass(
        &mut self,
        given: &mailcraft_model::DavSettings,
        pim: &mailcraft_model::pim::Pim,
        prefer: (bool, bool),
    ) -> Result<mailcraft_model::pim::DavSync> {
        let mut dav = self.dav_client()?;
        let host = self.acc.pop.as_ref().map_or(self.acc.imap.host.as_str(), |p| p.host.as_str());
        // Google OAuth: use its CalDAV and CardDAV endpoints when no address is given.
        let google = self.acc.oauth.as_deref() == Some("google") && given.username.is_none();
        let mut caldav = if google && given.caldav.trim().is_empty() {
            let email_enc = crate::http::pct(&self.acc.email);
            Some(format!("https://apidata.googleusercontent.com/caldav/v2/{email_enc}/events"))
        } else {
            Some(given.caldav.clone()).filter(|c| !c.trim().is_empty())
        };
        let mut carddav = if google && given.carddav.trim().is_empty() {
            let email_enc = crate::http::pct(&self.acc.email);
            Some(format!("https://www.googleapis.com/carddav/v1/principals/{email_enc}/lists/default/"))
        } else {
            Some(given.carddav.clone()).filter(|c| !c.trim().is_empty())
        };
        if matches!(self.conn, Some(Conn::Jmap(_)))
            && self.acc.oauth.is_none()
            && let Some(endpoint) = self.acc.jmap.as_deref()
            && let Some(fallback) = self.acc.jmap_dav_fallback.as_ref()
            && let Some((origin, automatic)) = scoped_dav_fallback(endpoint, fallback, given, pim, prefer)
        {
            caldav = (!automatic.caldav.is_empty()).then_some(automatic.caldav);
            carddav = (!automatic.carddav.is_empty()).then_some(automatic.carddav);
            dav = dav.with_origin(origin);
        }
        let at = crate::dav::Where {
            email: &self.acc.email,
            username: &self.acc.username,
            others: &self.acc.identities,
            imap_host: host,
            caldav: caldav.as_deref(),
            carddav: carddav.as_deref(),
            mails: !self.acc.is_calendar_only(),
        };
        let services = if self.acc.pacc_dav_redirect_from.is_some() {
            // A redirected password origin is not permission to discover an
            // additional service there. Leave any old homes untouched.
            let selected = (!prefer.0 && caldav.is_some(), !prefer.1 && carddav.is_some());
            if (!selected.0 && pim.caldav_home.as_ref().is_some_and(|h| !h.is_empty()))
                || (!selected.1 && pim.carddav_home.as_ref().is_some_and(|h| !h.is_empty()))
            {
                return Err(NetError::Refused("redirected DAV setup conflicts with existing unselected DAV homes".into()));
            }
            selected
        } else {
            (!prefer.0, !prefer.1)
        };
        let sync = crate::dav::sync_selected(&dav, &at, pim, now(), system_zone(), services);
        self.dav_digest = dav.digest();
        sync
    }

    /// The account's calendars, contacts and tasks as the engine keeps them, once it has taken in
    /// the last sync sent: one begun before read what changed here as it was before that sync,
    /// and sent it again (on a real Stalwart, a task changed twice: its second change was refused
    /// as "changed on the server meanwhile", the server's copy kept). Waited for a while at most,
    /// as an engine that doesn't take it in (closing) mustn't stop the syncs.
    fn pim_taken_in(&self) -> mailcraft_model::pim::Pim {
        let load = || -> mailcraft_model::pim::Pim { self.store.load_account_doc(&self.acc.id, mailcraft_model::pim::PIM_DOC).unwrap_or_default() };
        let mut pim = load();
        while waiting_for_engine(pim.dav_pass, self.dav_sent, Instant::now()) && !self.closed {
            std::thread::sleep(Duration::from_millis(100));
            pim = load();
        }
        pim
    }

    /// Number this sync, after the last taken in and the last sent, and note it sent: when, if it
    /// stored or deleted anything (one that only read has nothing to send again, and the next
    /// needn't wait for it: a mail account's syncs share its thread).
    fn stamp(&mut self, sync: &mut mailcraft_model::pim::DavSync, pim: &mailcraft_model::pim::Pim) {
        sync.pass = pim.dav_pass.max(self.dav_sent.0).saturating_add(1);
        let sent = !(sync.pushed_events.is_empty()
            && sync.pushed_tasks.is_empty()
            && sync.pushed_cards.is_empty()
            && sync.pushed_notes.is_empty()
            && sync.deleted.is_empty()
            && sync.jmap_edit_acks.is_empty());
        self.dav_sent = (sync.pass, sent.then(Instant::now));
    }

    /// A calendar-only account's thread (issue #61): no mail server, so no connection is held.
    /// Its calendars and contacts are synced as it starts, every quarter of an hour (or at its
    /// set times), at Send / Receive, and after a change made here. A refused sign-in waits for
    /// Send / Receive or a new password; a server that can't be reached is tried again later.
    pub(in crate::worker) fn run_calendars(mut self, rx: Receiver<Job>) {
        self.status(SyncStatus::Connecting);
        if !self.settle_password() {
            return;
        }
        let mut due = Some(Instant::now());
        while !self.closed {
            let got = match due {
                Some(at) => rx.recv_timeout(at.saturating_duration_since(Instant::now())),
                None => rx.recv().map_err(|_| RecvTimeoutError::Disconnected),
            };
            match got {
                Ok(Job::SyncAll { .. }) => {
                    self.auth_failed = false;
                    due = Some(Instant::now());
                }
                // A change made here: sent at once, unless the sign-in is refused (it would be
                // again, for every change).
                Ok(Job::SyncDav { .. }) if !self.auth_failed => due = Some(Instant::now()),
                // Colleagues' free/busy times, from its calendar server (issue #242).
                Ok(Job::FreeBusy { people, from, to, .. }) => self.free_busy(people, from, to),
                // Its rooms (issue #293).
                Ok(Job::FindRooms { .. }) => self.find_rooms(),
                // The work time its calendar server keeps.
                Ok(Job::WorkTime { request, set, seen, .. }) => self.work_time(request, set.as_ref(), seen.as_ref()),
                // Its mail is on this computer only: the pool keeps that itself.
                Ok(other) => log::debug!("{}: {other:?} isn't for an account with no mail server", self.acc.id),
                Err(RecvTimeoutError::Timeout) => due = self.calendars_pass(),
                Err(RecvTimeoutError::Disconnected) => self.closed = true,
            }
        }
    }

    /// [`Worker::run_calendars`]' sync, and when the next one is due (`None`: when asked).
    fn calendars_pass(&mut self) -> Option<Instant> {
        self.working(true);
        let done = self.dav_pass();
        self.working(false);
        let now_at = Instant::now();
        match done {
            Ok(()) => {
                self.backoff = FIRST_BACKOFF;
                self.status(SyncStatus::Online { at: now() });
                let every = self.check_every().unwrap_or(MINUTE.saturating_mul(CALENDAR_MINUTES));
                now_at.checked_add(every)
            }
            Err(NetError::Auth(error)) => {
                self.auth_failed = true;
                self.status(SyncStatus::NeedsPassword { error });
                None
            }
            Err(e) => {
                let wait = self.backoff;
                self.backoff = self.backoff.saturating_mul(2).min(MOST_BACKOFF);
                self.status(e.status());
                now_at.checked_add(wait)
            }
        }
    }
}

/// Keep the automatic DAV addresses on the selected mail server's HTTPS origin.
fn pacc_mail_dav_origin(account: &AccountConfig) -> Result<Option<String>> {
    let refused = || NetError::Refused("automatic DAV addresses no longer match the selected mail server".into());
    let Some(settings) = account.pacc_dav_tls13.as_ref().filter(|s| account.dav.as_ref() == Some(*s)) else {
        return if account.pacc_dav_redirect_from.is_some() { Err(refused()) } else { Ok(None) };
    };
    let mail = account.pop.as_ref().unwrap_or(&account.imap);
    let redirected = if let Some(original) = &account.pacc_dav_redirect_from {
        if original != mail || !account.pacc_mail_tls13.contains(mail) || account.oauth.is_some() || account.is_api() {
            return Err(refused());
        }
        true
    } else {
        false
    };
    let mut origin = None;
    for address in [&settings.caldav, &settings.carddav].into_iter().filter(|a| !a.is_empty()) {
        let url = crate::http::Url::parse(address)?;
        if !url.https
            || url.port != 443
            || (!redirected && !url.host.eq_ignore_ascii_case(&mail.host))
            || mail.host.is_empty()
            || settings.username.is_some()
        {
            return Err(refused());
        }
        let here = url.origin();
        if origin.as_ref().is_some_and(|o| o != &here) {
            return Err(refused());
        }
        origin = Some(here);
    }
    if redirected && origin.is_none() {
        return Err(refused());
    }
    Ok(origin)
}

/// An unavailable or unneeded DAV pass is not evidence that DAV homes disappeared.
fn without_dav(checked: i64, error: Option<NetError>) -> mailcraft_model::pim::DavSync {
    mailcraft_model::pim::DavSync {
        checked,
        dav_skipped: true,
        homes_kept: true,
        errors: error.into_iter().map(|e| format!("DAV synchronization: {e}")).collect(),
        ..Default::default()
    }
}

/// Prefer an authenticated JMAP service only if doing so cannot displace an existing
/// DAV configuration, cached remote collection or pending DAV work.
fn jmap_first(capable: (bool, bool), given: &mailcraft_model::DavSettings, pim: &mailcraft_model::pim::Pim) -> (bool, bool) {
    if given.username.is_some() {
        return (false, false);
    }
    (
        capable.0 && given.caldav.trim().is_empty() && pim.jmap_calendar_preview_allowed(),
        capable.1 && given.carddav.trim().is_empty() && pim.jmap_contact_preview_allowed(),
    )
}

/// An automatic DAV alternative may only use the authenticated Session's HTTPS origin.
/// Do not change the trust policy for an explicit DAV configuration or an existing DAV
/// home on another server. The remaining service can still use ordinary DAV discovery.
fn scoped_dav_fallback(
    endpoint: &str,
    fallback: &mailcraft_model::DavSettings,
    given: &mailcraft_model::DavSettings,
    pim: &mailcraft_model::pim::Pim,
    prefer: (bool, bool),
) -> Option<(String, mailcraft_model::DavSettings)> {
    if given.username.is_some() || !given.caldav.trim().is_empty() || !given.carddav.trim().is_empty() || fallback.username.is_some() {
        return None;
    }
    let url = crate::http::Url::parse(endpoint).ok()?;
    if !url.https {
        return None;
    }
    let origin = url.origin();
    let same = |address: &str| crate::http::Url::parse(address).is_ok_and(|u| u.https && u.origin() == origin);
    if [&pim.caldav_home, &pim.carddav_home].into_iter().flatten().any(|home| !home.is_empty() && !same(home)) {
        return None;
    }
    let caldav = if !prefer.0 && same(&fallback.caldav) { fallback.caldav.clone() } else { String::new() };
    let carddav = if !prefer.1 && same(&fallback.carddav) { fallback.carddav.clone() } else { String::new() };
    if caldav.is_empty() && carddav.is_empty() {
        return None;
    }
    Some((origin, mailcraft_model::DavSettings { caldav, carddav, username: None }))
}

/// The system's time zone, for calendar times written without one (`UTC` when it can't say).
fn system_zone() -> mailcraft_model::zone::Zone {
    iana_time_zone::get_timezone().ok().and_then(|z| mailcraft_model::zone::Zone::named(&z)).unwrap_or_default()
}

/// How long a sync waits at most for the engine to take in the one before (it does within a
/// frame of the window).
const WAIT_FOR_ENGINE: Duration = Duration::from_secs(10);

/// Whether a sync waits: the engine has taken in up to `taken_in`, and `sent` is the last sent
/// (its number, and when it was sent, if it sent any changes), not long ago.
fn waiting_for_engine(taken_in: u64, sent: (u64, Option<Instant>), now: Instant) -> bool {
    sent.1.is_some_and(|at| taken_in < sent.0 && now.saturating_duration_since(at) < WAIT_FOR_ENGINE)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pacc_mail_dav_policy_is_bound_to_the_selected_host_and_addresses() {
        let mut account = AccountConfig::guess("alice@example.org");
        account.imap.host = "mail.example.org".into();
        let settings = mailcraft_model::DavSettings {
            caldav: "https://mail.example.org/dav/cal/".into(),
            carddav: "https://mail.example.org/dav/card/".into(),
            username: None,
        };
        account.dav = Some(settings.clone());
        account.pacc_dav_tls13 = Some(settings);
        assert_eq!(pacc_mail_dav_origin(&account).unwrap().as_deref(), Some("https://mail.example.org"));
        account.imap.host = "manual.example.org".into();
        assert!(pacc_mail_dav_origin(&account).is_err());
        account.pacc_dav_tls13 = None;
        assert!(pacc_mail_dav_origin(&account).unwrap().is_none());
    }

    #[test]
    fn password_redirect_requires_exact_incoming_provenance_and_one_final_origin() {
        let mut account = AccountConfig::guess("alice@example.org");
        account.imap.host = "mail.example.org".into();
        account.pacc_mail_tls13 = vec![account.imap.clone()];
        let settings = mailcraft_model::DavSettings {
            caldav: "https://dav.example.org/cal/".into(),
            carddav: "https://dav.example.org/card/".into(),
            username: None,
        };
        account.dav = Some(settings.clone());
        account.pacc_dav_tls13 = Some(settings);
        assert!(pacc_mail_dav_origin(&account).is_err());
        account.pacc_dav_redirect_from = Some(account.imap.clone());
        assert_eq!(pacc_mail_dav_origin(&account).unwrap().as_deref(), Some("https://dav.example.org"));
        account.imap.port = 143;
        assert!(pacc_mail_dav_origin(&account).is_err());
        account.imap = account.pacc_dav_redirect_from.clone().unwrap();
        account.dav.as_mut().unwrap().carddav = "https://other.example.org/card/".into();
        account.pacc_dav_tls13.clone_from(&account.dav);
        assert!(pacc_mail_dav_origin(&account).is_err());
    }

    #[test]
    fn unavailable_dav_is_not_an_empty_successful_discovery() {
        let failed = without_dav(42, Some(NetError::Auth("refused".into())));
        assert!(failed.dav_skipped && failed.homes_kept);
        assert!(failed.caldav_home.is_none() && failed.carddav_home.is_none());
        assert_eq!(failed.errors.len(), 1);
        assert!(failed.errors[0].contains("refused"));
        assert!(without_dav(42, None).errors.is_empty());
    }

    #[test]
    fn jmap_first_respects_independent_capabilities_and_dav_overrides() {
        use mailcraft_model::{DavSettings, pim::Pim};

        let mut pim = Pim::default();
        let mut given = DavSettings::default();
        assert_eq!(jmap_first((true, true), &given, &pim), (true, true));
        assert_eq!(jmap_first((true, false), &given, &pim), (true, false));
        assert_eq!(jmap_first((false, true), &given, &pim), (false, true));
        assert_eq!(jmap_first((false, false), &given, &pim), (false, false));
        given.caldav = "https://calendar.example.org/dav/".into();
        assert_eq!(jmap_first((true, true), &given, &pim), (false, true));
        given.caldav.clear();
        given.username = Some("separate login".into());
        assert_eq!(jmap_first((true, true), &given, &pim), (false, false));
        given.username = None;
        pim.carddav_home = Some("https://contacts.example.org/home/".into());
        assert_eq!(jmap_first((true, true), &given, &pim), (true, false));
        pim.caldav_home = Some("https://calendar.example.org/home/".into());
        assert_eq!(jmap_first((true, true), &given, &pim), (false, false));
    }

    #[test]
    fn automatic_dav_fallback_is_scoped_and_only_for_missing_services() {
        use mailcraft_model::{DavSettings, pim::Pim};

        let mut pim = Pim::default();
        let fallback =
            DavSettings { caldav: "https://mail.example.org/dav/cal/".into(), carddav: "https://mail.example.org/dav/card/".into(), username: None };
        let mut given = DavSettings::default();
        let endpoint = "https://mail.example.org/jmap/session";
        assert!(scoped_dav_fallback(endpoint, &fallback, &given, &pim, (true, true)).is_none());
        let (origin, chosen) = scoped_dav_fallback(endpoint, &fallback, &given, &pim, (true, false)).unwrap();
        assert_eq!(origin, "https://mail.example.org");
        assert!(chosen.caldav.is_empty());
        assert_eq!(chosen.carddav, fallback.carddav);
        assert!(scoped_dav_fallback("https://mail.example.org:8443/session", &fallback, &given, &pim, (false, false)).is_none());
        given.caldav = "https://other.example.org/cal/".into();
        assert!(scoped_dav_fallback(endpoint, &fallback, &given, &pim, (false, false)).is_none());
        given.caldav.clear();
        pim.caldav_home = Some("https://other.example.org/cal/".into());
        assert!(scoped_dav_fallback(endpoint, &fallback, &given, &pim, (false, false)).is_none());
    }

    /// A sync waits for the engine to take in the one sent before, for a while at most; the first
    /// doesn't wait, nor one after the last was taken in (or a later one, saved by another run).
    #[test]
    fn a_sync_waits_for_the_one_before_to_be_taken_in() {
        let now = Instant::now();
        assert!(!waiting_for_engine(0, (0, None), now), "none sent yet");
        assert!(!waiting_for_engine(4, (5, None), now), "the last sent changed nothing");
        assert!(waiting_for_engine(4, (5, Some(now)), now), "the last sent not taken in");
        assert!(!waiting_for_engine(5, (5, Some(now)), now), "taken in");
        assert!(!waiting_for_engine(9, (5, Some(now)), now), "a later one taken in");
        assert!(!waiting_for_engine(4, (5, Some(now)), now + WAIT_FOR_ENGINE), "not taken in after a while: it goes on");
    }
}

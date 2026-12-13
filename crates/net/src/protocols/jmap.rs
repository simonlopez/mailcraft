//! JMAP on the desktop: the portable transport in `mailcraft-jmap`, run over this crate's HTTP
//! client (each request waits for its answer, so the transport's futures are ready at once),
//! plus push over the session's EventSource (RFC 8620 §7.3).

use mailcraft_model::{Folder, MessageKey, Op, Summary};
use mailcraft_store::Store;

pub use mailcraft_jmap::{FOUND_MAX, Mailbox, State, VALIDITY, block_on, folders, name_special, session_url, utc_date};

use crate::autoconfig::oauth_public::{CALENDARS, CONTACTS, MAIL};
use crate::oauth::public_client::{Grant, HttpBearer};
use crate::sync::{SyncOptions, SyncReport};
use crate::{NetError, Result, http};

impl From<mailcraft_jmap::Error> for NetError {
    fn from(e: mailcraft_jmap::Error) -> NetError {
        use mailcraft_jmap::Error as E;
        match e {
            E::Io(m) => NetError::Io(std::io::Error::other(m)),
            E::Tls(m) => NetError::Tls(m),
            E::Protocol(m) => NetError::Protocol(m),
            E::No(m) => NetError::No(m),
            E::Bad(m) => NetError::Bad(m),
            E::Auth(m) => NetError::Auth(m),
            E::Closed(m) => NetError::Closed(m),
            E::Send(m) => NetError::Smtp(m),
            E::Store(e) => NetError::Store(e),
        }
    }
}

impl From<NetError> for mailcraft_jmap::Error {
    fn from(e: NetError) -> mailcraft_jmap::Error {
        use mailcraft_jmap::Error as E;
        match e {
            NetError::Io(e) => E::Io(e.to_string()),
            NetError::Tls(m) => E::Tls(m),
            NetError::Untrusted(shown) => E::Tls(shown.refusal()),
            NetError::Protocol(m) => E::Protocol(m),
            NetError::No(m) | NetError::NoFolder(m) | NetError::Refused(m) | NetError::Split(m) | NetError::MailboxClosed(m) => E::No(m),
            NetError::Bad(m) => E::Bad(m),
            NetError::Auth(m) => E::Auth(m),
            NetError::Closed(m) => E::Closed(m),
            NetError::Smtp(m) | NetError::Later(m) => E::Send(m),
            e @ NetError::Unconfirmed(_) => E::Send(e.to_string()),
            NetError::Store(e) => E::Store(e),
        }
    }
}

/// This crate's HTTP client, for the portable transport.
pub struct Blocking {
    tls13: bool,
    scope: Option<HttpBearer>,
    pim: (bool, bool),
}

/// Every JSON method call made by the portable client includes its capability
/// list. Check it as well as the method namespaces before a public-client
/// request leaves the process. A server advertisement is not OAuth consent.
fn check_pim_request(req: &http::Request, allowed: (bool, bool)) -> Result<()> {
    if req.method != "POST" || !req.headers.iter().any(|(key, value)| key.eq_ignore_ascii_case("Content-Type") && value == "application/json") {
        return Ok(());
    }
    let body: serde_json::Value =
        serde_json::from_slice(&req.body).map_err(|_| NetError::Protocol("invalid JMAP method request".into()))?;
    let denied = || NetError::Refused("JMAP collaboration scope has not been approved".into());
    let using = body.get("using").and_then(serde_json::Value::as_array).ok_or_else(denied)?;
    let calls = body.get("methodCalls").and_then(serde_json::Value::as_array).ok_or_else(denied)?;
    for capability in using {
        match capability.as_str() {
            Some("urn:ietf:params:jmap:calendars") if !allowed.0 => return Err(denied()),
            Some("urn:ietf:params:jmap:contacts") if !allowed.1 => return Err(denied()),
            Some(_) => {}
            None => return Err(denied()),
        }
    }
    for call in calls {
        let method = call.get(0).and_then(serde_json::Value::as_str).ok_or_else(denied)?;
        let object = method.split_once('/').map_or(method, |(object, _)| object);
        if (!allowed.0 && matches!(object, "Calendar" | "CalendarEvent"))
            || (!allowed.1 && matches!(object, "AddressBook" | "ContactCard"))
        {
            return Err(denied());
        }
    }
    Ok(())
}

impl mailcraft_jmap::Http for Blocking {
    async fn send(&self, req: mailcraft_jmap::Request) -> mailcraft_jmap::Result<mailcraft_jmap::Response> {
        let r = http::Request { method: req.method, url: req.url, headers: req.headers, body: req.body, max: req.max };
        let resp = match &self.scope {
            Some(scope) => {
                check_pim_request(&r, self.pim)?;
                scope.send(&r)
            }
            None if self.tls13 => http::send_pacc(&r),
            None => http::send_jmap(&r),
        }?;
        Ok(mailcraft_jmap::Response { status: resp.status, body: resp.body })
    }
}

/// A signed-in JMAP session.
pub struct Client(mailcraft_jmap::Client<Blocking>, bool);

impl Client {
    /// Fetch the session and check it offers mail. `bearer` signs in with an OAuth access token.
    pub fn connect(url: &str, user: &str, secret: &str, bearer: bool) -> Result<Client> {
        Self::connect_with_tls(url, user, secret, bearer, false)
    }

    /// The authenticated transport must retain the TLS policy of discovery.
    pub fn connect_with_tls(url: &str, user: &str, secret: &str, bearer: bool, tls13: bool) -> Result<Client> {
        let http = Blocking { tls13, scope: None, pim: (true, true) };
        Ok(Client(block_on(mailcraft_jmap::Client::connect(http, url, user, secret, bearer))?, tls13))
    }

    /// Open an explicitly approved JMAP session with a verified public-client grant.
    /// All API and blob requests, and push, retain the selected resource boundary.
    pub fn connect_oauthbearer(url: &str, grant: &Grant) -> Result<Client> {
        Self::connect_oauthbearer_pim(url, grant, (false, false))
    }

    pub(crate) fn connect_oauthbearer_pim(url: &str, grant: &Grant, pim: (bool, bool)) -> Result<Client> {
        let session = session_url(url);
        let scope = grant.http_bearer(&session, MAIL)?;
        for (selected, required) in [(pim.0, CALENDARS), (pim.1, CONTACTS)] {
            if selected {
                grant.http_bearer(&session, required)?;
            }
        }
        let auth = scope.header_for(&session)?.to_owned();
        let client = block_on(mailcraft_jmap::Client::connect_as(Blocking { tls13: true, scope: Some(scope), pim }, &session, auth))?;
        if !client.username().is_empty() && grant.tokens().user.as_deref() != Some(client.username()) {
            return Err(NetError::Auth("the JMAP session belongs to a different OAuth identity".into()));
        }
        Ok(Client(client, true))
    }

    pub(crate) fn pim_permissions(&self) -> (bool, bool) {
        self.0.http().pim
    }

    /// Capabilities and account permissions advertised by the authenticated JMAP server.
    pub fn capabilities(&self) -> &mailcraft_jmap::SessionCapabilities {
        self.0.capabilities()
    }

    /// Read calendar collections without assuming the mail account owns them.
    pub fn calendars(&self, account: &str) -> Result<Vec<serde_json::Value>> {
        Ok(block_on(self.0.calendars(account))?)
    }

    /// Read address books on a contacts account.
    pub fn address_books(&self, account: &str) -> Result<Vec<serde_json::Value>> {
        Ok(block_on(self.0.address_books(account))?)
    }

    /// Project the primary calendar account for a read-only PIM preview.
    pub fn calendar_preview(
        &self,
        zone: mailcraft_model::zone::Zone,
    ) -> Result<Option<(Vec<mailcraft_model::pim::CalendarInfo>, Vec<mailcraft_model::pim::StoredEvent>)>> {
        let Some(account) = self.capabilities().primary("urn:ietf:params:jmap:calendars") else { return Ok(None) };
        Ok(Some(block_on(mailcraft_jmap::pim::read_calendar_preview(&self.0, account, zone))?))
    }

    /// Project the primary contact account for a read-only PIM preview.
    pub fn contact_preview(&self) -> Result<Option<(Vec<mailcraft_model::pim::BookInfo>, Vec<mailcraft_model::pim::StoredCard>)>> {
        let Some(account) = self.capabilities().primary("urn:ietf:params:jmap:contacts") else { return Ok(None) };
        Ok(Some(block_on(mailcraft_jmap::pim::read_contact_preview(&self.0, account))?))
    }

    /// Refresh the calendar preview from the durable raw snapshot, or bootstrap it.
    pub fn refresh_calendar_preview(
        &self,
        endpoint: &str,
        login: &str,
        previous: Option<&mailcraft_model::pim::JmapRawService>,
        zone: mailcraft_model::zone::Zone,
        preview: &mut mailcraft_model::pim::JmapPreview,
        raw: &mut mailcraft_model::pim::JmapRawPim,
    ) -> Result<()> {
        let Some(account) = self.capabilities().primary("urn:ietf:params:jmap:calendars") else { return Ok(()) };
        let calendars = self.calendars(account)?;
        let mut next = block_on(self.0.refresh_pim_objects(mailcraft_jmap::ServiceKind::Event, endpoint, login, account, previous))?;
        let projected = mailcraft_jmap::pim::project_calendar_preview(account, zone, &calendars, next.objects.values())?;
        next.writable_ids = next
            .objects
            .iter()
            .filter(|(_, object)| {
                self.capabilities().is_read_only(account) == Some(false) && mailcraft_model::pim::jmap_text_write_allowed(true, object, &calendars)
            })
            .map(|(id, _)| id.clone())
            .collect();
        preview.calendars = Some(projected);
        raw.calendars = Some(next);
        Ok(())
    }

    /// Refresh contacts without rereading unchanged cards.
    pub fn refresh_contact_preview(
        &self,
        endpoint: &str,
        login: &str,
        previous: Option<&mailcraft_model::pim::JmapRawService>,
        preview: &mut mailcraft_model::pim::JmapPreview,
        raw: &mut mailcraft_model::pim::JmapRawPim,
    ) -> Result<()> {
        let Some(account) = self.capabilities().primary("urn:ietf:params:jmap:contacts") else { return Ok(()) };
        let books = self.address_books(account)?;
        let mut next = block_on(self.0.refresh_pim_objects(mailcraft_jmap::ServiceKind::Contact, endpoint, login, account, previous))?;
        let projected = mailcraft_jmap::pim::project_contact_preview(account, &books, next.objects.values())?;
        next.writable_ids = next
            .objects
            .iter()
            .filter(|(_, object)| {
                self.capabilities().is_read_only(account) == Some(false) && mailcraft_model::pim::jmap_text_write_allowed(false, object, &books)
            })
            .map(|(id, _)| id.clone())
            .collect();
        preview.contacts = Some(projected);
        raw.contacts = Some(next);
        Ok(())
    }

    /// Read all calendar events in a bounded snapshot.
    pub fn calendar_events(&self, account: &str) -> Result<mailcraft_jmap::ServiceSnapshot> {
        Ok(block_on(self.0.calendar_events(account))?)
    }

    /// Read all contacts in a bounded snapshot.
    pub fn contact_cards(&self, account: &str) -> Result<mailcraft_jmap::ServiceSnapshot> {
        Ok(block_on(self.0.contact_cards(account))?)
    }

    /// Read Sieve script metadata on a filtering account.
    pub fn sieve_scripts(&self, account: &str) -> Result<Vec<serde_json::Value>> {
        Ok(block_on(self.0.sieve_scripts(account))?)
    }

    /// Project the primary Sieve account into the rules UI, without downloading scripts.
    pub fn primary_sieve_rules(&self) -> Result<Option<mailcraft_model::organize::ServerRules>> {
        Ok(block_on(self.0.primary_sieve_rules())?)
    }

    /// Read a script from the negotiated primary Sieve account.
    pub fn primary_sieve_source(&self, id: &str) -> Result<mailcraft_jmap::SieveSource> {
        Ok(block_on(self.0.primary_sieve_source(id))?)
    }

    /// Read a selected script and verify its metadata did not change during the download.
    pub fn read_sieve_source(&self, account: &str, id: &str) -> Result<mailcraft_jmap::SieveSource> {
        Ok(block_on(self.0.read_sieve_source(account, id))?)
    }

    /// Read a Stalwart filter collection without editing the generated managed script.
    pub fn stalwart_filters(&self, account: &str, kind: mailcraft_jmap::stalwart::FilterKind) -> Result<mailcraft_jmap::stalwart::FilterListing> {
        Ok(block_on(self.0.stalwart_filters(account, kind))?)
    }

    /// Apply one reviewed change. The caller must acknowledge possible managed-script activation.
    pub fn change_stalwart_filter(
        &self,
        reviewed: &mailcraft_jmap::stalwart::FilterListing,
        change: mailcraft_jmap::ServiceMutation,
        allow_managed_activation: bool,
    ) -> Result<mailcraft_jmap::MutationOutcome> {
        Ok(block_on(self.0.change_stalwart_filter(reviewed, change, allow_managed_activation))?)
    }

    /// List scripts with their current state, before an explicit write.
    pub fn sieve_listing(&self, account: &str) -> Result<mailcraft_jmap::SieveListing> {
        Ok(block_on(self.0.sieve_listing(account))?)
    }

    /// Create an inactive script without changing the existing active filter.
    pub fn create_sieve(&self, account: &str, state: &str, name: &str, blob: &str) -> Result<mailcraft_jmap::MutationOutcome> {
        Ok(block_on(self.0.create_sieve(account, state, name, blob))?)
    }

    /// Edit or destroy one reviewed inactive personal script, without changing activation.
    pub fn edit_sieve(
        &self,
        account: &str,
        state: &str,
        expected: &mailcraft_jmap::SieveScript,
        edit: mailcraft_jmap::SieveEdit,
    ) -> Result<mailcraft_jmap::MutationOutcome> {
        Ok(block_on(self.0.edit_sieve(account, state, expected, edit))?)
    }

    /// Change activation of a reviewed personal script without replacing another active script.
    pub fn set_sieve_active(
        &self,
        account: &str,
        state: &str,
        expected: &mailcraft_jmap::SieveScript,
        active: bool,
    ) -> Result<mailcraft_jmap::MutationOutcome> {
        Ok(block_on(self.0.set_sieve_active(account, state, expected, active))?)
    }

    /// Download script content without modifying the server's stored scripts.
    pub fn download_sieve(&self, account: &str, blob: &str) -> Result<String> {
        Ok(block_on(self.0.download_sieve(account, blob))?)
    }

    /// Upload a temporary Sieve blob, not a stored script.
    pub fn upload_sieve(&self, account: &str, script: &str) -> Result<String> {
        Ok(block_on(self.0.upload_sieve(account, script))?)
    }

    /// Validate an uploaded script blob; return the server diagnostic if invalid.
    pub fn validate_sieve(&self, account: &str, blob: &str) -> Result<Option<String>> {
        Ok(block_on(self.0.validate_sieve(account, blob))?)
    }

    /// Reconcile one persisted text edit against the current remote object.
    pub fn deliver_pim_edit(
        &self,
        endpoint: &str,
        login: &str,
        edit: &mailcraft_model::pim::JmapEdit,
    ) -> Result<Option<mailcraft_model::pim::JmapEditAck>> {
        Ok(block_on(self.0.deliver_pim_edit(endpoint, login, edit))?)
    }

    /// Apply a single explicit state-conditional collaboration mutation.
    /// The caller must handle StateMismatch and ambiguous transport errors.
    pub fn mutate_service(
        &self,
        kind: mailcraft_jmap::ServiceKind,
        account: &str,
        state: &str,
        mutation: mailcraft_jmap::ServiceMutation,
    ) -> Result<mailcraft_jmap::MutationOutcome> {
        Ok(block_on(self.0.mutate_service(kind, account, state, mutation))?)
    }

    /// Read one incremental collaboration change page.
    pub fn service_changes(
        &self,
        kind: mailcraft_jmap::ServiceKind,
        account: &str,
        since: &str,
        limit: usize,
    ) -> Result<mailcraft_jmap::ChangeOutcome> {
        Ok(block_on(self.0.service_changes(kind, account, since, limit))?)
    }

    /// Fetch changed objects (or their state only, with an empty list).
    pub fn service_get(&self, kind: mailcraft_jmap::ServiceKind, account: &str, ids: &[String]) -> Result<mailcraft_jmap::ServiceRead> {
        Ok(block_on(self.0.service_get(kind, account, ids))?)
    }

    /// Carry a new legacy-provider OAuth access token from now on. A public-client
    /// session must be reopened with its refreshed verified grant; changing only
    /// the header cannot bypass the scoped transport.
    pub fn set_bearer(&mut self, token: &str) {
        self.0.set_bearer(token);
    }

    /// Listen for changes (`state` events, with `ping`s to keep the line open); `None` when the
    /// server doesn't push.
    pub fn events(&self) -> Result<Option<http::EventStream<crate::stream::Stream>>> {
        let Some(url) = self.0.events_url() else { return Ok(None) };
        if let Some(scope) = &self.0.http().scope
            && scope.header_for(&url)? != self.0.authorization()
        {
            return Err(NetError::Refused("JMAP OAuth grant must be renewed before opening push".into()));
        }
        let headers = [("Authorization", self.0.authorization())];
        if self.1 { http::open_events_tls13(&url, &headers) } else { http::open_events(&url, &headers) }.map(Some)
    }

    /// Space used and the limit in bytes for the whole account (RFC 9425); `None` without quotas.
    pub fn quota(&self) -> Result<Option<(u64, u64)>> {
        Ok(block_on(self.0.quota())?)
    }

    /// The automatic replies (RFC 8621 §8); an error when the server offers none.
    pub fn vacation(&self) -> Result<mailcraft_model::job::Vacation> {
        Ok(block_on(self.0.vacation())?)
    }

    pub fn set_vacation(&self, v: &mailcraft_model::job::Vacation) -> Result<()> {
        Ok(block_on(self.0.set_vacation(v))?)
    }
}

/// Refresh the folder list (and the mailbox ids behind it).
pub fn list_folders(c: &Client, st: &mut State, account: &str) -> Result<Vec<Folder>> {
    Ok(block_on(mailcraft_jmap::list_folders(&c.0, st, account))?)
}

/// [`sync_folder_as`] for an account as it is now (the tests').
#[cfg(test)]
pub fn sync_folder(c: &Client, st: &mut State, store: &Store, account: &str, folder: &str, opts: &SyncOptions) -> Result<SyncReport> {
    sync_folder_as(c, st, store, account, folder, opts, store.removals(account))
}

/// Bring one folder's cache up to date, for a worker that started when its account had been
/// removed `seen` times: a removal since, while the sync talks to the server, has it write
/// nothing of the account again.
pub fn sync_folder_as(c: &Client, st: &mut State, store: &Store, account: &str, folder: &str, opts: &SyncOptions, seen: u64) -> Result<SyncReport> {
    Ok(block_on(mailcraft_jmap::sync_folder_as(&c.0, st, store, account, folder, opts, seen))?)
}

/// What the server finds in a folder for a search (issue #4), brought into its list (unless the
/// account was removed since it had been removed `seen` times).
pub fn find_on_server(
    c: &Client,
    st: &mut State,
    store: &Store,
    (account, seen): (&str, u64),
    folder: &str,
    filter: &serde_json::Value,
    cap: usize,
) -> Result<(Vec<MessageKey>, usize)> {
    Ok(block_on(mailcraft_jmap::find_on_server(&c.0, st, store, (account, seen), folder, filter, cap))?)
}

/// Download one message's source (and cache it, unless the account was removed since it had been
/// removed `seen` times).
pub fn fetch_body(c: &Client, st: &State, store: &Store, key: &MessageKey, seen: u64) -> Result<(Vec<u8>, Option<Summary>)> {
    Ok(block_on(mailcraft_jmap::fetch_body(&c.0, st, store, key, seen))?)
}

/// Apply one change on the server.
pub fn apply_remote(c: &Client, st: &State, op: &Op) -> Result<()> {
    Ok(block_on(mailcraft_jmap::apply_remote(&c.0, st, op))?)
}

/// Give a message a new subject: a copy with it imported, the message destroyed (issue #392).
/// Its key now; `None` when it's gone from the server.
pub fn set_subject(c: &Client, st: &mut State, store: &Store, key: &MessageKey, subject: &str) -> Result<Option<MessageKey>> {
    Ok(block_on(mailcraft_jmap::set_subject(&c.0, st, store, key, subject))?)
}

/// The addresses the account's mail is sent from, as the server keeps them.
pub fn identities(c: &Client) -> Result<Vec<mailcraft_model::Identity>> {
    Ok(block_on(c.0.identities())?)
}

/// Store a message in a folder (a draft, or the copy of a sent message).
pub fn append(c: &Client, st: &State, folder: &str, raw: &[u8], keywords: &[&str]) -> Result<String> {
    Ok(block_on(mailcraft_jmap::append(&c.0, st, folder, raw, keywords))?)
}

/// Send a message: stored in the Sent folder, then submitted.
pub fn send(c: &Client, st: &State, sent: Option<&str>, raw: &[u8], from: &str, recipients: &[String]) -> Result<()> {
    Ok(block_on(mailcraft_jmap::send(&c.0, st, sent, raw, from, recipients))?)
}


#[cfg(test)]
mod public_pim_tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn public_jmap_method_calls_require_independent_pim_permissions() {
        let request = |capability: &str, method: &str| {
            let body = json!({"using": ["urn:ietf:params:jmap:core", capability], "methodCalls": [[method, {}, "c0"]]});
            http::Request::post("https://mail.example.org/jmap/api", "application/json", serde_json::to_vec(&body).unwrap(), 1024)
        };
        let calendars = request("urn:ietf:params:jmap:calendars", "CalendarEvent/set");
        let contacts = request("urn:ietf:params:jmap:contacts", "ContactCard/get");
        let mail = request("urn:ietf:params:jmap:mail", "Email/get");
        assert!(check_pim_request(&calendars, (true, false)).is_ok());
        assert!(check_pim_request(&contacts, (true, false)).is_err());
        assert!(check_pim_request(&calendars, (false, true)).is_err());
        assert!(check_pim_request(&contacts, (false, true)).is_ok());
        assert!(check_pim_request(&mail, (false, false)).is_ok());
        assert!(check_pim_request(&request("urn:ietf:params:jmap:mail", "ContactCard/set"), (false, false)).is_err());
        let grant = Grant::test_mail_grant();
        assert!(Client::connect_oauthbearer_pim("https://mail.example.org/jmap/session", &grant, (true, false)).is_err());
    }
}

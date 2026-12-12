//! A signed-in JMAP session: the session fetched and checked, the batches of method calls
//! sent to it, and the calls MailCraft makes (mailboxes, messages, sending, the account's
//! identities, quota and automatic replies).

use super::*;

const SIEVE: &str = "urn:ietf:params:jmap:sieve";
/// Bound scripts independently of the much larger mail blob limit.
const MAX_SIEVE: usize = 1 << 20;

/// Capability and account information from the authenticated Session (RFC 8620 §2).
/// Retain extension values verbatim so standard and vendor-specific services can read their
/// limits. A server-wide capability alone never grants access to an individual account.
#[derive(Clone, Debug)]
pub struct SessionCapabilities {
    server: Map<String, Value>,
    accounts: Map<String, Value>,
    primary: Map<String, Value>,
    // Older fixtures/servers did not include accounts. Only the existing mail transport
    // can use the legacy primary-account fallback; new services must have explicit rights.
    has_accounts: bool,
}

impl SessionCapabilities {
    fn from_session(session: &Value) -> Self {
        let map = |name| session.get(name).and_then(Value::as_object).cloned().unwrap_or_default();
        Self {
            server: map("capabilities"),
            accounts: map("accounts"),
            primary: map("primaryAccounts"),
            has_accounts: session.get("accounts").is_some(),
        }
    }

    /// The advertised server-wide settings for a capability, if they are an object.
    pub fn server(&self, capability: &str) -> Option<&Map<String, Value>> {
        self.server.get(capability)?.as_object()
    }

    /// All server-wide capability names, including extensions unknown to MailCraft.
    pub fn advertised(&self) -> impl Iterator<Item = &str> {
        self.server.iter().filter(|(_, value)| value.is_object()).map(|(name, _)| name.as_str())
    }

    /// Account-level settings, only when both the server and the account offer the capability.
    pub fn account(&self, id: &str, capability: &str) -> Option<&Map<String, Value>> {
        self.server(capability)?;
        self.accounts.get(id)?.get("accountCapabilities")?.get(capability)?.as_object()
    }

    /// The account advertised as primary for this service, verified against its capabilities.
    /// No implicit fallback to the mail account: calendars/contacts may have different IDs.
    pub fn primary(&self, capability: &str) -> Option<&str> {
        let id = self.primary.get(capability)?.as_str().filter(|id| !id.is_empty())?;
        self.account(id, capability)?;
        Some(id)
    }

    /// Accounts that explicitly offer this service (including shared accounts).
    pub fn accounts_for<'a>(&'a self, capability: &'a str) -> impl Iterator<Item = &'a str> + 'a {
        self.accounts.keys().filter(move |id| self.account(id, capability).is_some()).map(String::as_str)
    }

    /// True for read-only accounts; absent/malformed permission information is unknown,
    /// not permission to write.
    pub fn is_read_only(&self, id: &str) -> Option<bool> {
        self.accounts.get(id)?.get("isReadOnly")?.as_bool()
    }

    fn legacy_mail_capability(&self, id: &str, capability: &str) -> bool {
        if self.has_accounts { self.account(id, capability).is_some() } else { self.server(capability).is_some() }
    }
}

/// A complete bounded read of a collection of JMAP objects. Keep the opaque states
/// separately: the query state describes membership/order, the get state describes
/// the objects. An empty collection has no get state until a /get has been made.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServiceSnapshot {
    pub query_state: String,
    pub state: Option<String>,
    pub objects: Vec<Value>,
}

/// Metadata of a single stored Sieve script (RFC 9661).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SieveScript {
    pub id: String,
    pub name: Option<String>,
    pub blob_id: String,
    pub is_active: bool,
}

/// A full script listing and the opaque state required for conditional writes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SieveListing {
    pub state: String,
    pub scripts: Vec<SieveScript>,
}

pub(super) fn service_result<'a>(response: &'a [Value], account: &str) -> Result<&'a Value> {
    let result = response.first().ok_or_else(|| Error::Protocol("missing JMAP service response".into()))?;
    if result.get("accountId").and_then(Value::as_str) != Some(account) {
        return Err(Error::Protocol("JMAP service response names another account".into()));
    }
    Ok(result)
}

fn remember_service_state(kept: &mut Option<String>, response: &Value, key: &str) -> Result<()> {
    let value = response.get(key).and_then(Value::as_str).filter(|s| !s.is_empty()).ok_or_else(|| Error::Protocol(format!("missing JMAP {key}")))?;
    if let Some(old) = kept {
        if old.as_str() != value {
            return Err(Error::Closed("JMAP collection changed during reading; retry the snapshot".into()));
        }
    } else {
        *kept = Some(value.to_owned());
    }
    Ok(())
}

/// A signed-in JMAP session.
pub struct Client<H> {
    pub(super) http: H,
    /// The `Authorization` header's value; empty, none is sent ([`Client::connect_as`]).
    pub(super) auth: String,
    /// Who the session says is signed in (its `username`; empty when it doesn't say).
    pub(super) username: String,
    pub(super) api: String,
    pub(super) download: String,
    pub(super) upload: String,
    /// The push template (RFC 8620 §7.3), when the server offers one.
    pub(super) events: Option<String>,
    pub(super) account: String,
    pub(super) submission: bool,
    pub(super) quota: bool,
    pub(super) vacation: bool,
    pub(super) max_get: usize,
    capabilities: SessionCapabilities,
}

// RFC 8620 §1.2: IDs are opaque ASCII strings, at most 255 octets. Restrict template
// substitutions to that alphabet (in particular, no path traversal components).
fn sieve_id(id: &str) -> Result<()> {
    if id.is_empty() || id.len() > 255 || !id.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_')) {
        return Err(Error::Bad("invalid JMAP Sieve ID".into()));
    }
    Ok(())
}

fn str_at<'a>(v: &'a Value, key: &str) -> Result<&'a str> {
    v.get(key).and_then(Value::as_str).ok_or_else(|| Error::Protocol(format!("the JMAP session has no `{key}`")))
}

fn json_body(resp: &Response) -> Result<Value> {
    serde_json::from_slice(&resp.body).map_err(|e| Error::Protocol(format!("JMAP: {e}")))
}

/// Turn an HTTP failure into the error the caller knows how to handle.
fn check(resp: &Response) -> Result<()> {
    match resp.status {
        200..=299 => Ok(()),
        401 | 403 => Err(Error::Auth("the server refused the user name or password".into())),
        // Busy or down: reconnect with back-off.
        429 | 500..=599 => Err(Error::Closed(format!("HTTP {}", resp.status))),
        s => {
            // RFC 7807 problem details, when there are any.
            let detail = serde_json::from_slice::<Value>(&resp.body)
                .ok()
                .and_then(|v| v.get("detail").or_else(|| v.get("type")).and_then(Value::as_str).map(str::to_string))
                .unwrap_or_default();
            Err(Error::Bad(format!("HTTP {s} {detail}").trim().to_string()))
        }
    }
}

/// `{accountId}`-style template variables (RFC 6570 level 1), percent-encoded.
pub(super) fn expand(template: &str, vars: &[(&str, &str)]) -> String {
    let mut out = template.to_string();
    for (k, v) in vars {
        out = out.replace(&format!("{{{k}}}"), &pct(v));
    }
    out
}

impl<H: Http> Client<H> {
    /// Fetch the session and check it offers mail. `bearer` signs in with an OAuth access token.
    pub async fn connect(http: H, url: &str, user: &str, secret: &str, bearer: bool) -> Result<Client<H>> {
        let auth = if bearer {
            format!("Bearer {secret}")
        } else {
            format!("Basic {}", mailcraft_model::base64::encode(format!("{user}:{secret}").as_bytes()))
        };
        Self::connect_as(http, url, auth).await
    }

    /// [`Client::connect`] with the `Authorization` header's value `auth`: empty, none is sent,
    /// the HTTP client carrying the sign-in instead (the browser's cookies for a site that signs
    /// people in itself, issue #457).
    pub async fn connect_as(http: H, url: &str, auth: String) -> Result<Client<H>> {
        let session = session_url(url);
        let resp = http.send(Request::get(&session, 1 << 20).authorized(&auth).header("Accept", "application/json")).await?;
        check(&resp)?;
        let v = json_body(&resp)?;
        let capabilities = SessionCapabilities::from_session(&v);
        if capabilities.server(MAIL).is_none() {
            return Err(Error::Protocol("this JMAP server doesn't offer mail".into()));
        }
        let account = if capabilities.has_accounts {
            capabilities.primary(MAIL)
        } else {
            // Preserve the established mail-only path for older incomplete Session responses.
            capabilities.primary.get(MAIL).and_then(Value::as_str).filter(|id| !id.is_empty())
        }
        .ok_or_else(|| Error::Protocol("no usable primary mail account in the JMAP session".into()))?;
        let base = Url::parse(&session)?;
        let resolve = |key: &str| -> Result<String> {
            let u = base.join(str_at(&v, key)?)?;
            // The Session URL is the approved credential destination, not arbitrary
            // origins supplied by its JSON response.
            if base.origin() != u.origin() {
                return Err(Error::Tls(format!("the JMAP {key} names an unapproved origin")));
            }
            Ok(u.full())
        };
        let max_get = capabilities.server(CORE).and_then(|c| c.get("maxObjectsInGet")).and_then(Value::as_u64).unwrap_or(500);
        Ok(Client {
            api: resolve("apiUrl")?,
            // Templates keep their braces: resolve only the part before them.
            download: template_url(&base, str_at(&v, "downloadUrl")?)?,
            upload: template_url(&base, str_at(&v, "uploadUrl")?)?,
            events: v.get("eventSourceUrl").and_then(Value::as_str).and_then(|t| template_url(&base, t).ok()),
            account: account.to_string(),
            submission: capabilities.legacy_mail_capability(account, SUBMISSION),
            quota: capabilities.legacy_mail_capability(account, QUOTA),
            vacation: capabilities.legacy_mail_capability(account, VACATION),
            max_get: usize::try_from(max_get).unwrap_or(500).clamp(1, 1000),
            username: v.get("username").and_then(Value::as_str).map(|u| u.chars().take(320).collect()).unwrap_or_default(),
            auth,
            http,
            capabilities,
        })
    }

    /// Service discovery information for this authenticated session. It contains no credentials.
    pub fn capabilities(&self) -> &SessionCapabilities {
        &self.capabilities
    }

    /// The `Authorization` header value every request carries (empty: none).
    pub fn authorization(&self) -> &str {
        &self.auth
    }

    /// Who the session says is signed in (empty when it doesn't say).
    pub fn username(&self) -> &str {
        &self.username
    }

    /// The HTTP client the session's requests go through.
    pub fn http(&self) -> &H {
        &self.http
    }

    /// Carry a new OAuth access token from now on (the old one ran out).
    pub fn set_bearer(&mut self, token: &str) {
        self.auth = format!("Bearer {token}");
    }

    /// The push address (RFC 8620 §7.3) for every type of change, when the server pushes.
    pub fn events_url(&self) -> Option<String> {
        self.events.as_ref().map(|t| expand(t, &[("types", "*"), ("closeafter", "no"), ("ping", "30")]))
    }

    /// Run a batch of method calls; the results in order. A method error fails the batch.
    pub(super) async fn call(&self, using: &[&str], calls: Vec<(&str, Value)>) -> Result<Vec<Value>> {
        let method_calls: Vec<Value> = calls.iter().enumerate().map(|(i, (name, args))| json!([name, args, format!("c{i}")])).collect();
        let body = json!({ "using": using, "methodCalls": method_calls });
        let bytes = serde_json::to_vec(&body).map_err(|e| Error::Protocol(e.to_string()))?;
        let resp = self
            .http
            .send(Request::post(&self.api, "application/json", bytes, MAX_JSON).authorized(&self.auth).header("Accept", "application/json"))
            .await?;
        check(&resp)?;
        let v = json_body(&resp)?;
        let responses = v.get("methodResponses").and_then(Value::as_array).ok_or_else(|| Error::Protocol("JMAP: no methodResponses".into()))?;
        let mut out = Vec::with_capacity(calls.len());
        for i in 0..calls.len() {
            let id = format!("c{i}");
            let r = responses
                .iter()
                .filter_map(Value::as_array)
                .find(|r| r.get(2).and_then(Value::as_str) == Some(id.as_str()))
                .ok_or_else(|| Error::Protocol(format!("JMAP: no answer to {}", calls.get(i).map_or("", |c| c.0))))?;
            let name = r.first().and_then(Value::as_str).unwrap_or_default();
            let args = r.get(1).cloned().unwrap_or(Value::Null);
            if name == "error" {
                let kind = args.get("type").and_then(Value::as_str).unwrap_or("error");
                let desc = args.get("description").and_then(Value::as_str).unwrap_or_default();
                return Err(Error::No(format!("{kind} {desc}").trim().to_string()));
            }
            // Collaboration responses must match the requested object type/method,
            // not merely its call ID. Leave established mail batch behavior alone.
            if let Some((method, _)) = calls.get(i)
                && ["Calendar/", "CalendarEvent/", "AddressBook/", "ContactCard/", "SieveScript/"].iter().any(|prefix| method.starts_with(*prefix))
                && name != *method
            {
                return Err(Error::Protocol("unexpected JMAP collaboration response method".into()));
            }
            out.push(args);
        }
        Ok(out)
    }

    /// Read collections for a negotiated service. The account must explicitly advertise
    /// the capability. No implicit reuse of the mail account, and no write operations.
    async fn service_collections(&self, capability: &str, account: &str, method: &str) -> Result<Vec<Value>> {
        if self.capabilities.server(CORE).is_none() || self.capabilities.account(account, capability).is_none() {
            return Err(Error::No("the requested JMAP service is unavailable for this account".into()));
        }
        let response = self.call(&[CORE, capability], vec![(method, json!({"accountId": account, "ids": null}))]).await?;
        let result = response.first().ok_or_else(|| Error::Protocol("missing JMAP collection response".into()))?;
        if result.get("accountId").and_then(Value::as_str) != Some(account) {
            return Err(Error::Protocol("JMAP collection response names another account".into()));
        }
        result.get("list").and_then(Value::as_array).cloned().ok_or_else(|| Error::Protocol("missing JMAP collection list".into()))
    }

    /// List calendars for a particular advertised calendar account (including read-only shares).
    /// Raw objects preserve draft-dependent properties until the PIM mapping is implemented.
    pub async fn calendars(&self, account: &str) -> Result<Vec<Value>> {
        self.service_collections("urn:ietf:params:jmap:calendars", account, "Calendar/get").await
    }

    /// List address books for an advertised contacts account (RFC 9610).
    pub async fn address_books(&self, account: &str) -> Result<Vec<Value>> {
        self.service_collections("urn:ietf:params:jmap:contacts", account, "AddressBook/get").await
    }

    /// List server-side Sieve scripts for an advertised Sieve account (RFC 9661).
    pub async fn sieve_scripts(&self, account: &str) -> Result<Vec<Value>> {
        self.service_collections(SIEVE, account, "SieveScript/get").await
    }

    /// Read all script metadata and its state before an explicit conditional write.
    /// Never publish an incomplete list or assume an unknown active state means inactive.
    pub async fn sieve_listing(&self, account: &str) -> Result<SieveListing> {
        self.require_sieve(account, false)?;
        let response = self.call(&[CORE, SIEVE], vec![("SieveScript/get", json!({"accountId": account, "ids": null}))]).await?;
        let result = service_result(&response, account)?;
        let state = str_at(result, "state")?;
        let list = result.get("list").and_then(Value::as_array).ok_or_else(|| Error::Protocol("missing JMAP Sieve list".into()))?;
        if state.is_empty() || list.len() > 10_000 || !result.get("notFound").and_then(Value::as_array).is_some_and(Vec::is_empty) {
            return Err(Error::Protocol("invalid or incomplete JMAP Sieve listing".into()));
        }
        let mut scripts = Vec::with_capacity(list.len());
        let mut seen = HashSet::new();
        let mut names = HashSet::new();
        let mut active = false;
        for value in list {
            let id = str_at(value, "id")?;
            let blob_id = str_at(value, "blobId")?;
            if sieve_id(id).is_err() || sieve_id(blob_id).is_err() || !seen.insert(id) {
                return Err(Error::Protocol("invalid or duplicate JMAP Sieve ID".into()));
            }
            let name = match value.get("name") {
                Some(Value::Null) => None,
                Some(Value::String(name)) if !name.is_empty() && names.insert(name.as_str()) => Some(name.clone()),
                _ => return Err(Error::Protocol("invalid or duplicate JMAP Sieve name".into())),
            };
            let is_active = value.get("isActive").and_then(Value::as_bool).ok_or_else(|| Error::Protocol("missing JMAP Sieve active flag".into()))?;
            if is_active && active {
                return Err(Error::Protocol("multiple active JMAP Sieve scripts".into()));
            }
            active |= is_active;
            scripts.push(SieveScript { id: id.into(), name, blob_id: blob_id.into(), is_active });
        }
        Ok(SieveListing { state: state.into(), scripts })
    }

    /// Create a new inactive script from an uploaded blob. The caller supplies the state
    /// it reviewed; a stale state is never retried automatically. Do not send activation,
    /// update or destroy arguments, so existing filters and vacation scripts stay intact.
    pub async fn create_sieve(&self, account: &str, state: &str, name: &str, blob: &str) -> Result<MutationOutcome> {
        let limits = self.require_sieve(account, true)?;
        sieve_id(blob)?;
        let max_name = limits.get("maxSizeScriptName").and_then(Value::as_u64).unwrap_or(512).min(4096);
        if state.is_empty()
            || state.len() > 4096
            || name.is_empty()
            || name.len() as u64 > max_name
            || name.chars().any(|c| c.is_control() || matches!(c, '\u{2028}' | '\u{2029}'))
        {
            return Err(Error::Bad("invalid JMAP Sieve name or state".into()));
        }
        if self.capabilities.server(CORE).and_then(|c| c.get("maxObjectsInSet")).and_then(Value::as_u64) == Some(0) {
            return Err(Error::No("server does not permit JMAP set objects".into()));
        }
        let listing = self.sieve_listing(account).await?;
        if listing.state != state {
            return Ok(MutationOutcome::StateMismatch);
        }
        if listing.scripts.iter().any(|script| script.name.as_deref() == Some(name)) {
            return Err(Error::No("alreadyExists: a script with this name exists".into()));
        }
        if limits.get("maxNumberScripts").and_then(Value::as_u64).is_some_and(|max| listing.scripts.len() as u64 >= max) {
            return Err(Error::No("overQuota: script count limit reached".into()));
        }
        let args = json!({"accountId": account, "ifInState": state, "create": {"new": {"name": name, "blobId": blob}}});
        let response = match self.call(&[CORE, SIEVE], vec![("SieveScript/set", args)]).await {
            Err(Error::No(message)) if message.split_whitespace().next() == Some("stateMismatch") => return Ok(MutationOutcome::StateMismatch),
            other => other?,
        };
        let result = service_result(&response, account)?;
        if result.get("oldState").and_then(Value::as_str) != Some(state) {
            return Err(Error::Protocol("JMAP Sieve create returned the wrong old state".into()));
        }
        if let Some(rejected) = result.get("notCreated").filter(|v| !v.is_null()) {
            let map = rejected.as_object().ok_or_else(|| Error::Protocol("invalid JMAP Sieve failure map".into()))?;
            if !map.is_empty() {
                if map.len() != 1 || !map.contains_key("new") {
                    return Err(Error::Protocol("unexpected JMAP Sieve failure ID".into()));
                }
                set_error(Some(result), "notCreated")?;
            }
        }
        // A create without activation must not acknowledge changes to existing scripts.
        for key in ["updated", "notUpdated", "notDestroyed"] {
            if result.get(key).is_some_and(|v| !v.is_null() && !v.as_object().is_some_and(Map::is_empty)) {
                return Err(Error::Protocol("unexpected changes during JMAP Sieve creation".into()));
            }
        }
        if result.get("destroyed").is_some_and(|v| !v.is_null() && !v.as_array().is_some_and(Vec::is_empty)) {
            return Err(Error::Protocol("unexpected JMAP Sieve destruction".into()));
        }
        let created = result.get("created").and_then(Value::as_object).ok_or_else(|| Error::Protocol("JMAP Sieve create not confirmed".into()))?;
        let script = created.get("new").ok_or_else(|| Error::Protocol("unexpected JMAP Sieve creation ID".into()))?;
        let id = str_at(script, "id")?;
        let new_state = str_at(result, "newState")?;
        if created.len() != 1
            || sieve_id(id).is_err()
            || listing.scripts.iter().any(|old| old.id == id)
            || new_state.is_empty()
            || new_state == state
            || script.get("isActive").is_some_and(|v| v.as_bool() != Some(false))
        {
            return Err(Error::Protocol("invalid JMAP Sieve creation acknowledgement".into()));
        }
        Ok(MutationOutcome::Applied { new_state: new_state.into(), id: id.into() })
    }

    /// Download the raw UTF-8 content of a Sieve script, using its service account, not the
    /// primary mail account. No script is executed or modified.
    pub async fn download_sieve(&self, account: &str, blob: &str) -> Result<String> {
        self.require_sieve(account, false)?;
        sieve_id(blob)?;
        let url = expand(&self.download, &[("accountId", account), ("blobId", blob), ("type", "application/sieve"), ("name", "script.siv")]);
        let resp = self.http.send(Request::get(&url, MAX_SIEVE).authorized(&self.auth).header("Accept", "application/sieve")).await?;
        check(&resp)?;
        if resp.body.is_empty() || resp.body.len() > MAX_SIEVE {
            return Err(Error::Protocol("invalid JMAP Sieve script size".into()));
        }
        String::from_utf8(resp.body).map_err(|_| Error::Protocol("JMAP Sieve script is not UTF-8".into()))
    }

    /// Upload a temporary script blob for validation or a later explicit mutation. Honor the
    /// server's Core upload limit and account's script size limit, as well as our own bound.
    /// Uploading does not create, replace or activate a stored SieveScript.
    pub async fn upload_sieve(&self, account: &str, script: &str) -> Result<String> {
        let limits = self.require_sieve(account, true)?;
        let core_limit = self.capabilities.server(CORE).and_then(|c| c.get("maxSizeUpload")).and_then(Value::as_u64);
        let script_limit = limits.get("maxSizeScript").and_then(Value::as_u64);
        let limit = core_limit.into_iter().chain(script_limit).fold(MAX_SIEVE as u64, u64::min);
        if script.is_empty() || script.len() as u64 > limit {
            return Err(Error::Bad("empty or oversized JMAP Sieve script".into()));
        }
        let url = expand(&self.upload, &[("accountId", account)]);
        let resp = self.http.send(Request::post(&url, "application/sieve", script.as_bytes().to_vec(), 1 << 20).authorized(&self.auth)).await?;
        check(&resp)?;
        let v = json_body(&resp)?;
        if v.get("accountId").and_then(Value::as_str) != Some(account) || v.get("size").and_then(Value::as_u64) != Some(script.len() as u64) {
            return Err(Error::Protocol("JMAP Sieve upload account or size mismatch".into()));
        }
        let blob = str_at(&v, "blobId")?;
        sieve_id(blob).map_err(|_| Error::Protocol("invalid JMAP Sieve upload blob ID".into()))?;
        Ok(blob.to_owned())
    }

    /// Validate a previously uploaded script blob (RFC 9661 §2.6). None means valid; Some
    /// contains the server's diagnostic for invalidSieve, not a transport failure.
    pub async fn validate_sieve(&self, account: &str, blob: &str) -> Result<Option<String>> {
        self.require_sieve(account, true)?;
        sieve_id(blob)?;
        let response = self.call(&[CORE, SIEVE], vec![("SieveScript/validate", json!({"accountId": account, "blobId": blob}))]).await?;
        let result = service_result(&response, account)?;
        match result.get("error") {
            Some(Value::Null) => Ok(None),
            Some(error) if error.get("type").and_then(Value::as_str) == Some("invalidSieve") => {
                let description = error.get("description").and_then(Value::as_str).filter(|s| !s.is_empty()).unwrap_or("invalidSieve");
                Ok(Some(description.chars().take(4096).collect()))
            }
            _ => Err(Error::Protocol("invalid JMAP Sieve validation response".into())),
        }
    }

    fn require_sieve(&self, account: &str, write: bool) -> Result<&Map<String, Value>> {
        sieve_id(account)?;
        if self.capabilities.server(CORE).is_none() || (write && self.capabilities.is_read_only(account) != Some(false)) {
            return Err(Error::No("JMAP Sieve service or write permission unavailable".into()));
        }
        self.capabilities.account(account, SIEVE).ok_or_else(|| Error::No("JMAP Sieve service unavailable for this account".into()))
    }

    /// Fetch actual stored events, not synthetic recurrence instances. Recurrence rules,
    /// exceptions, time zones and unknown JSCalendar properties remain in the raw objects.
    pub async fn calendar_events(&self, account: &str) -> Result<ServiceSnapshot> {
        self.service_snapshot("urn:ietf:params:jmap:calendars", account, "CalendarEvent/query", "CalendarEvent/get").await
    }

    /// Fetch all visible contact cards, preserving JSContact fields and memberships.
    pub async fn contact_cards(&self, account: &str) -> Result<ServiceSnapshot> {
        self.service_snapshot("urn:ietf:params:jmap:contacts", account, "ContactCard/query", "ContactCard/get").await
    }

    /// Read paginated /query and /get results before publishing any objects to the caller.
    /// A concurrent change, incomplete response or resource limit returns an error rather
    /// than a partial snapshot that a cache might mistake for remote deletions.
    async fn service_snapshot(&self, capability: &str, account: &str, query: &str, get: &str) -> Result<ServiceSnapshot> {
        const MAX_OBJECTS: usize = 10_000;
        const MAX_BYTES: usize = 32 << 20;
        const MAX_PAGES: usize = 512;
        if self.capabilities.server(CORE).is_none() || self.capabilities.account(account, capability).is_none() {
            return Err(Error::No("the requested JMAP service is unavailable for this account".into()));
        }
        let limit = self.max_get.min(100);
        let mut objects = Vec::new();
        let mut seen = HashSet::new();
        let mut query_state: Option<String> = None;
        let mut state: Option<String> = None;
        let mut bytes = 0usize;
        for _ in 0..MAX_PAGES {
            let position = objects.len();
            let response = self.call(&[CORE, capability], vec![(query, json!({"accountId": account, "position": position, "limit": limit}))]).await?;
            let result = service_result(&response, account)?;
            if result.get("position").and_then(Value::as_u64) != u64::try_from(position).ok() {
                return Err(Error::Protocol("JMAP query returned an unexpected position".into()));
            }
            remember_service_state(&mut query_state, result, "queryState")?;
            let ids = result.get("ids").and_then(Value::as_array).ok_or_else(|| Error::Protocol("missing JMAP query ids".into()))?;
            if ids.is_empty() {
                return Ok(ServiceSnapshot { query_state: query_state.unwrap_or_default(), state, objects });
            }
            if ids.len() > limit || position.saturating_add(ids.len()) > MAX_OBJECTS {
                return Err(Error::Protocol("JMAP collaboration snapshot exceeds its object limit".into()));
            }
            let mut requested = HashSet::new();
            for id in ids {
                let id = id.as_str().filter(|id| !id.is_empty()).ok_or_else(|| Error::Protocol("invalid JMAP query id".into()))?;
                if !seen.insert(id.to_owned()) || !requested.insert(id) {
                    return Err(Error::Protocol("duplicate JMAP query id".into()));
                }
            }
            let response = self.call(&[CORE, capability], vec![(get, json!({"accountId": account, "ids": ids}))]).await?;
            let result = service_result(&response, account)?;
            remember_service_state(&mut state, result, "state")?;
            if !result.get("notFound").and_then(Value::as_array).is_some_and(Vec::is_empty) {
                return Err(Error::Protocol("JMAP objects disappeared while reading the collection".into()));
            }
            let list = result.get("list").and_then(Value::as_array).ok_or_else(|| Error::Protocol("missing JMAP object list".into()))?;
            for object in list {
                let id = object.get("id").and_then(Value::as_str).ok_or_else(|| Error::Protocol("missing JMAP object id".into()))?;
                if !requested.remove(id) {
                    return Err(Error::Protocol("unexpected or duplicate JMAP object id".into()));
                }
                let size = serde_json::to_vec(object).map_err(|e| Error::Protocol(e.to_string()))?.len();
                bytes = bytes.saturating_add(size);
                if bytes > MAX_BYTES {
                    return Err(Error::Protocol("JMAP collaboration snapshot exceeds its byte limit".into()));
                }
                objects.push(object.clone());
            }
            if !requested.is_empty() {
                return Err(Error::Protocol("JMAP object list is incomplete".into()));
            }
            // Do not assume a short page means the end: the server may apply a smaller
            // limit. Query again until an empty page confirms the same query state.
        }
        Err(Error::Protocol("too many JMAP collaboration query pages".into()))
    }

    async fn mail(&self, calls: Vec<(&str, Value)>) -> Result<Vec<Value>> {
        self.call(&[CORE, MAIL], calls).await
    }

    pub async fn mailboxes(&self) -> Result<Vec<Mailbox>> {
        let r = self.mail(vec![("Mailbox/get", json!({"accountId": self.account, "ids": null}))]).await?;
        Ok(list(r.first(), "list").iter().filter_map(Mailbox::from_json).collect())
    }

    /// The newest `limit` ids in a mailbox with their keywords, and its (total, unread) counts.
    /// A page of the server's `maxObjectsInGet` at a time (by position): asked at once, a folder
    /// kept no more than that however many it was to keep.
    pub(super) async fn newest(&self, mailbox: &str, limit: usize) -> Result<(Vec<(String, Flags)>, Option<(u32, u32)>)> {
        let limit = limit.clamp(1, 100_000);
        let (mut ids, mut counts, mut seen, mut total) = (Vec::new(), None, 0usize, None);
        for page in 0..1000 {
            if seen >= limit {
                break;
            }
            let want = (limit - seen).min(self.max_get);
            let mut calls = vec![
                (
                    "Email/query",
                    json!({"accountId": self.account, "filter": {"inMailbox": mailbox}, "sort": [{"property": "receivedAt", "isAscending": false}],
                           "position": seen, "limit": want, "calculateTotal": page == 0}),
                ),
                (
                    "Email/get",
                    json!({"accountId": self.account, "#ids": {"resultOf": "c0", "name": "Email/query", "path": "/ids"}, "properties": ["id", "keywords"]}),
                ),
            ];
            if page == 0 {
                calls.push(("Mailbox/get", json!({"accountId": self.account, "ids": [mailbox], "properties": ["totalEmails", "unreadEmails"]})));
            }
            let r = self.mail(calls).await?;
            let order: Vec<&str> = list(r.first(), "ids").iter().filter_map(Value::as_str).collect();
            let got: HashMap<&str, Flags> =
                list(r.get(1), "list").iter().filter_map(|e| Some((e.get("id")?.as_str()?, keywords(e.get("keywords"))))).collect();
            ids.extend(order.iter().filter_map(|id| got.get(id).map(|f| (id.to_string(), f.clone()))));
            if page == 0 {
                counts = list(r.get(2), "list").first().map(|m| (count(m, "totalEmails"), count(m, "unreadEmails")));
                total = r.first().and_then(|q| q.get("total")).and_then(Value::as_u64).and_then(|t| usize::try_from(t).ok());
            }
            seen += order.len();
            // The end: nothing more, all there is, or (with no total) a short page.
            if order.is_empty() || total.map_or(order.len() < want, |t| seen >= t) {
                break;
            }
        }
        Ok((ids, counts))
    }

    /// How many messages to ask for in one `Email/get`.
    fn get_chunk(&self) -> usize {
        self.max_get.clamp(1, GET_CHUNK)
    }

    /// Headers and details of messages, for the list.
    pub(super) async fn headers(&self, ids: &[String]) -> Result<Vec<Value>> {
        let mut out = Vec::new();
        for chunk in ids.chunks(self.get_chunk()) {
            let r = self
                .mail(vec![(
                    "Email/get",
                    json!({"accountId": self.account, "ids": chunk, "properties": ["id", "keywords", "size", "receivedAt", "preview", "hasAttachment", "headers"]}),
                )])
                .await?;
            out.extend(list(r.first(), "list").iter().cloned());
        }
        Ok(out)
    }

    /// The blob ids of messages' sources.
    pub(super) async fn blobs(&self, ids: &[String]) -> Result<HashMap<String, String>> {
        let r = self.mail(vec![("Email/get", json!({"accountId": self.account, "ids": ids, "properties": ["id", "blobId"]}))]).await?;
        Ok(list(r.first(), "list")
            .iter()
            .filter_map(|e| Some((e.get("id")?.as_str()?.to_string(), e.get("blobId")?.as_str()?.to_string())))
            .collect())
    }

    pub async fn download(&self, blob: &str) -> Result<Vec<u8>> {
        let url = expand(&self.download, &[("accountId", &self.account), ("blobId", blob), ("type", "message/rfc822"), ("name", "message.eml")]);
        let resp = self.http.send(Request::get(&url, MAX_BLOB).authorized(&self.auth)).await?;
        check(&resp)?;
        Ok(resp.body)
    }

    pub async fn upload(&self, raw: &[u8]) -> Result<String> {
        let url = expand(&self.upload, &[("accountId", &self.account)]);
        let resp = self.http.send(Request::post(&url, "message/rfc822", raw.to_vec(), 1 << 20).authorized(&self.auth)).await?;
        check(&resp)?;
        let v = json_body(&resp)?;
        Ok(str_at(&v, "blobId")?.to_string())
    }

    /// Add a message to a mailbox from its source.
    pub async fn import(&self, raw: &[u8], mailbox: &str, keywords: &[&str]) -> Result<String> {
        let blob = self.upload(raw).await?;
        let kw: Map<String, Value> = keywords.iter().map(|k| (k.to_string(), Value::Bool(true))).collect();
        let r = self
            .mail(vec![(
                "Email/import",
                json!({"accountId": self.account, "emails": {"m": {"blobId": blob, "mailboxIds": {mailbox: true}, "keywords": kw}}}),
            )])
            .await?;
        set_error(r.first(), "notCreated")?;
        r.first()
            .and_then(|v| v.get("created"))
            .and_then(|c| c.get("m"))
            .and_then(|m| m.get("id"))
            .and_then(Value::as_str)
            .map(str::to_string)
            .ok_or_else(|| Error::Protocol("JMAP: the import made no message".into()))
    }

    /// Add a message from its source as another one is (issue #392): in its mailboxes, with its
    /// keywords and when it came (`receivedAt`, RFC 8621 §4.8). Its id; with a server that keeps
    /// one message of each (`alreadyExists`), the one it has.
    pub(super) async fn import_as(&self, raw: &[u8], like: &Value) -> Result<String> {
        let blob = self.upload(raw).await?;
        let mut email = Map::new();
        email.insert("blobId".into(), Value::String(blob));
        for k in ["mailboxIds", "keywords", "receivedAt"] {
            if let Some(v) = like.get(k).filter(|v| !v.is_null()) {
                email.insert(k.into(), v.clone());
            }
        }
        let r = self.mail(vec![("Email/import", json!({"accountId": self.account, "emails": {"m": email}}))]).await?;
        let first = r.first();
        if let Some(id) = first.and_then(|v| v.get("notCreated")).and_then(|n| n.get("m")).and_then(|e| e.get("existingId")).and_then(Value::as_str) {
            return Ok(id.to_string());
        }
        set_error(first, "notCreated")?;
        first
            .and_then(|v| v.get("created"))
            .and_then(|c| c.get("m"))
            .and_then(|m| m.get("id"))
            .and_then(Value::as_str)
            .map(str::to_string)
            .ok_or_else(|| Error::Protocol("JMAP: the import made no message".into()))
    }

    /// These messages' `properties` (`Email/get`); those the server hasn't left out.
    pub(super) async fn emails(&self, ids: &[String], properties: &[&str]) -> Result<Vec<Value>> {
        let mut out = Vec::new();
        for chunk in ids.chunks(self.get_chunk()) {
            let r = self.mail(vec![("Email/get", json!({"accountId": self.account, "ids": chunk, "properties": properties}))]).await?;
            out.extend(list(r.first(), "list").iter().cloned());
        }
        Ok(out)
    }

    /// Update and destroy messages (`Email/set`).
    pub(super) async fn set_emails(&self, update: Map<String, Value>, destroy: Vec<String>) -> Result<()> {
        if update.is_empty() && destroy.is_empty() {
            return Ok(());
        }
        let r = self.mail(vec![("Email/set", json!({"accountId": self.account, "update": update, "destroy": destroy}))]).await?;
        set_error(r.first(), "notUpdated")?;
        set_error(r.first(), "notDestroyed")
    }

    pub(super) async fn set_mailboxes(&self, args: Value) -> Result<Value> {
        let mut a = args;
        if let Some(o) = a.as_object_mut() {
            o.insert("accountId".into(), Value::String(self.account.clone()));
        }
        let r = self.mail(vec![("Mailbox/set", a)]).await?;
        for k in ["notCreated", "notUpdated", "notDestroyed"] {
            set_error(r.first(), k)?;
        }
        Ok(r.into_iter().next().unwrap_or(Value::Null))
    }

    /// Send a message already stored on the server, from the identity for `from`.
    pub(super) async fn submit(&self, email: &str, from: &str, recipients: &[String]) -> Result<()> {
        if !self.submission {
            return Err(Error::Send("this JMAP server doesn't send mail".into()));
        }
        let using = [CORE, MAIL, SUBMISSION];
        let r = self.call(&using, vec![("Identity/get", json!({"accountId": self.account, "ids": null}))]).await?;
        let identities = list(r.first(), "list");
        let found = identities
            .iter()
            .find(|i| i.get("email").and_then(Value::as_str).is_some_and(|e| e.eq_ignore_ascii_case(from)))
            .or_else(|| identities.first())
            .and_then(|i| i.get("id"))
            .and_then(Value::as_str)
            .map(str::to_string);
        // None yet (Stalwart makes none for a new account): one made for the address, as RFC 8621
        // §6 lets a client; a server that won't says why.
        let identity = match found {
            Some(id) => id,
            None => {
                let r = self.call(&using, vec![("Identity/set", json!({"accountId": self.account, "create": {"i": {"email": from}}}))]).await?;
                set_error(r.first(), "notCreated")
                    .map_err(|e| Error::Send(format!("the JMAP account has no identity to send from, and none could be made: {e}")))?;
                r.first()
                    .and_then(|v| v.get("created")?.get("i")?.get("id")?.as_str())
                    .map(str::to_string)
                    .ok_or_else(|| Error::Send("the JMAP account has no identity to send from".into()))?
            }
        };
        let identity = identity.as_str();
        let rcpt: Vec<Value> = recipients.iter().map(|r| json!({"email": r})).collect();
        let r = self
            .call(
                &using,
                vec![(
                    "EmailSubmission/set",
                    json!({"accountId": self.account, "create": {"s": {"identityId": identity, "emailId": email, "envelope": {"mailFrom": {"email": from}, "rcptTo": rcpt}}}}),
                )],
            )
            .await?;
        set_error(r.first(), "notCreated").map_err(|e| Error::Send(e.to_string()))
    }

    /// The addresses the account's mail is sent from, as the server keeps them (RFC 8621 §6:
    /// its identities), each with its name and where replies to it go; none for a server
    /// that doesn't send mail. At most a hundred, each held to what an address is.
    pub async fn identities(&self) -> Result<Vec<mailcraft_model::Identity>> {
        if !self.submission {
            return Ok(Vec::new());
        }
        let r = self.call(&[CORE, MAIL, SUBMISSION], vec![("Identity/get", json!({"accountId": self.account, "ids": null}))]).await?;
        let text = |v: Option<&Value>, most: usize| v.and_then(Value::as_str).unwrap_or_default().trim().chars().take(most).collect::<String>();
        let found = list(r.first(), "list").iter().take(100).map(|i| {
            let reply_to = i.get("replyTo").and_then(Value::as_array).and_then(|l| l.first()).and_then(|a| a.get("email"));
            mailcraft_model::Identity {
                email: text(i.get("email"), 254),
                name: text(i.get("name"), 200),
                reply_to: text(reply_to, 254),
                ..Default::default()
            }
        });
        Ok(found.filter(|i| mailcraft_model::addr::is_valid_email(&i.email)).collect())
    }

    /// Space used and the limit in bytes for the whole account (RFC 9425); `None` without quotas.
    pub async fn quota(&self) -> Result<Option<(u64, u64)>> {
        if !self.quota {
            return Ok(None);
        }
        let r = self.call(&[CORE, QUOTA], vec![("Quota/get", json!({"accountId": self.account, "ids": null}))]).await?;
        let octets = list(r.first(), "list")
            .iter()
            .filter(|q| q.get("resourceType").and_then(Value::as_str) == Some("octets"))
            .filter(|q| q.get("scope").and_then(Value::as_str).is_none_or(|s| s == "account"))
            .find_map(|q| Some((q.get("used")?.as_u64()?, q.get("hardLimit").and_then(Value::as_u64).unwrap_or(0))));
        Ok(octets)
    }

    /// The automatic replies (RFC 8621 §8); an error when the server offers none.
    pub async fn vacation(&self) -> Result<mailcraft_model::job::Vacation> {
        if !self.vacation {
            return Err(Error::No("this server doesn't offer automatic replies".into()));
        }
        Ok(vacation_of(&self.vacation_response().await?))
    }

    /// The server's `VacationResponse` singleton, as it has it.
    async fn vacation_response(&self) -> Result<Value> {
        let r = self.call(&[CORE, VACATION], vec![("VacationResponse/get", json!({"accountId": self.account, "ids": ["singleton"]}))]).await?;
        Ok(list(r.first(), "list").first().cloned().unwrap_or(Value::Null))
    }

    pub async fn set_vacation(&self, v: &mailcraft_model::job::Vacation) -> Result<()> {
        if !self.vacation {
            return Err(Error::No("this server doesn't offer automatic replies".into()));
        }
        // To the second when the moments are known (issue #330), else whole days: from the start
        // of the first to the end of the last.
        let bound = |exact: &Option<String>, day: &Option<String>, at: &str| match exact.as_deref().and_then(mailcraft_model::job::moment) {
            Some(t) => Some(mailcraft_model::dates::utc_stamp(t)),
            None => day.as_deref().filter(|d| mailcraft_model::job::is_day(d)).map(|d| format!("{d}T{at}Z")),
        };
        let mut patch = json!({
            "isEnabled": v.enabled,
            "subject": if v.subject.trim().is_empty() { Value::Null } else { Value::String(v.subject.clone()) },
            "fromDate": bound(&v.starts, &v.from, "00:00:00"),
            "toDate": bound(&v.ends, &v.until, "23:59:59"),
        });
        // Its words changed: the text alone, so a formatted copy of the old words isn't sent
        // instead. Unchanged, the server's are left as they are, formatting and all (issue #330).
        let now = vacation_of(&self.vacation_response().await?);
        if now.text.trim() != v.text.trim() {
            patch["textBody"] = json!(v.text);
            patch["htmlBody"] = Value::Null;
        }
        let r =
            self.call(&[CORE, VACATION], vec![("VacationResponse/set", json!({"accountId": self.account, "update": {"singleton": patch}}))]).await?;
        set_error(r.first(), "notUpdated")
    }

    /// Destroy every message in a mailbox, in batches.
    pub(super) async fn empty(&self, mailbox: &str) -> Result<()> {
        for _ in 0..1000 {
            let r = self
                .mail(vec![("Email/query", json!({"accountId": self.account, "filter": {"inMailbox": mailbox}, "limit": self.max_get.min(500)}))])
                .await?;
            let ids: Vec<String> = list(r.first(), "ids").iter().filter_map(|v| v.as_str().map(str::to_string)).collect();
            if ids.is_empty() {
                return Ok(());
            }
            self.set_emails(Map::new(), ids).await?;
        }
        Err(Error::No("the folder didn't empty".into()))
    }

    /// Mark every message in a mailbox read, a page at a time (issue #197).
    pub(super) async fn mark_read(&self, mailbox: &str) -> Result<()> {
        let filter = json!({"operator": "AND", "conditions": [{"inMailbox": mailbox}, {"notKeyword": "$seen"}]});
        for _ in 0..1000 {
            let r = self.mail(vec![("Email/query", json!({"accountId": self.account, "filter": filter, "limit": self.max_get.min(500)}))]).await?;
            let ids: Vec<String> = list(r.first(), "ids").iter().filter_map(|v| v.as_str().map(str::to_string)).collect();
            if ids.is_empty() {
                return Ok(());
            }
            let update: Map<String, Value> = ids.into_iter().map(|id| (id, json!({"keywords/$seen": true}))).collect();
            self.set_emails(update, Vec::new()).await?;
        }
        Err(Error::No("the folder's mail didn't all get marked read".into()))
    }
}

/// A download or upload template resolved against the session URL, braces intact.
pub(super) fn template_url(base: &Url, t: &str) -> Result<String> {
    // Resolve the complete template before expanding variables. Url retains braces
    // in the path; a variable in the authority cannot match the approved origin.
    let u = base.join(t)?;
    if base.origin() != u.origin() {
        return Err(Error::Tls("a JMAP address names an unapproved origin".into()));
    }
    Ok(u.full())
}

impl<H: Http> Client<H> {
    /// The newest `limit` ids in a mailbox that `filter` matches.
    pub(super) async fn search(&self, mailbox: &str, filter: &Value, limit: usize) -> Result<Vec<String>> {
        let filter = json!({"operator": "AND", "conditions": [{"inMailbox": mailbox}, filter]});
        let r = self
            .mail(vec![(
                "Email/query",
                json!({"accountId": self.account, "filter": filter, "sort": [{"property": "receivedAt", "isAscending": false}], "limit": limit.min(FOUND_MAX)}),
            )])
            .await?;
        Ok(list(r.first(), "ids").iter().filter_map(Value::as_str).map(str::to_string).take(limit).collect())
    }

    /// Of these messages, those still in a mailbox, with their keywords.
    pub(super) async fn still_in(&self, mailbox: &str, ids: &[String]) -> Result<Vec<(String, Flags)>> {
        let mut out = Vec::new();
        for chunk in ids.chunks(self.get_chunk()) {
            let r = self
                .mail(vec![("Email/get", json!({"accountId": self.account, "ids": chunk, "properties": ["id", "keywords", "mailboxIds"]}))])
                .await?;
            out.extend(
                list(r.first(), "list")
                    .iter()
                    .filter(|e| e.get("mailboxIds").and_then(|m| m.get(mailbox)) == Some(&Value::Bool(true)))
                    .filter_map(|e| Some((e.get("id")?.as_str()?.to_string(), keywords(e.get("keywords"))))),
            );
        }
        Ok(out)
    }
}

/// The automatic replies a `VacationResponse` holds: its moments to the second (issue #330), its
/// text (the words of its HTML when it has no text), and whether it's formatted.
fn vacation_of(v: &Value) -> mailcraft_model::job::Vacation {
    let at = |k: &str| v.get(k).and_then(Value::as_str).and_then(crate::utc_date);
    let (start, end) = (at("fromDate"), at("toDate"));
    let day = |t: i64| mailcraft_model::dates::day_string(t.div_euclid(86_400));
    let html = v.get("htmlBody").and_then(Value::as_str).filter(|h| !h.trim().is_empty());
    // An empty text beside the HTML is none (the reply showed blank).
    let text = match v.get("textBody").and_then(Value::as_str).filter(|t| !t.trim().is_empty() || html.is_none()) {
        Some(t) => t.to_string(),
        None => html.map(|h| mailcraft_mime::html_to_text(h).trim().to_string()).unwrap_or_default(),
    };
    mailcraft_model::job::Vacation {
        enabled: v.get("isEnabled").and_then(Value::as_bool).unwrap_or(false),
        subject: v.get("subject").and_then(Value::as_str).unwrap_or_default().to_string(),
        text,
        from: start.map(day),
        until: end.map(day),
        starts: start.map(mailcraft_model::dates::utc_stamp),
        ends: end.map(mailcraft_model::dates::utc_stamp),
        formatted: html.is_some(),
        ..Default::default()
    }
}

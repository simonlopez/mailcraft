//! State-aware collaboration writes and incremental reads (RFC 8620 §5).
//! These APIs do not mutate the local PIM cache. A caller must persist objects and
//! their state together, handle conflicts and avoid blindly replaying a creation
//! after an ambiguous transport failure.

use super::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServiceKind {
    Calendar,
    Event,
    AddressBook,
    Contact,
}

impl ServiceKind {
    fn names(self) -> (&'static str, &'static str) {
        match self {
            Self::Calendar => ("urn:ietf:params:jmap:calendars", "Calendar"),
            Self::Event => ("urn:ietf:params:jmap:calendars", "CalendarEvent"),
            Self::AddressBook => ("urn:ietf:params:jmap:contacts", "AddressBook"),
            Self::Contact => ("urn:ietf:params:jmap:contacts", "ContactCard"),
        }
    }
}

/// A single explicit mutation. Patch paths use JMAP's JSON Pointer escaping
/// (without the leading slash). Do not build an update by serializing a lossy PIM
/// projection: replace only the properties that the user actually edited.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ServiceMutation {
    Create(Map<String, Value>),
    Patch { id: String, patch: Map<String, Value> },
    Destroy(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MutationOutcome {
    Applied { new_state: String, id: String },
    StateMismatch,
}

/// One page of changes. Intermediate states are opaque and may be used for
/// another /changes, not as the state of a full /get response. A destroyed ID
/// wins over created/updated when an ID is reported in several lists.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChangePage {
    pub old_state: String,
    pub new_state: String,
    pub has_more: bool,
    pub created: Vec<String>,
    pub updated: Vec<String>,
    pub destroyed: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ChangeOutcome {
    Page(ChangePage),
    ResetRequired,
}

/// A targeted /get read, including the state even when no objects were requested.
/// A missing ID is not a deletion notification; the sync caller must reconcile
/// it with /changes before committing a new cache state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServiceRead {
    pub state: String,
    pub objects: Vec<Value>,
    pub not_found: Vec<String>,
}

const MAX_CHANGES: usize = 1000;
const MAX_MUTATION_BYTES: usize = 1 << 20;

fn protocol(message: &str) -> Error {
    Error::Protocol(message.into())
}

fn token<'a>(v: &'a Value, key: &str) -> Result<&'a str> {
    v.get(key).and_then(Value::as_str).filter(|s| !s.is_empty()).ok_or_else(|| Error::Protocol(format!("missing JMAP {key}")))
}

fn error_type(error: &Error, expected: &str) -> bool {
    matches!(error, Error::No(message) if message.split_whitespace().next() == Some(expected))
}

fn checked_ids(value: &Value, key: &str) -> Result<Vec<String>> {
    let list = value.get(key).and_then(Value::as_array).ok_or_else(|| protocol("missing JMAP ID list"))?;
    let mut seen = HashSet::new();
    let mut ids = Vec::new();
    for v in list {
        let id = v.as_str().filter(|s| !s.is_empty()).ok_or_else(|| protocol("invalid JMAP ID"))?;
        if !seen.insert(id) {
            return Err(protocol("duplicate ID in JMAP list"));
        }
        ids.push(id.to_owned());
    }
    Ok(ids)
}

fn valid_patch_path(path: &str) -> bool {
    if path.is_empty() || path.starts_with('/') || path.split('/').any(str::is_empty) {
        return false;
    }
    let mut bytes = path.bytes();
    while let Some(b) = bytes.next() {
        if b == b'~' && !matches!(bytes.next(), Some(b'0' | b'1')) {
            return false;
        }
    }
    // ID and UID are immutable in the supported object types; other property
    // and collection-level ACL restrictions remain the server's responsibility.
    !matches!(path.split('/').next(), Some("id" | "uid" | "@type"))
}

fn validate_patch(patch: &Map<String, Value>) -> Result<()> {
    if patch.is_empty() || patch.len() > MAX_CHANGES || patch.keys().any(|key| !valid_patch_path(key)) {
        return Err(Error::Bad("empty or invalid JMAP patch path".into()));
    }
    // A PatchObject may not contain both a path and one of its descendants.
    let keys: HashSet<_> = patch.keys().map(String::as_str).collect();
    for path in patch.keys() {
        if path.match_indices('/').any(|(i, _)| path.get(..i).is_some_and(|parent| keys.contains(parent))) {
            return Err(Error::Bad("overlapping JMAP patch paths".into()));
        }
    }
    Ok(())
}

impl<H: Http> Client<H> {
    fn require_service(&self, kind: ServiceKind, account: &str, write: bool) -> Result<(&'static str, &'static str)> {
        let (cap, name) = kind.names();
        if self.capabilities().server(CORE).is_none() || self.capabilities().account(account, cap).is_none() {
            return Err(Error::No("the requested JMAP service is unavailable for this account".into()));
        }
        if write && self.capabilities().is_read_only(account) != Some(false) {
            return Err(Error::No("JMAP account is read-only or its write permission is unknown".into()));
        }
        Ok((cap, name))
    }

    /// Send a single state-conditional create, update or destroy. No automatic
    /// retry: when a request's outcome is unknown, reconcile it with the server.
    pub async fn mutate_service(&self, kind: ServiceKind, account: &str, state: &str, mutation: ServiceMutation) -> Result<MutationOutcome> {
        let (cap, name) = self.require_service(kind, account, true)?;
        self.mutate_object(cap, name, account, state, mutation).await
    }

    /// Internal transport shared by explicitly authorized standard and vendor object types.
    pub(super) async fn mutate_object(
        &self,
        cap: &str,
        name: &str,
        account: &str,
        state: &str,
        mutation: ServiceMutation,
    ) -> Result<MutationOutcome> {
        if state.is_empty() {
            return Err(Error::Bad("a known JMAP object state is required for writes".into()));
        }
        let max_set = self.capabilities().server(CORE).and_then(|c| c.get("maxObjectsInSet")).and_then(Value::as_u64);
        if max_set == Some(0) {
            return Err(Error::No("server does not permit JMAP set objects".into()));
        }
        let (field, key, value, success, failure) = match mutation {
            ServiceMutation::Create(object) => {
                if object.contains_key("id") || object.is_empty() {
                    return Err(Error::Bad("a JMAP create object must not contain a server ID".into()));
                }
                ("create", "new".to_owned(), Value::Object(object), "created", "notCreated")
            }
            ServiceMutation::Patch { id, patch } => {
                validate_patch(&patch)?;
                ("update", id, Value::Object(patch), "updated", "notUpdated")
            }
            ServiceMutation::Destroy(id) => ("destroy", id, Value::Null, "destroyed", "notDestroyed"),
        };
        if key.is_empty() || key.starts_with('#') {
            return Err(Error::Bad("invalid JMAP mutation ID".into()));
        }
        let mut args = json!({"accountId": account, "ifInState": state});
        args[field] = if field == "destroy" { json!([key]) } else { json!({(&key): value}) };
        if serde_json::to_vec(&args).map_err(|e| Error::Bad(e.to_string()))?.len() > MAX_MUTATION_BYTES {
            return Err(Error::Bad("JMAP mutation exceeds the client size limit".into()));
        }
        let method = format!("{name}/set");
        let response = match self.call(&[CORE, cap], vec![(method.as_str(), args)]).await {
            Err(e) if error_type(&e, "stateMismatch") => return Ok(MutationOutcome::StateMismatch),
            other => other?,
        };
        let result = crate::client::service_result(&response, account)?;
        if result.get("oldState").and_then(Value::as_str) != Some(state) {
            return Err(protocol("JMAP mutation returned the wrong old state"));
        }
        // Check the per-object failure map; an HTTP 200 is not success.
        if let Some(rejected) = result.get(failure).filter(|v| !v.is_null()) {
            let map = rejected.as_object().ok_or_else(|| protocol("invalid JMAP mutation failure map"))?;
            if !map.is_empty() {
                if map.len() != 1 || !map.contains_key(&key) {
                    return Err(protocol("JMAP mutation returned an unexpected failure ID"));
                }
                set_error(Some(result), failure)?;
            }
        }
        let new_state = token(result, "newState")?.to_owned();
        let id = match field {
            "destroy" => {
                let ids = checked_ids(result, success)?;
                if ids.len() != 1 || ids.first() != Some(&key) {
                    return Err(protocol("JMAP destroy was not confirmed"));
                }
                key
            }
            _ => {
                let map = result.get(success).and_then(Value::as_object).ok_or_else(|| protocol("JMAP mutation was not confirmed"))?;
                if map.len() != 1 {
                    return Err(protocol("unexpected JMAP mutation result size"));
                }
                let object = map.get(&key).ok_or_else(|| protocol("JMAP mutation returned an unexpected ID"))?;
                if field == "create" {
                    token(object, "id")?.to_owned()
                } else {
                    if !object.is_null() && !object.is_object() {
                        return Err(protocol("invalid JMAP update result"));
                    }
                    key
                }
            }
        };
        Ok(MutationOutcome::Applied { new_state, id })
    }

    /// Ask for one bounded change page. The caller follows has_more until the
    /// last page, then reconciles targeted reads before advancing its cache state.
    pub async fn service_changes(&self, kind: ServiceKind, account: &str, since: &str, limit: usize) -> Result<ChangeOutcome> {
        let (cap, name) = self.require_service(kind, account, false)?;
        if since.is_empty() || !(1..=MAX_CHANGES).contains(&limit) {
            return Err(Error::Bad("invalid JMAP changes state or limit".into()));
        }
        let method = format!("{name}/changes");
        let response =
            match self.call(&[CORE, cap], vec![(method.as_str(), json!({"accountId": account, "sinceState": since, "maxChanges": limit}))]).await {
                Err(e) if error_type(&e, "cannotCalculateChanges") => return Ok(ChangeOutcome::ResetRequired),
                other => other?,
            };
        let result = crate::client::service_result(&response, account)?;
        if token(result, "oldState")? != since {
            return Err(protocol("JMAP changes returned the wrong old state"));
        }
        let new_state = token(result, "newState")?.to_owned();
        let has_more = result.get("hasMoreChanges").and_then(Value::as_bool).ok_or_else(|| protocol("missing JMAP hasMoreChanges"))?;
        let mut created = checked_ids(result, "created")?;
        let mut updated = checked_ids(result, "updated")?;
        let destroyed = checked_ids(result, "destroyed")?;
        if created.len().saturating_add(updated.len()).saturating_add(destroyed.len()) > limit
            || (new_state == since && (has_more || !created.is_empty() || !updated.is_empty() || !destroyed.is_empty()))
        {
            return Err(protocol("invalid JMAP changes limit or state progression"));
        }
        let gone: HashSet<_> = destroyed.iter().map(String::as_str).collect();
        created.retain(|id| !gone.contains(id.as_str()));
        let new: HashSet<_> = created.iter().map(String::as_str).collect();
        updated.retain(|id| !gone.contains(id.as_str()) && !new.contains(id.as_str()));
        Ok(ChangeOutcome::Page(ChangePage { old_state: since.to_owned(), new_state, has_more, created, updated, destroyed }))
    }

    /// Fetch at most the negotiated /get object limit. An empty list deliberately
    /// requests the current state without fetching any objects.
    pub async fn service_get(&self, kind: ServiceKind, account: &str, ids: &[String]) -> Result<ServiceRead> {
        let (cap, name) = self.require_service(kind, account, false)?;
        let mut pending = HashSet::new();
        if ids.len() > self.max_get || ids.iter().any(|id| id.is_empty() || !pending.insert(id.as_str())) {
            return Err(Error::Bad("invalid or oversized JMAP get ID list".into()));
        }
        let method = format!("{name}/get");
        let response = self.call(&[CORE, cap], vec![(method.as_str(), json!({"accountId": account, "ids": ids}))]).await?;
        let result = crate::client::service_result(&response, account)?;
        let state = token(result, "state")?.to_owned();
        let not_found = checked_ids(result, "notFound")?;
        let objects = result.get("list").and_then(Value::as_array).ok_or_else(|| protocol("missing JMAP object list"))?;
        for object in objects {
            if !pending.remove(token(object, "id")?) {
                return Err(protocol("unexpected or duplicate JMAP get object"));
            }
        }
        for id in &not_found {
            if !pending.remove(id.as_str()) {
                return Err(protocol("unexpected JMAP notFound ID"));
            }
        }
        if !pending.is_empty() {
            return Err(protocol("incomplete targeted JMAP get"));
        }
        Ok(ServiceRead { state, objects: objects.clone(), not_found })
    }
}

/// Read the initial object state or update a previously validated raw cache. The
/// cache is bound to the configured endpoint, login, authenticated principal and
/// service account. A failed operation never mutates the caller's saved snapshot.
impl<H: Http> Client<H> {
    pub async fn refresh_pim_objects(
        &self,
        kind: ServiceKind,
        endpoint: &str,
        login: &str,
        account: &str,
        previous: Option<&mailcraft_model::pim::JmapRawService>,
    ) -> Result<mailcraft_model::pim::JmapRawService> {
        use mailcraft_model::pim::JmapRawService;
        if !matches!(kind, ServiceKind::Event | ServiceKind::Contact) {
            return Err(Error::Bad("unsupported raw PIM cache type".into()));
        }
        self.require_service(kind, account, false)?;
        if let Some(old) = previous.filter(|old| old.matches(endpoint, login, self.username(), account))
            && let Some(next) = self.refresh_pim_delta(kind, account, old).await?
        {
            return Ok(next);
        }
        // If the server cannot calculate changes, build a fresh snapshot rather than
        // applying any of the partial changes already received.
        let before = self.service_get(kind, account, &[]).await?.state;
        let snapshot = match kind {
            ServiceKind::Event => self.calendar_events(account).await?,
            ServiceKind::Contact => self.contact_cards(account).await?,
            _ => return Err(Error::Bad("unsupported raw PIM cache type".into())),
        };
        let after = self.service_get(kind, account, &[]).await?.state;
        if before != after || snapshot.state.as_ref().is_some_and(|s| s != &after) {
            return Err(Error::Closed("JMAP objects changed during full sync; retry later".into()));
        }
        let mut objects = BTreeMap::new();
        for object in snapshot.objects {
            let id = token(&object, "id")?.to_owned();
            if objects.insert(id, object).is_some() {
                return Err(protocol("duplicate JMAP cache ID"));
            }
        }
        validate_raw_objects(&objects)?;
        Ok(JmapRawService {
            endpoint: endpoint.to_owned(),
            login: login.to_owned(),
            principal: self.username().to_owned(),
            account: account.to_owned(),
            state: after,
            objects,
            writable_ids: Default::default(),
        })
    }

    async fn refresh_pim_delta(
        &self,
        kind: ServiceKind,
        account: &str,
        old: &mailcraft_model::pim::JmapRawService,
    ) -> Result<Option<mailcraft_model::pim::JmapRawService>> {
        const MAX_PAGES: usize = 64;
        const MAX_IDS: usize = 10_000;
        validate_raw_objects(&old.objects)?;
        let mut state = old.state.clone();
        let mut visited = HashSet::from([state.clone()]);
        // Last reported action for each ID across all pages: true = fetch, false = remove.
        let mut actions = BTreeMap::new();
        let mut complete = false;
        for _ in 0..MAX_PAGES {
            let page = match self.service_changes(kind, account, &state, 500).await? {
                ChangeOutcome::ResetRequired => return Ok(None),
                ChangeOutcome::Page(page) => page,
            };
            for id in page.created.into_iter().chain(page.updated) {
                actions.insert(id, true);
            }
            for id in page.destroyed {
                actions.insert(id, false);
            }
            if actions.len() > MAX_IDS {
                return Ok(None);
            }
            if page.new_state != state && !visited.insert(page.new_state.clone()) {
                return Err(protocol("JMAP change states looped"));
            }
            state = page.new_state;
            if !page.has_more {
                complete = true;
                break;
            }
        }
        if !complete {
            return Ok(None);
        }
        let ids: Vec<_> = actions.iter().filter(|(_, fetch)| **fetch).map(|(id, _)| id.clone()).collect();
        let mut next = old.clone();
        for (id, fetch) in actions {
            if !fetch {
                next.objects.remove(&id);
            }
        }
        // Every /get must describe the final /changes state. If changes occurred
        // in between, retry from the old cache later; do not infer missing objects
        // are deleted or commit a partial new state.
        for chunk in ids.chunks(self.max_get.min(100)) {
            let read = self.service_get(kind, account, chunk).await?;
            if read.state != state || !read.not_found.is_empty() {
                return Err(Error::Closed("JMAP objects changed during incremental sync; retry later".into()));
            }
            for object in read.objects {
                let id = token(&object, "id")?.to_owned();
                next.objects.insert(id, object);
            }
        }
        let current = self.service_get(kind, account, &[]).await?;
        if current.state != state {
            return Err(Error::Closed("JMAP state changed before cache commit; retry later".into()));
        }
        validate_raw_objects(&next.objects)?;
        next.state = state;
        Ok(Some(next))
    }
}

fn validate_raw_objects(objects: &BTreeMap<String, Value>) -> Result<()> {
    if objects.len() > 10_000 {
        return Err(protocol("JMAP raw cache exceeds its object limit"));
    }
    let mut bytes = 0usize;
    for (id, object) in objects {
        if token(object, "id")? != id {
            return Err(protocol("JMAP raw cache ID mismatch"));
        }
        bytes = bytes.saturating_add(serde_json::to_vec(object).map_err(|e| Error::Protocol(e.to_string()))?.len());
        if bytes > MAX_JSON {
            return Err(protocol("JMAP raw cache exceeds its byte limit"));
        }
    }
    Ok(())
}

impl<H: Http> Client<H> {
    /// Deliver an explicitly queued text edit. The latest object is checked before
    /// writing, so even after losing a response the same intent is safe to reconcile.
    /// A concurrent state change leaves the intent pending for the next sync.
    pub async fn deliver_pim_edit(
        &self,
        endpoint: &str,
        login: &str,
        edit: &mailcraft_model::pim::JmapEdit,
    ) -> Result<Option<mailcraft_model::pim::JmapEditAck>> {
        use mailcraft_model::pim::{JmapEditAck, JmapEditPlan, JmapEditStatus};
        if edit.status != JmapEditStatus::Pending {
            return Ok(None);
        }
        let ack = |status| Some(JmapEditAck { edit: edit.clone(), status });
        let kind = if edit.field.calendar() { ServiceKind::Event } else { ServiceKind::Contact };
        let (capability, _) = kind.names();
        if edit.endpoint != endpoint
            || edit.login != login
            || edit.principal != self.username()
            || self.capabilities().primary(capability) != Some(edit.account.as_str())
        {
            return Ok(ack(Some(JmapEditStatus::ScopeChanged)));
        }
        if self.require_service(kind, &edit.account, true).is_err() {
            return Ok(ack(Some(JmapEditStatus::Refused)));
        }
        let read = self.service_get(kind, &edit.account, std::slice::from_ref(&edit.id)).await?;
        if !read.not_found.is_empty() {
            return Ok(ack(Some(JmapEditStatus::Conflict)));
        }
        let Some(current) = read.objects.first() else {
            return Err(protocol("missing JMAP object before write"));
        };
        match edit.plan(current) {
            JmapEditPlan::AlreadyApplied => Ok(ack(None)),
            JmapEditPlan::Conflict => Ok(ack(Some(JmapEditStatus::Conflict))),
            JmapEditPlan::Patch(patch) => {
                let collections =
                    if edit.field.calendar() { self.calendars(&edit.account).await? } else { self.address_books(&edit.account).await? };
                if !mailcraft_model::pim::jmap_text_write_allowed(edit.field.calendar(), current, &collections) {
                    return Ok(ack(Some(JmapEditStatus::Refused)));
                }
                match self.mutate_service(kind, &edit.account, &read.state, ServiceMutation::Patch { id: edit.id.clone(), patch }).await {
                    Ok(MutationOutcome::Applied { .. }) => Ok(ack(None)),
                    Ok(MutationOutcome::StateMismatch) => Ok(None),
                    Err(Error::No(_) | Error::Bad(_)) => Ok(ack(Some(JmapEditStatus::Refused))),
                    // No acknowledgement on an ambiguous/network failure: the next read
                    // reconciles the desired value before any retry.
                    Err(e) => Err(e),
                }
            }
        }
    }
}

//! JMAP Sieve script listing, blob transfer, validation and inactive creation (RFC 9661).

use mailcraft_model::organize::{ServerRules, SieveScriptSummary};

use super::*;

const SIEVE: &str = "urn:ietf:params:jmap:sieve";
/// Bound scripts independently of the much larger mail blob limit.
const MAX_SIEVE: usize = 1 << 20;

// RFC 8620 §1.2: IDs are opaque ASCII strings, at most 255 octets. Restrict template
// substitutions to that alphabet (in particular, no path traversal components).
fn sieve_id(id: &str) -> Result<()> {
    if id.is_empty() || id.len() > 255 || !id.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_')) {
        return Err(Error::Bad("invalid JMAP Sieve ID".into()));
    }
    Ok(())
}

// Current Stalwart reserves managed; earlier versions reserve vacation. Protect both
// regardless of server branding, and do not infer ownership of unnamed scripts.
fn protected_name(name: &str) -> bool {
    name.eq_ignore_ascii_case("managed") || name.eq_ignore_ascii_case("vacation")
}

fn empty_set_result(key: &str, value: &Value) -> bool {
    if key == "destroyed" { value.as_array().is_some_and(Vec::is_empty) } else { value.as_object().is_some_and(Map::is_empty) }
}

fn valid_name(name: &str, limits: &Map<String, Value>) -> bool {
    let max = limits.get("maxSizeScriptName").and_then(Value::as_u64).unwrap_or(512).min(4096);
    !name.is_empty() && name.len() as u64 <= max && !name.chars().any(|c| c.is_control() || matches!(c, '\u{2028}' | '\u{2029}'))
}

/// The contents and metadata of a script at a reviewed collection state. Keep in memory only.
/// Do not derive Debug: script text can contain private addresses and filter criteria.
pub struct SieveSource {
    pub state: String,
    pub script: SieveScript,
    pub source: String,
}

impl<H: Http> Client<H> {
    /// Read the primary Sieve account for the shared native/browser rules UI.
    /// No service is distinct from an empty listing, and mail is never a fallback.
    pub async fn primary_sieve_rules(&self) -> Result<Option<ServerRules>> {
        let Some(account) = self.capabilities.primary(SIEVE) else { return Ok(None) };
        let listing = self.sieve_listing(account).await?;
        let scripts = listing.scripts.into_iter().map(|s| SieveScriptSummary { id: s.id, name: s.name, is_active: s.is_active }).collect();
        Ok(Some(ServerRules { sieve_scripts: Some(scripts), ..Default::default() }))
    }

    /// Read a script from the negotiated primary Sieve account, never the mail fallback.
    pub async fn primary_sieve_source(&self, id: &str) -> Result<SieveSource> {
        let account = self.capabilities.primary(SIEVE).ok_or_else(|| Error::No("this JMAP account does not offer Sieve".into()))?;
        self.read_sieve_source(account, id).await
    }

    /// Read a selected script by object ID, not an arbitrary blob ID. Refuse to present
    /// the result as current if the collection state or the selected metadata changed
    /// during the download. This is a checked read, not a transactional server snapshot.
    pub async fn read_sieve_source(&self, account: &str, id: &str) -> Result<SieveSource> {
        sieve_id(id)?;
        let listing = self.sieve_listing(account).await?;
        let script = listing.scripts.into_iter().find(|s| s.id == id).ok_or_else(|| Error::No("JMAP Sieve script not found".into()))?;
        let source = self.download_sieve(account, &script.blob_id).await?;
        let after = self.sieve_listing(account).await?;
        if after.state != listing.state || !after.scripts.contains(&script) {
            return Err(Error::No("JMAP Sieve scripts changed during reading; read again".into()));
        }
        Ok(SieveSource { state: listing.state, script, source })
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
        if state.is_empty() || state.len() > 4096 || !valid_name(name, limits) {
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
        if protected_name(name) {
            return Err(Error::Bad("reserved JMAP Sieve script name".into()));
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

    /// Change one explicitly reviewed inactive script, without activation or retries.
    /// The caller must select a personal script; names are not a general ownership proof.
    /// If another script is active, only permit edits when the server explicitly does not
    /// offer include: otherwise the inactive script might be used by the active one.
    pub async fn edit_sieve(&self, account: &str, state: &str, expected: &SieveScript, edit: SieveEdit) -> Result<MutationOutcome> {
        let limits = self.require_sieve(account, true)?;
        sieve_id(&expected.id)?;
        sieve_id(&expected.blob_id)?;
        if state.is_empty() || state.len() > 4096 {
            return Err(Error::Bad("a reviewed JMAP Sieve state is required".into()));
        }
        if expected.is_active || expected.name.as_deref().is_none_or(protected_name) {
            return Err(Error::No("active, unnamed or reserved Sieve script cannot be edited".into()));
        }
        if self.capabilities.server(CORE).and_then(|c| c.get("maxObjectsInSet")).and_then(Value::as_u64) == Some(0) {
            return Err(Error::No("server does not permit JMAP set objects".into()));
        }
        match &edit {
            SieveEdit::Rename(name) if !valid_name(name, limits) || protected_name(name) => {
                return Err(Error::Bad("invalid or reserved JMAP Sieve script name".into()));
            }
            SieveEdit::ReplaceBlob(blob) => sieve_id(blob)?,
            _ => {}
        }
        let listing = self.sieve_listing(account).await?;
        if listing.state != state || !listing.scripts.contains(expected) {
            return Ok(MutationOutcome::StateMismatch);
        }
        let no_include = limits
            .get("sieveExtensions")
            .and_then(Value::as_array)
            .is_some_and(|ext| ext.iter().all(|v| v.as_str().is_some_and(|s| !s.eq_ignore_ascii_case("include"))));
        if !no_include && listing.scripts.iter().any(|script| script.is_active) {
            return Err(Error::No("an active Sieve script may include this script; edit refused".into()));
        }
        let id = &expected.id;
        let (change, success, failure) = match edit {
            SieveEdit::Rename(name) => {
                if listing.scripts.iter().any(|script| script.id != *id && script.name.as_deref() == Some(name.as_str())) {
                    return Err(Error::No("alreadyExists: a script with this name exists".into()));
                }
                (json!({"update": {(id): {"name": name}}}), "updated", "notUpdated")
            }
            SieveEdit::ReplaceBlob(blob) => (json!({"update": {(id): {"blobId": blob}}}), "updated", "notUpdated"),
            SieveEdit::Destroy => (json!({"destroy": [id]}), "destroyed", "notDestroyed"),
        };
        let mut args = change;
        args["accountId"] = json!(account);
        args["ifInState"] = json!(state);
        let response = match self.call(&[CORE, SIEVE], vec![("SieveScript/set", args)]).await {
            Err(Error::No(message)) if message.split_whitespace().next() == Some("stateMismatch") => return Ok(MutationOutcome::StateMismatch),
            other => other?,
        };
        let result = service_result(&response, account)?;
        if result.get("oldState").and_then(Value::as_str) != Some(state) {
            return Err(Error::Protocol("JMAP Sieve edit returned the wrong old state".into()));
        }
        if let Some(rejected) = result.get(failure).filter(|v| !v.is_null()) {
            let map = rejected.as_object().ok_or_else(|| Error::Protocol("invalid JMAP Sieve failure map".into()))?;
            if !map.is_empty() {
                if map.len() != 1 || !map.contains_key(id) {
                    return Err(Error::Protocol("unexpected JMAP Sieve failure ID".into()));
                }
                set_error(Some(result), failure)?;
            }
        }
        for key in ["created", "updated", "destroyed", "notCreated", "notUpdated", "notDestroyed"] {
            if key != success && key != failure && result.get(key).is_some_and(|v| !v.is_null() && !empty_set_result(key, v)) {
                return Err(Error::Protocol("unexpected changes during JMAP Sieve edit".into()));
            }
        }
        let confirmed = if success == "destroyed" {
            result.get(success).and_then(Value::as_array).is_some_and(|ids| ids.len() == 1 && ids[0].as_str() == Some(id.as_str()))
        } else {
            result.get(success).and_then(Value::as_object).is_some_and(|map| {
                map.len() == 1
                    && map.get(id).is_some_and(|v| v.is_null() || (v.is_object() && v.get("isActive").is_none_or(|a| a.as_bool() == Some(false))))
            })
        };
        let new_state = str_at(result, "newState")?;
        if !confirmed || new_state.is_empty() || (success == "destroyed" && new_state == state) {
            return Err(Error::Protocol("JMAP Sieve edit not confirmed".into()));
        }
        Ok(MutationOutcome::Applied { new_state: new_state.into(), id: id.clone() })
    }

    /// Explicitly activate or deactivate a reviewed personal script (RFC 9661 §2.4).
    /// Activation must not replace another active script. Deactivation must not affect
    /// any script other than the reviewed one. Never retry an ambiguous write.
    pub async fn set_sieve_active(&self, account: &str, state: &str, expected: &SieveScript, active: bool) -> Result<MutationOutcome> {
        self.require_sieve(account, true)?;
        sieve_id(&expected.id)?;
        sieve_id(&expected.blob_id)?;
        if state.is_empty() || state.len() > 4096 {
            return Err(Error::Bad("a reviewed JMAP Sieve state is required".into()));
        }
        if expected.name.as_deref().is_none_or(protected_name) {
            return Err(Error::No("unnamed or reserved Sieve script cannot change activation".into()));
        }
        let listing = self.sieve_listing(account).await?;
        if listing.state != state || !listing.scripts.contains(expected) {
            return Ok(MutationOutcome::StateMismatch);
        }
        let id = &expected.id;
        // A no-op is successful only after confirming the reviewed state and metadata.
        if expected.is_active == active {
            return Ok(MutationOutcome::Applied { new_state: listing.state, id: id.clone() });
        }
        if active && listing.scripts.iter().any(|script| script.is_active) {
            return Err(Error::No("another Sieve script is active; automatic replacement refused".into()));
        }
        let args = if active {
            json!({"accountId": account, "ifInState": state, "onSuccessActivateScript": id})
        } else {
            json!({"accountId": account, "ifInState": state, "onSuccessDeactivateScript": true})
        };
        let response = match self.call(&[CORE, SIEVE], vec![("SieveScript/set", args)]).await {
            Err(Error::No(message)) if message.split_whitespace().next() == Some("stateMismatch") => return Ok(MutationOutcome::StateMismatch),
            other => other?,
        };
        let result = service_result(&response, account)?;
        if result.get("oldState").and_then(Value::as_str) != Some(state) {
            return Err(Error::Protocol("JMAP Sieve activation returned the wrong old state".into()));
        }
        // No create, update or destroy was requested. Only the target's active flag
        // may be reported changed. In particular, a null update is not confirmation.
        for key in ["created", "destroyed", "notCreated", "notUpdated", "notDestroyed"] {
            if result.get(key).is_some_and(|v| !v.is_null() && !empty_set_result(key, v)) {
                return Err(Error::Protocol("unexpected changes during JMAP Sieve activation".into()));
            }
        }
        let confirmed = result.get("updated").and_then(Value::as_object).is_some_and(|map| {
            map.len() == 1
                && map
                    .get(id)
                    .and_then(Value::as_object)
                    .is_some_and(|change| change.len() == 1 && change.get("isActive").and_then(Value::as_bool) == Some(active))
        });
        let new_state = str_at(result, "newState")?;
        if !confirmed || new_state.is_empty() || new_state == state {
            return Err(Error::Protocol("JMAP Sieve activation not confirmed".into()));
        }
        Ok(MutationOutcome::Applied { new_state: new_state.into(), id: id.clone() })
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
}

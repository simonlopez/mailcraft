//! Stalwart user-filter collections. Vendor extensions, not generic Sieve scripts.

use super::*;

pub const CAPABILITY: &str = "urn:stalwart:jmap";
const SIEVE: &str = "urn:ietf:params:jmap:sieve";
const RULE_FIELDS: &[&str] = &["name", "isEnabled", "position", "conditions", "actions"];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FilterKind {
    Rule,
    BlockedSender,
    SafeSender,
}

impl FilterKind {
    fn name(self) -> &'static str {
        match self {
            Self::Rule => "x:MailRule",
            Self::BlockedSender => "x:BlockedSender",
            Self::SafeSender => "x:SafeSender",
        }
    }

    fn max_objects(self) -> usize {
        match self {
            Self::Rule => 10_000,
            Self::BlockedSender | Self::SafeSender => 1024,
        }
    }
}

/// A reviewed collection, retaining unknown server fields.
#[derive(Clone, PartialEq, Eq)]
pub struct FilterListing {
    pub account: String,
    pub kind: FilterKind,
    pub state: String,
    pub objects: BTreeMap<String, Value>,
}

fn valid_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 255 && id.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

fn valid_sender(address: &str) -> bool {
    if address.is_empty() || address.len() > 255 || address.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return false;
    }
    if let Some(domain) = address.strip_prefix('@') {
        return domain.len() <= 253
            && domain.contains('.')
            && domain.split('.').all(|label| {
                !label.is_empty()
                    && label.len() <= 63
                    && !label.starts_with('-')
                    && !label.ends_with('-')
                    && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            });
    }
    mailcraft_model::addr::is_valid_email(address)
}

fn valid_field(field: &str, value: &Value) -> bool {
    match field {
        "name" => value.as_str().is_some_and(|s| !s.trim().is_empty() && s.len() <= 255 && !s.chars().any(char::is_control)),
        "isEnabled" => value.is_boolean(),
        "position" => value.as_u64().is_some(),
        "conditions" | "actions" => value.is_object(),
        _ => false,
    }
}

fn valid_object(kind: FilterKind, object: &Map<String, Value>) -> bool {
    match kind {
        FilterKind::Rule => RULE_FIELDS.iter().all(|field| object.get(*field).is_some_and(|v| valid_field(field, v))),
        FilterKind::BlockedSender | FilterKind::SafeSender => object.get("address").and_then(Value::as_str).is_some_and(valid_sender),
    }
}

impl<H: Http> Client<H> {
    fn require_stalwart_filters(&self, account: &str, write: bool) -> Result<()> {
        if !valid_id(account) {
            return Err(Error::Bad("invalid Stalwart account ID".into()));
        }
        let caps = self.capabilities();
        if caps.server(CORE).is_none() || caps.account(account, CAPABILITY).is_none() {
            return Err(Error::No("Stalwart filters are not advertised for this account".into()));
        }
        if write && caps.is_read_only(account) != Some(false) {
            return Err(Error::No("Stalwart filter account is not known to be writable".into()));
        }
        Ok(())
    }

    /// Read an explicitly advertised collection. Return a method denial rather than an empty list.
    pub async fn stalwart_filters(&self, account: &str, kind: FilterKind) -> Result<FilterListing> {
        self.require_stalwart_filters(account, false)?;
        let method = format!("{}/get", kind.name());
        let reply = self.call(&[CORE, CAPABILITY], vec![(method.as_str(), json!({"accountId": account, "ids": null}))]).await?;
        let result = crate::client::service_result(&reply, account)?;
        let state = result.get("state").and_then(Value::as_str).filter(|s| !s.is_empty() && s.len() <= 4096);
        let state = state.ok_or_else(|| Error::Protocol("invalid Stalwart filter state".into()))?;
        let list = result.get("list").and_then(Value::as_array).ok_or_else(|| Error::Protocol("missing Stalwart filter list".into()))?;
        if list.len() > kind.max_objects() || !result.get("notFound").and_then(Value::as_array).is_some_and(Vec::is_empty) {
            return Err(Error::Protocol("incomplete or oversized Stalwart filter list".into()));
        }
        let mut objects = BTreeMap::new();
        for object in list {
            let fields = object.as_object().ok_or_else(|| Error::Protocol("invalid Stalwart filter object".into()))?;
            let id = fields.get("id").and_then(Value::as_str).filter(|s| valid_id(s));
            let id = id.ok_or_else(|| Error::Protocol("invalid Stalwart filter ID".into()))?;
            if !valid_object(kind, fields) || objects.insert(id.to_owned(), object.clone()).is_some() {
                return Err(Error::Protocol("invalid or duplicate Stalwart filter object".into()));
            }
        }
        Ok(FilterListing { account: account.into(), kind, state: state.into(), objects })
    }

    /// Write only the reviewed collection. Stalwart may activate its generated managed script.
    /// This preflight cannot make that vendor side effect atomic with the state of Sieve scripts.
    /// Never retry an uncertain write; refresh the collection and Sieve metadata afterwards.
    pub async fn change_stalwart_filter(
        &self,
        reviewed: &FilterListing,
        change: ServiceMutation,
        allow_managed_activation: bool,
    ) -> Result<MutationOutcome> {
        let account = &reviewed.account;
        let kind = reviewed.kind;
        self.require_stalwart_filters(account, true)?;
        if !allow_managed_activation {
            return Err(Error::Bad("explicit consent to managed-script activation is required".into()));
        }
        if reviewed.state.is_empty() || reviewed.state.len() > 4096 || reviewed.objects.len() > kind.max_objects() {
            return Err(Error::Bad("invalid reviewed Stalwart filter collection".into()));
        }
        match &change {
            ServiceMutation::Create(object) => {
                let allowed = |key: &String| match kind {
                    FilterKind::Rule => RULE_FIELDS.contains(&key.as_str()),
                    FilterKind::BlockedSender | FilterKind::SafeSender => key == "address",
                };
                if !object.keys().all(allowed) || !valid_object(kind, object) || reviewed.objects.len() >= kind.max_objects() {
                    return Err(Error::Bad("invalid Stalwart filter creation".into()));
                }
            }
            ServiceMutation::Patch { id, patch } => {
                if kind != FilterKind::Rule || !valid_id(id) || !reviewed.objects.contains_key(id) || patch.is_empty() {
                    return Err(Error::Bad("invalid Stalwart rule patch".into()));
                }
                for (path, value) in patch {
                    let allowed = match path.split_once('/') {
                        Some((root, _)) => matches!(root, "conditions" | "actions"),
                        None => valid_field(path, value),
                    };
                    if !allowed {
                        return Err(Error::Bad("unrecognized or immutable Stalwart rule field".into()));
                    }
                }
            }
            ServiceMutation::Destroy(id) => {
                if !valid_id(id) || !reviewed.objects.contains_key(id) {
                    return Err(Error::Bad("Stalwart filter was not in the reviewed collection".into()));
                }
            }
        }
        if self.capabilities().account(account, SIEVE).is_none() {
            return Err(Error::No("cannot check Stalwart's active Sieve script".into()));
        }
        if self.stalwart_filters(account, kind).await? != *reviewed {
            return Ok(MutationOutcome::StateMismatch);
        }
        let scripts = self.sieve_listing(account).await?;
        if scripts.scripts.iter().any(|s| s.is_active && s.name.as_deref() != Some("managed")) {
            return Err(Error::No("a personal Sieve script is active; Stalwart filter change refused".into()));
        }
        self.mutate_object(CAPABILITY, kind.name(), account, &reviewed.state, change).await
    }
}

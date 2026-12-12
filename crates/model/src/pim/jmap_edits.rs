//! Durable, narrowly scoped JMAP edits. The initial write path deliberately only
//! supports plain text fields; it must never replace a JSCalendar/JSContact object
//! with a lossy iCalendar/vCard projection. No credentials are stored here.

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use super::{JmapRawService, Pim};

/// Conservative write permission: all actual collection memberships must have
/// explicit full-object write rights. Missing/duplicate metadata is not permission.
/// Calendar mayWriteOwn is deliberately not enough until owner mapping is supported.
pub fn jmap_text_write_allowed(calendar: bool, object: &Value, collections: &[Value]) -> bool {
    let membership = if calendar { "calendarIds" } else { "addressBookIds" };
    let permission = if calendar { "mayWriteAll" } else { "mayWrite" };
    let Some(ids) = object.get(membership).and_then(Value::as_object) else { return false };
    if ids.is_empty() || ids.values().any(|v| v.as_bool() != Some(true)) {
        return false;
    }
    ids.keys().all(|id| {
        let mut found = collections.iter().filter(|c| c.get("id").and_then(Value::as_str) == Some(id.as_str()));
        let allowed = found.next().and_then(|c| c.get("myRights")).and_then(|r| r.get(permission)).and_then(Value::as_bool) == Some(true);
        allowed && found.next().is_none()
    })
}

pub const MAX_JMAP_EDITS: usize = 100;
const MAX_TEXT: usize = 64 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum JmapEditField {
    EventTitle,
    EventDescription,
    ContactName,
}

impl JmapEditField {
    pub fn calendar(self) -> bool {
        matches!(self, Self::EventTitle | Self::EventDescription)
    }

    pub fn path(self) -> &'static str {
        match self {
            Self::EventTitle => "title",
            Self::EventDescription => "description",
            Self::ContactName => "name/full",
        }
    }

    /// Check the *current* raw object's shape, not just its old projection.
    /// Scheduling changes and complex recurrence are not safe in this initial
    /// write path, even if the user's edit only changes a title.
    pub fn current(self, object: &Value) -> Result<Option<Value>, &'static str> {
        let nonempty = |key: &str| {
            object.get(key).is_some_and(|v| match v {
                Value::Null => false,
                Value::Object(o) => !o.is_empty(),
                Value::Array(a) => !a.is_empty(),
                _ => true,
            })
        };
        if self.calendar() {
            if object.get("@type").is_some_and(|v| v.as_str() != Some("Event"))
                || ["participants", "replyTo", "organizer", "recurrenceRules", "recurrenceOverrides", "excludedRecurrenceRules", "recurrenceId"]
                    .iter()
                    .any(|&key| nonempty(key))
            {
                return Err("meeting or recurring event editing is not yet supported by JMAP");
            }
            if self == Self::EventDescription && object.get("descriptionContentType").is_some_and(|v| v.as_str() != Some("text/plain")) {
                return Err("only plain-text JMAP descriptions can be edited");
            }
        } else if object.get("@type").is_some_and(|v| v.as_str() != Some("Card"))
            || object.get("kind").and_then(Value::as_str) == Some("group")
            || nonempty("members")
        {
            return Err("JMAP contact group editing is not yet supported");
        }
        let value = match self {
            Self::ContactName => {
                let name = object.get("name").and_then(Value::as_object).ok_or("contact has no structured name to edit")?;
                name.get("full")
            }
            _ => object.get(self.path()),
        };
        if value.is_some_and(|v| !v.is_string()) {
            return Err("unsupported JMAP text field");
        }
        Ok(value.cloned())
    }

    fn validate(self, value: &str) -> Result<(), &'static str> {
        if value.len() > MAX_TEXT || value.contains('\0') || (self != Self::EventDescription && value.trim().is_empty()) {
            return Err("invalid or oversized JMAP text edit");
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum JmapEditStatus {
    Pending,
    Conflict,
    Refused,
    ScopeChanged,
}

/// A queued intent, bound to the identity of the original remote object.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct JmapEdit {
    pub endpoint: String,
    pub login: String,
    pub principal: String,
    pub account: String,
    pub id: String,
    pub uid: String,
    pub field: JmapEditField,
    pub original: Option<Value>,
    pub desired: String,
    pub status: JmapEditStatus,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum JmapEditPlan {
    AlreadyApplied,
    Conflict,
    Patch(Map<String, Value>),
}

impl JmapEdit {
    pub fn from_raw(raw: &JmapRawService, id: &str, field: JmapEditField, desired: String) -> Result<Self, &'static str> {
        field.validate(&desired)?;
        if raw.state.is_empty() || id.is_empty() {
            return Err("JMAP object state or ID is missing");
        }
        let object = raw.objects.get(id).ok_or("JMAP object is not in the local raw cache")?;
        if object.get("id").and_then(Value::as_str) != Some(id) {
            return Err("JMAP cache ID mismatch");
        }
        let uid = object.get("uid").and_then(Value::as_str).filter(|v| !v.is_empty()).ok_or("JMAP object UID is missing")?;
        let original = field.current(object)?;
        Ok(Self {
            endpoint: raw.endpoint.clone(),
            login: raw.login.clone(),
            principal: raw.principal.clone(),
            account: raw.account.clone(),
            id: id.into(),
            uid: uid.into(),
            field,
            original,
            desired,
            status: JmapEditStatus::Pending,
        })
    }

    /// Reconcile after reconnect or a lost response. If the desired value is
    /// already on the server, no further write is necessary. A divergent edit
    /// is a conflict, not an instruction to overwrite another client's work.
    pub fn plan(&self, current: &Value) -> JmapEditPlan {
        if self.status != JmapEditStatus::Pending
            || self.field.validate(&self.desired).is_err()
            || current.get("id").and_then(Value::as_str) != Some(self.id.as_str())
            || current.get("uid").and_then(Value::as_str) != Some(self.uid.as_str())
        {
            return JmapEditPlan::Conflict;
        }
        let Ok(value) = self.field.current(current) else { return JmapEditPlan::Conflict };
        let desired = Value::String(self.desired.clone());
        if value.as_ref() == Some(&desired) {
            return JmapEditPlan::AlreadyApplied;
        }
        if value != self.original {
            return JmapEditPlan::Conflict;
        }
        JmapEditPlan::Patch(Map::from_iter([(self.field.path().to_owned(), desired)]))
    }
}

/// A worker's acknowledgment includes the full intent. An old reply must not
/// remove a different edit that was queued while the worker was running.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct JmapEditAck {
    pub edit: JmapEdit,
    /// None means applied or already present; Some is a retained blocked edit.
    pub status: Option<JmapEditStatus>,
}

impl Pim {
    /// Find a single eligible raw object for the displayed UID and the requested field.
    /// The caller must additionally identify the actual displayed JMAP collection.
    pub fn jmap_text_target(&self, uid: &str, field: JmapEditField) -> Option<(&str, String)> {
        let raw = if field.calendar() && self.jmap_calendar_preview_allowed() {
            self.jmap_raw.calendars.as_ref()
        } else if !field.calendar() && self.jmap_contact_preview_allowed() {
            self.jmap_raw.contacts.as_ref()
        } else {
            None
        }?;
        let mut matching = raw.objects.iter().filter(|(_, object)| object.get("uid").and_then(Value::as_str) == Some(uid));
        let (id, object) = matching.next()?;
        if matching.next().is_some() || !raw.writable_ids.contains(id) {
            return None;
        }
        let original = field.current(object).ok()?.and_then(|v| v.as_str().map(str::to_owned)).unwrap_or_default();
        Some((id.as_str(), original))
    }

    pub fn queue_jmap_edit(&mut self, endpoint: &str, login: &str, id: &str, field: JmapEditField, desired: String) -> Result<bool, &'static str> {
        if self.jmap_edits.len() >= MAX_JMAP_EDITS {
            return Err("JMAP edit queue is full");
        }
        let raw = if field.calendar() && self.jmap_calendar_preview_allowed() {
            self.jmap_raw.calendars.as_ref()
        } else if !field.calendar() && self.jmap_contact_preview_allowed() {
            self.jmap_raw.contacts.as_ref()
        } else {
            None
        }
        .ok_or("JMAP preview is not the active service")?;
        if raw.endpoint != endpoint || raw.login != login {
            return Err("JMAP cache belongs to another connection");
        }
        if !raw.writable_ids.contains(id) {
            return Err("JMAP collection write permission has not been established");
        }
        let edit = JmapEdit::from_raw(raw, id, field, desired)?;
        // One unresolved edit per object. A caller must explicitly discard or
        // resolve a conflict before queuing another intent for it.
        if self.jmap_edits.iter().any(|old| old.account == edit.account && old.id == edit.id && old.field.calendar() == field.calendar()) {
            return Err("this JMAP object already has an unresolved edit");
        }
        if edit.original.as_ref().and_then(Value::as_str) == Some(edit.desired.as_str()) {
            return Ok(false);
        }
        self.jmap_edits.push(edit);
        Ok(true)
    }

    pub fn acknowledge_jmap_edit(&mut self, ack: &JmapEditAck) {
        if let Some(index) = self.jmap_edits.iter().position(|edit| edit == &ack.edit) {
            if let Some(status) = ack.status {
                if let Some(edit) = self.jmap_edits.get_mut(index) {
                    edit.status = status;
                }
            } else {
                self.jmap_edits.remove(index);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn raw(object: Value) -> JmapRawService {
        JmapRawService {
            endpoint: "https://mail.example.org/jmap".into(),
            login: "me".into(),
            principal: "me".into(),
            account: "P".into(),
            state: "s0".into(),
            objects: std::collections::BTreeMap::from([("e".into(), object)]),
            writable_ids: std::collections::BTreeSet::from(["e".into()]),
        }
    }

    #[test]
    fn text_edit_preserves_nested_and_unknown_fields_and_detects_conflicts() {
        let source = json!({"id":"e","uid":"u","name":{"full":"Before","components":[{"kind":"given","value":"Ada"}],"x:unknown":1},"x:other":2});
        let edit = JmapEdit::from_raw(&raw(source.clone()), "e", JmapEditField::ContactName, "After".into()).unwrap();
        assert_eq!(edit.plan(&source), JmapEditPlan::Patch(Map::from_iter([("name/full".into(), json!("After"))])));
        let mut current = source;
        current["x:other"] = json!(3);
        assert!(matches!(edit.plan(&current), JmapEditPlan::Patch(_)));
        current["name"]["full"] = json!("Someone else");
        assert_eq!(edit.plan(&current), JmapEditPlan::Conflict);
        current["name"]["full"] = json!("After");
        assert_eq!(edit.plan(&current), JmapEditPlan::AlreadyApplied);
        current["uid"] = json!("different");
        assert_eq!(edit.plan(&current), JmapEditPlan::Conflict);
    }

    #[test]
    fn all_memberships_must_grant_explicit_full_write_permission() {
        let calendar = json!({"calendarIds":{"a":true,"b":true}});
        let rights = |id: &str, yes: bool| json!({"id":id,"myRights":{"mayWriteAll":yes,"mayWriteOwn":true}});
        assert!(jmap_text_write_allowed(true, &calendar, &[rights("a", true), rights("b", true)]));
        assert!(!jmap_text_write_allowed(true, &calendar, &[rights("a", true), rights("b", false)]));
        assert!(!jmap_text_write_allowed(true, &calendar, &[rights("a", true)]));
        assert!(!jmap_text_write_allowed(true, &calendar, &[rights("a", true), rights("a", true), rights("b", true)]));
        let card = json!({"addressBookIds":{"a":true}});
        assert!(jmap_text_write_allowed(false, &card, &[json!({"id":"a","myRights":{"mayWrite":true}})]));
        assert!(!jmap_text_write_allowed(false, &card, &[json!({"id":"a","myRights":{}})]));
        assert!(!jmap_text_write_allowed(false, &json!({"addressBookIds":{}}), &[]));
    }

    #[test]
    fn target_is_hidden_without_write_eligibility_and_on_ambiguous_uid() {
        let mut p = Pim::default();
        p.jmap_raw.contacts = Some(raw(json!({"id":"e","uid":"u","name":{"full":"Before"}})));
        assert_eq!(p.jmap_text_target("u", JmapEditField::ContactName), Some(("e", "Before".into())));
        let cache = p.jmap_raw.contacts.as_mut().unwrap();
        cache.writable_ids.clear();
        assert!(p.jmap_text_target("u", JmapEditField::ContactName).is_none());
        let cache = p.jmap_raw.contacts.as_mut().unwrap();
        cache.writable_ids.insert("e".into());
        cache.objects.insert("another".into(), json!({"id":"another","uid":"u","name":{"full":"Other"}}));
        assert!(p.jmap_text_target("u", JmapEditField::ContactName).is_none());
    }

    #[test]
    fn unsafe_event_and_contact_forms_are_refused() {
        for object in [
            json!({"id":"e","uid":"u","participants":{"p":{}}}),
            json!({"id":"e","uid":"u","recurrenceRules":[{"frequency":"weekly"}]}),
            json!({"id":"e","uid":"u","descriptionContentType":"text/html"}),
        ] {
            assert!(JmapEdit::from_raw(&raw(object), "e", JmapEditField::EventDescription, "New".into()).is_err());
        }
        assert!(
            JmapEdit::from_raw(
                &raw(json!({"id":"e","uid":"u","kind":"group","name":{"full":"Group"}})),
                "e",
                JmapEditField::ContactName,
                "New".into()
            )
            .is_err()
        );
    }

    #[test]
    fn queue_round_trips_and_stale_ack_does_not_remove_another_intent() {
        let mut pim = Pim::default();
        pim.jmap_raw.calendars = Some(raw(json!({"id":"e","uid":"u","title":"Old"})));
        let endpoint = "https://mail.example.org/jmap";
        assert!(pim.queue_jmap_edit(endpoint, "me", "e", JmapEditField::EventTitle, "New".into()).unwrap());
        assert!(pim.queue_jmap_edit(endpoint, "me", "e", JmapEditField::EventTitle, "Other".into()).is_err());
        let serialized = serde_json::to_vec(&pim).unwrap();
        let mut restored: Pim = serde_json::from_slice(&serialized).unwrap();
        assert_eq!(pim.jmap_edits, restored.jmap_edits);
        let mut stale = restored.jmap_edits[0].clone();
        stale.desired = "Other".into();
        restored.acknowledge_jmap_edit(&JmapEditAck { edit: stale, status: None });
        assert_eq!(restored.jmap_edits.len(), 1);
        let edit = restored.jmap_edits[0].clone();
        restored.acknowledge_jmap_edit(&JmapEditAck { edit: edit.clone(), status: Some(JmapEditStatus::Conflict) });
        assert_eq!(restored.jmap_edits[0].status, JmapEditStatus::Conflict);
        restored.acknowledge_jmap_edit(&JmapEditAck { edit, status: None });
        assert_eq!(restored.jmap_edits.len(), 1);
    }
}

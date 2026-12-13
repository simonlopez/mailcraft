//! Read-only projections of JSCalendar (RFC 8984) and JSContact (RFC 9553) into the
//! existing PIM models. The source JSON remains authoritative. Never serialize a projection
//! back to JMAP: properties that the current PIM model cannot express would be lost.
//! In particular, do not feed a partial projection into the cache's full-sync merge.

use mailcraft_model::{
    dates,
    ical::CalEvent,
    pim::{BookInfo, CalendarInfo},
    vcard::{Card, PostalAddress, Typed},
    zone::Zone,
};
use serde_json::Value;

use crate::{Error, Result, pct};

/// A projected object retains the server identity, collection memberships and original JSON.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Projection<T> {
    pub id: String,
    pub collections: Vec<String>,
    pub model: T,
    pub source: Value,
}

fn invalid(message: &str) -> Error {
    Error::Protocol(message.into())
}

fn text<'a>(value: &'a Value, key: &str) -> &'a str {
    value.get(key).and_then(Value::as_str).unwrap_or_default()
}

fn required<'a>(value: &'a Value, key: &str) -> Result<&'a str> {
    value.get(key).and_then(Value::as_str).filter(|s| !s.is_empty()).ok_or_else(|| Error::Protocol(format!("missing JMAP PIM {key}")))
}

fn map_values<'a>(value: &'a Value, key: &str) -> impl Iterator<Item = &'a Value> {
    value.get(key).and_then(Value::as_object).into_iter().flat_map(|m| m.values())
}

fn enabled(value: &Value, key: &str) -> bool {
    value.get(key).and_then(Value::as_bool) == Some(true)
}

fn memberships(value: &Value, key: &str) -> Result<Vec<String>> {
    let map = value.get(key).and_then(Value::as_object).ok_or_else(|| invalid("missing JMAP collection memberships"))?;
    let ids: Vec<_> = map.iter().filter(|(id, member)| !id.is_empty() && member.as_bool() == Some(true)).map(|(id, _)| id.clone()).collect();
    if ids.is_empty() {
        return Err(invalid("JMAP PIM object belongs to no collection"));
    }
    Ok(ids)
}

/// IDs from different remote accounts must never alias each other or a local/DAV collection.
pub fn collection_id(account: &str, kind: &str, id: &str) -> String {
    format!("jmap:{}/{}/{}", pct(account), pct(kind), pct(id))
}

/// A calendar as a read-only preview. Even a writable server calendar is read-only here
/// until the write path can preserve all JSCalendar properties and access rights.
pub fn calendar_info(account: &str, value: &Value) -> Result<CalendarInfo> {
    Ok(CalendarInfo {
        id: collection_id(account, "calendar", required(value, "id")?),
        name: required(value, "name")?.to_owned(),
        server_color: mailcraft_model::pim::server_color(text(value, "color")),
        read_only: true,
        ..Default::default()
    })
}

/// An address book as a read-only preview, for the same reason as calendars.
pub fn book_info(account: &str, value: &Value) -> Result<BookInfo> {
    Ok(BookInfo {
        id: collection_id(account, "book", required(value, "id")?),
        name: required(value, "name")?.to_owned(),
        read_only: true,
        ..Default::default()
    })
}

/// Strict whole-second LocalDateTime, checked before converting to the model's Unix seconds.
fn local_datetime(s: &str) -> Option<i64> {
    let bytes = s.as_bytes();
    if bytes.len() < 19
        || bytes.get(4) != Some(&b'-')
        || bytes.get(7) != Some(&b'-')
        || bytes.get(10) != Some(&b'T')
        || bytes.get(13) != Some(&b':')
        || bytes.get(16) != Some(&b':')
    {
        return None;
    }
    let tail = s.get(19..)?;
    if !tail.is_empty() && !tail.strip_prefix('.').is_some_and(|t| !t.is_empty() && t.bytes().all(|b| b.is_ascii_digit())) {
        return None;
    }
    let number = |a: usize, b: usize| s.get(a..b).filter(|t| t.bytes().all(|c| c.is_ascii_digit()))?.parse::<u32>().ok();
    let (year, month, day, hour, minute, second) = (number(0, 4)?, number(5, 7)?, number(8, 10)?, number(11, 13)?, number(14, 16)?, number(17, 19)?);
    if year == 0 || day == 0 || i64::from(day) > dates::month_len(i64::from(year), month) || hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    Some(dates::days_from_civil(i64::from(year), month, day) * 86_400 + i64::from(hour * 3600 + minute * 60 + second))
}

/// A nonnegative ISO 8601 duration, as JSCalendar uses it. Keep days separate: they
/// are added in the event's zone, then hours/minutes/seconds are added to the instant.
fn duration(s: &str) -> Option<(i64, i64)> {
    let s = s.strip_prefix('P')?;
    if s.is_empty() || s.len() > 64 {
        return None;
    }
    let (mut days, mut seconds, mut number) = (0i64, 0i64, 0i64);
    let (mut time, mut digits, mut any, mut after_t) = (false, false, false, false);
    let mut order = 0u8;
    for b in s.bytes() {
        if b.is_ascii_digit() {
            number = number.checked_mul(10)?.checked_add(i64::from(b - b'0'))?;
            digits = true;
            continue;
        }
        if b == b'T' && !time && !digits {
            time = true;
            continue;
        }
        if !digits {
            return None;
        }
        let (rank, scale) = match (time, b) {
            (false, b'W') if !any => (1, 7),
            (false, b'D') => (2, 1),
            (true, b'H') => (3, 3600),
            (true, b'M') => (4, 60),
            (true, b'S') => (5, 1),
            _ => return None,
        };
        if rank <= order {
            return None;
        }
        order = rank;
        if time {
            seconds = seconds.checked_add(number.checked_mul(scale)?)?;
            after_t = true;
        } else {
            days = days.checked_add(number.checked_mul(scale)?)?;
        }
        any = true;
        number = 0;
        digits = false;
    }
    (any && !digits && (!time || after_t) && days <= 366_000 && seconds <= 31_622_400_000).then_some((days, seconds))
}

fn nonempty(value: &Value, key: &str) -> bool {
    value.get(key).is_some_and(|v| match v {
        Value::Null => false,
        Value::Array(a) => !a.is_empty(),
        Value::Object(o) => !o.is_empty(),
        _ => true,
    })
}

/// A deliberately limited recurrence projection: common daily/weekly/monthly/yearly
/// frequency with interval and count. Reject unsupported rules/overrides rather than
/// presenting a series as a single event or silently changing its recurrence.
fn recurrence(value: &Value) -> Result<Option<String>> {
    if nonempty(value, "recurrenceOverrides")
        || nonempty(value, "excludedRecurrenceRules")
        || nonempty(value, "recurrenceId")
        || nonempty(value, "recurrenceRule")
    {
        return Err(invalid("JMAP recurrence form is not yet supported"));
    }
    let Some(rules) = value.get("recurrenceRules").filter(|v| !v.is_null()) else { return Ok(None) };
    let rules = rules.as_array().ok_or_else(|| invalid("invalid JMAP recurrence rules"))?;
    if rules.is_empty() {
        return Ok(None);
    }
    if rules.len() != 1 {
        return Err(invalid("multiple JMAP recurrence rules are not yet supported"));
    }
    let rule = &rules[0];
    let map = rule.as_object().ok_or_else(|| invalid("invalid JMAP recurrence rule"))?;
    if map.keys().any(|key| !matches!(key.as_str(), "@type" | "frequency" | "interval" | "count")) {
        return Err(invalid("advanced JMAP recurrence rule is not yet supported"));
    }
    let freq = match text(rule, "frequency") {
        "daily" => "DAILY",
        "weekly" => "WEEKLY",
        "monthly" => "MONTHLY",
        "yearly" => "YEARLY",
        _ => return Err(invalid("unsupported JMAP recurrence frequency")),
    };
    let mut result = format!("FREQ={freq}");
    for (field, name) in [("interval", "INTERVAL"), ("count", "COUNT")] {
        if let Some(v) = rule.get(field) {
            let n = v.as_u64().filter(|n| (1..=10_000).contains(n)).ok_or_else(|| invalid("invalid JMAP recurrence limit"))?;
            result.push_str(&format!(";{name}={n}"));
        }
    }
    Ok(Some(result))
}

/// A calendar event preview. Floating times need the viewer's zone supplied by the
/// caller. Only midnight-to-midnight events are projected as all-day events.
pub fn calendar_event(value: &Value, floating_zone: Zone) -> Result<Projection<CalEvent>> {
    if value.get("@type").is_some_and(|v| v.as_str() != Some("Event")) {
        return Err(invalid("unsupported JSCalendar object type"));
    }
    let id = required(value, "id")?.to_owned();
    let uid = required(value, "uid")?.to_owned();
    let collections = memberships(value, "calendarIds")?;
    let local = local_datetime(required(value, "start")?).ok_or_else(|| invalid("invalid JSCalendar start"))?;
    let duration_text = match value.get("duration") {
        None => "PT0S",
        Some(v) => v.as_str().ok_or_else(|| invalid("invalid JSCalendar duration"))?,
    };
    let (days, seconds) = duration(duration_text).ok_or_else(|| invalid("unsupported JSCalendar duration"))?;
    let all_day = enabled(value, "showWithoutTime") && local.rem_euclid(86_400) == 0 && seconds == 0 && days > 0;
    let tzid = text(value, "timeZone");
    let zone = if all_day {
        Zone::default()
    } else if tzid.is_empty() {
        floating_zone
    } else {
        Zone::named(tzid).ok_or_else(|| invalid("unknown JSCalendar time zone"))?
    };
    let start = zone.to_utc(local);
    let end_local = local.checked_add(days * 86_400).ok_or_else(|| invalid("JSCalendar end is out of range"))?;
    let end = zone.to_utc(end_local).checked_add(seconds).ok_or_else(|| invalid("JSCalendar end is out of range"))?;
    let location = map_values(value, "locations").map(|v| text(v, "name")).filter(|v| !v.is_empty()).collect::<Vec<_>>().join(", ");
    let status = match text(value, "status") {
        "confirmed" => "CONFIRMED",
        "tentative" => "TENTATIVE",
        "cancelled" => "CANCELLED",
        _ => "",
    };
    let model = CalEvent {
        uid,
        summary: text(value, "title").to_owned(),
        description: text(value, "description").to_owned(),
        location,
        start,
        end,
        all_day,
        tzid: if all_day {
            String::new()
        } else if tzid.is_empty() {
            zone.id()
        } else {
            tzid.to_owned()
        },
        rrule: recurrence(value)?,
        status: status.into(),
        sequence: value.get("sequence").and_then(Value::as_u64).and_then(|n| u32::try_from(n).ok()).unwrap_or_default(),
        ..Default::default()
    };
    Ok(Projection { id, collections, model, source: value.clone() })
}

fn components(value: &Value, kinds: &[&str]) -> String {
    value
        .get("components")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter(|c| kinds.contains(&text(c, "kind")))
        .map(|c| text(c, "value"))
        .filter(|v| !v.is_empty())
        .collect::<Vec<_>>()
        .join(" ")
}

fn kind(value: &Value) -> String {
    let contexts = value.get("contexts").unwrap_or(&Value::Null);
    if enabled(contexts, "work") {
        "work".into()
    } else if enabled(contexts, "private") {
        "home".into()
    } else {
        String::new()
    }
}

fn typed_values(value: &Value, key: &str, field: &str) -> Vec<Typed> {
    let mut values: Vec<_> = map_values(value, key).filter(|v| !text(v, field).trim().is_empty()).collect();
    values.sort_by_key(|v| v.get("pref").and_then(Value::as_u64).unwrap_or(u64::MAX));
    values
        .into_iter()
        .map(|v| {
            let features = v.get("features").unwrap_or(&Value::Null);
            let kind = if key == "phones" && enabled(features, "mobile") {
                "cell".into()
            } else if key == "phones" && enabled(features, "fax") {
                "fax".into()
            } else {
                kind(v)
            };
            Typed { value: text(v, field).to_owned(), kind }
        })
        .collect()
}

/// Project an individual/organization contact without destroying unknown JSContact
/// properties. Groups have different membership semantics and are not ordinary cards.
pub fn contact_card(value: &Value) -> Result<Projection<Card>> {
    if value.get("@type").is_some_and(|v| v.as_str() != Some("Card")) || text(value, "kind") == "group" || nonempty(value, "members") {
        return Err(invalid("JMAP contact group projection is not yet supported"));
    }
    let id = required(value, "id")?.to_owned();
    let uid = required(value, "uid")?.to_owned();
    let collections = memberships(value, "addressBookIds")?;
    let name = value.get("name").unwrap_or(&Value::Null);
    let organization = map_values(value, "organizations").next();
    let addresses = map_values(value, "addresses")
        .map(|address| PostalAddress {
            kind: kind(address),
            street: components(address, &["number", "name", "street", "building", "floor", "apartment", "room", "extension", "postOfficeBox"]),
            city: components(address, &["locality"]),
            region: components(address, &["region"]),
            postcode: components(address, &["postcode"]),
            country: components(address, &["country"]),
        })
        .filter(|a| !a.is_empty())
        .collect();
    let birthday = map_values(value, "anniversaries")
        .find_map(|v| {
            if text(v, "kind") != "birth" {
                return None;
            }
            let d = v.get("date")?;
            let (month, day) = (u32::try_from(d.get("month")?.as_u64()?).ok()?, u32::try_from(d.get("day")?.as_u64()?).ok()?);
            let year = d.get("year").and_then(Value::as_u64);
            let check_year = i64::try_from(year.unwrap_or(2000)).ok()?;
            if day == 0 || i64::from(day) > dates::month_len(check_year, month) {
                return None;
            }
            match year {
                Some(y) if (1..=9999).contains(&y) => Some(format!("{y:04}-{month:02}-{day:02}")),
                None => Some(format!("--{month:02}-{day:02}")),
                _ => None,
            }
        })
        .unwrap_or_default();
    let model = Card {
        uid,
        name: text(name, "full").to_owned(),
        given: components(name, &["given", "given2"]),
        family: components(name, &["surname", "surname2"]),
        emails: typed_values(value, "emails", "address"),
        phones: typed_values(value, "phones", "number"),
        org: organization.map(|o| text(o, "name")).unwrap_or_default().to_owned(),
        department: organization
            .and_then(|o| o.get("units"))
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .map(|u| text(u, "name"))
            .filter(|n| !n.is_empty())
            .collect::<Vec<_>>()
            .join(", "),
        title: map_values(value, "titles").map(|v| text(v, "name")).find(|n| !n.is_empty()).unwrap_or_default().to_owned(),
        note: map_values(value, "notes").map(|v| text(v, "note")).filter(|n| !n.is_empty()).collect::<Vec<_>>().join("\n\n"),
        addresses,
        birthday,
        ..Default::default()
    };
    Ok(Projection { id, collections, model, source: value.clone() })
}

/// Assemble a complete preview for the primary calendar account. Multiple memberships
/// are projected into a single collection for the current UID-keyed PIM engine; the raw
/// projection APIs retain all memberships. Unknown collections or unsupported events
/// fail the whole preview rather than deleting previously cached appointments.
pub async fn read_calendar_preview<H: crate::Http>(
    client: &crate::Client<H>,
    account: &str,
    floating_zone: Zone,
) -> Result<(Vec<CalendarInfo>, Vec<mailcraft_model::pim::StoredEvent>)> {
    let calendars = client.calendars(account).await?;
    let snapshot = client.calendar_events(account).await?;
    project_calendar_preview(account, floating_zone, &calendars, &snapshot.objects)
}

pub fn project_calendar_preview<'a>(
    account: &str,
    floating_zone: Zone,
    calendars: &[Value],
    objects: impl IntoIterator<Item = &'a Value>,
) -> Result<(Vec<CalendarInfo>, Vec<mailcraft_model::pim::StoredEvent>)> {
    use std::collections::HashSet;
    let mut ids = HashSet::new();
    let mut infos = Vec::new();
    for value in calendars {
        let id = required(value, "id")?;
        if !ids.insert(id) {
            return Err(invalid("duplicate JMAP calendar id"));
        }
        let mut info = calendar_info(account, value)?;
        info.color = u8::try_from(infos.len() % 8).unwrap_or_default();
        infos.push(info);
    }
    let mut events = Vec::new();
    let mut uids = HashSet::new();
    for value in objects {
        let p = calendar_event(value, floating_zone)?;
        if p.collections.iter().any(|id| !ids.contains(id.as_str())) || !uids.insert(p.model.uid.clone()) {
            return Err(invalid("JMAP calendar preview has an unknown collection or duplicate event UID"));
        }
        let first = p.collections.first().ok_or_else(|| invalid("JMAP event has no calendar"))?;
        events.push(mailcraft_model::pim::StoredEvent {
            calendar: collection_id(account, "calendar", first),
            href: collection_id(account, "event", &p.id),
            // No object-level ETag is supplied by the preview; never use this for writes.
            etag: String::new(),
            event: p.model,
            dirty: false,
        });
    }
    Ok((infos, events))
}

/// A complete preview of the primary contacts account. Do not mix it with DAV
/// address books; the caller decides which backend is active for this service.
pub async fn read_contact_preview<H: crate::Http>(
    client: &crate::Client<H>,
    account: &str,
) -> Result<(Vec<BookInfo>, Vec<mailcraft_model::pim::StoredCard>)> {
    let books = client.address_books(account).await?;
    let snapshot = client.contact_cards(account).await?;
    project_contact_preview(account, &books, &snapshot.objects)
}

pub fn project_contact_preview<'a>(
    account: &str,
    books: &[Value],
    objects: impl IntoIterator<Item = &'a Value>,
) -> Result<(Vec<BookInfo>, Vec<mailcraft_model::pim::StoredCard>)> {
    use std::collections::HashSet;
    let mut ids = HashSet::new();
    let mut infos = Vec::new();
    for value in books {
        if !ids.insert(required(value, "id")?) {
            return Err(invalid("duplicate JMAP address book id"));
        }
        infos.push(book_info(account, value)?);
    }
    let mut cards = Vec::new();
    let mut uids = HashSet::new();
    for value in objects {
        let p = contact_card(value)?;
        if p.collections.iter().any(|id| !ids.contains(id.as_str())) || !uids.insert(p.model.uid.clone()) {
            return Err(invalid("JMAP contacts preview has an unknown collection or duplicate contact UID"));
        }
        let first = p.collections.first().ok_or_else(|| invalid("JMAP contact has no address book"))?;
        cards.push(mailcraft_model::pim::StoredCard {
            book: collection_id(account, "book", first),
            href: collection_id(account, "contact", &p.id),
            etag: String::new(),
            card: p.model,
            dirty: false,
        });
    }
    Ok((infos, cards))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn projections_keep_account_identity_memberships_and_unknown_fields() {
        let card = json!({
            "id": "c1", "uid": "person1", "@type": "Card", "addressBookIds": {"a": true, "b": true, "c": false},
            "name": {"full": "Ada Example", "components": [{"kind":"given","value":"Ada"},{"kind":"surname","value":"Example"}]},
            "emails": {"b":{"address":"other@example.org","pref":2},"a":{"address":"ada@example.org","pref":1,"contexts":{"work":true}}},
            "phones":{"p":{"number":"+33123456789","features":{"mobile":true}}},
            "organizations":{"o":{"name":"Example","units":[{"name":"Engineering"}]}},
            "titles":{"t":{"name":"Engineer"}}, "notes":{"n":{"note":"Hello"}},
            "anniversaries":{"b":{"kind":"birth","date":{"month":2,"day":29}}},
            "addresses":{"a":{"components":[{"kind":"number","value":"4"},{"kind":"name","value":"Main Street"},{"kind":"locality","value":"Paris"}]}},
            "unknownExtension":{"kept":true}
        });
        let p = contact_card(&card).unwrap();
        assert_eq!(p.id, "c1");
        assert_eq!(p.collections, ["a", "b"]);
        assert_eq!(p.model.display(), "Ada Example");
        assert_eq!(p.model.emails[0].value, "ada@example.org");
        assert_eq!(p.model.emails[0].kind, "work");
        assert_eq!(p.model.phones[0].kind, "cell");
        assert_eq!(p.model.department, "Engineering");
        assert_eq!(p.model.addresses[0].city, "Paris");
        assert_eq!(p.model.birthday, "--02-29");
        assert_eq!(p.source, card);
        assert_ne!(collection_id("a/b", "book", "c"), collection_id("a", "book", "b/c"));
        assert_ne!(collection_id("a", "book", "b"), collection_id("a", "calendar", "b"));
        assert!(book_info("a", &json!({"id":"b","name":"People"})).unwrap().read_only);
        assert!(calendar_info("a", &json!({"id":"b","name":"Work","color":"#ff8800"})).unwrap().read_only);
    }

    #[test]
    fn event_times_and_simple_recurrence_are_projected() {
        let v = json!({
            "id":"e","uid":"event","calendarIds":{"c":true},"@type":"Event",
            "start":"2026-03-28T12:00:00","timeZone":"Europe/Paris","duration":"P1D",
            "title":"Example","recurrenceRules":[{"frequency":"weekly","count":3}]
        });
        let p = calendar_event(&v, Zone::default()).unwrap();
        assert_eq!(p.model.start, crate::utc_date("2026-03-28T11:00:00Z").unwrap());
        assert_eq!(p.model.end - p.model.start, 23 * 3600);
        assert_eq!(p.model.rrule.as_deref(), Some("FREQ=WEEKLY;COUNT=3"));
        assert_eq!(p.source, v);
        let all_day = json!({"id":"e","uid":"event","calendarIds":{"c":true},"start":"2026-03-29T00:00:00","duration":"P1D","showWithoutTime":true});
        let p = calendar_event(&all_day, Zone::named("Europe/Paris").unwrap()).unwrap();
        assert!(p.model.all_day);
        assert_eq!(p.model.end - p.model.start, 86_400);
    }

    #[test]
    fn unsupported_or_invalid_objects_do_not_become_misleading_previews() {
        let event = json!({"id":"e","uid":"event","calendarIds":{"c":true},"start":"2026-02-29T09:00:00","duration":"PT1H"});
        assert!(calendar_event(&event, Zone::default()).is_err());
        let mut event = event;
        event["start"] = json!("2026-02-28T09:00:00");
        event["recurrenceOverrides"] = json!({"2026-03-01T09:00:00":{"excluded":true}});
        assert!(calendar_event(&event, Zone::default()).is_err());
        assert!(contact_card(&json!({"id":"g","uid":"group","kind":"group","addressBookIds":{"a":true}})).is_err());
        for bad in ["P", "PT", "P1DT", "PT1H2H", "-PT1H", "P999999999999999999999999999D", "PT1.5S"] {
            assert!(duration(bad).is_none(), "{bad}");
        }
        assert_eq!(duration("P1DT2H30M"), Some((1, 9000)));
        assert_eq!(duration("P1W2DT1H"), Some((9, 3600)));
    }
}

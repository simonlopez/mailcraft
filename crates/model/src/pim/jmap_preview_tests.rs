use super::*;

fn calendar(id: &str) -> CalendarInfo {
    CalendarInfo { id: id.into(), name: id.into(), read_only: true, ..Default::default() }
}
fn book(id: &str) -> BookInfo {
    BookInfo { id: id.into(), name: id.into(), read_only: true, ..Default::default() }
}
fn event(calendar: &str, uid: &str) -> StoredEvent {
    StoredEvent {
        calendar: calendar.into(), href: format!("jmap:a/event/{uid}"),
        event: CalEvent { uid: uid.into(), ..Default::default() }, ..Default::default()
    }
}
fn card(book: &str, uid: &str) -> StoredCard {
    StoredCard { book: book.into(), href: format!("jmap:a/contact/{uid}"),
        card: Card { uid: uid.into(), name: uid.into(), ..Default::default() }, ..Default::default() }
}

#[test]
fn preview_replaces_only_its_own_complete_service() {
    let c = "jmap:a/calendar/c";
    let b = "jmap:a/book/b";
    let mut p = Pim {
        calendars: vec![CalendarInfo::local(), calendar(c), calendar("web:https://example.org/a.ics")],
        events: vec![event(LOCAL, "local"), event(c, "old"), event("web:https://example.org/a.ics", "web")],
        books: vec![BookInfo::local(), book(b)],
        cards: vec![card(LOCAL, "local-card"), card(b, "old-card")],
        ..Default::default()
    };
    p.merge_jmap_preview(&JmapPreview {
        calendars: Some((vec![calendar(c)], vec![event(c, "new"), event(c, "local")])),
        contacts: None,
    });
    assert!(p.events.iter().any(|e| e.event.uid == "new"));
    assert!(!p.events.iter().any(|e| e.event.uid == "old"));
    assert_eq!(p.events.iter().filter(|e| e.event.uid == "local").count(), 1);
    assert!(p.events.iter().any(|e| e.event.uid == "web"));
    assert!(p.cards.iter().any(|c| c.card.uid == "old-card"));
    p.merge_jmap_preview(&JmapPreview { calendars: None, contacts: Some((vec![book(b)], vec![card(b, "new-card")])) });
    assert!(p.cards.iter().any(|c| c.card.uid == "new-card"));
    assert!(!p.cards.iter().any(|c| c.card.uid == "old-card"));
    assert!(p.cards.iter().any(|c| c.card.uid == "local-card"));
    assert_eq!(p.default_calendar().map(|c| c.id.as_str()), Some(LOCAL));
    assert_eq!(p.default_book().map(|b| b.id.as_str()), Some(LOCAL));
}

#[test]
fn existing_dav_and_pending_remote_work_prevent_preview_switch() {
    let mut p = Pim {
        calendars: vec![calendar("https://example.org/dav/cal/")],
        books: vec![book("https://example.org/dav/book/")],
        ..Default::default()
    };
    let before = p.clone();
    p.merge_jmap_preview(&JmapPreview {
        calendars: Some((vec![calendar("jmap:a/calendar/c")], Vec::new())),
        contacts: Some((vec![book("jmap:a/book/b")], Vec::new())),
    });
    assert_eq!(p, before);
    let mut p = Pim::default();
    let mut e = event("jmap:a/calendar/c", "edited");
    e.dirty = true;
    p.events.push(e);
    assert!(!p.jmap_calendar_preview_allowed());
    let mut c = card("jmap:a/book/b", "edited");
    c.dirty = true;
    p.cards.push(c);
    assert!(!p.jmap_contact_preview_allowed());
}

#[test]
fn empty_success_removes_stale_preview_and_keeps_writable_defaults() {
    let mut p = Pim {
        calendars: vec![calendar("jmap:a/calendar/c")],
        events: vec![event("jmap:a/calendar/c", "old")],
        books: vec![book("jmap:a/book/b")],
        cards: vec![card("jmap:a/book/b", "old")],
        ..Default::default()
    };
    p.merge_jmap_preview(&JmapPreview {
        calendars: Some((Vec::new(), Vec::new())),
        contacts: Some((Vec::new(), Vec::new())),
    });
    assert!(p.events.is_empty());
    assert!(p.cards.is_empty());
    assert_eq!(p.calendars, vec![CalendarInfo::local()]);
    assert_eq!(p.books, vec![BookInfo::local()]);
}


#[test]
fn raw_preview_persists_state_with_objects_and_rejects_wrong_scope() {
    let c = "jmap:a/calendar/c";
    let b = "jmap:a/book/b";
    let mut p = Pim::default();
    let preview = JmapPreview {
        calendars: Some((vec![calendar(c)], vec![event(c, "event")])),
        contacts: Some((vec![book(b)], vec![card(b, "contact")])),
    };
    let endpoint = "https://mail.example.org/jmap";
    let source = |state: &str| JmapRawService {
        endpoint: endpoint.into(), login: "me".into(), principal: "me".into(),
        account: "a".into(), state: state.into(),
        objects: std::collections::BTreeMap::from([("e".into(), serde_json::json!({"id":"e","extension":{"unknown":true}}))]),
        writable_ids: Default::default(),
    };
    let raw = JmapRawPim { calendars: Some(source("calendar-1")), contacts: Some(source("contact-1")) };
    p.merge_jmap_raw_preview(&preview, &raw, endpoint, "me");
    assert_eq!(p.jmap_raw, raw);
    let restored: Pim = serde_json::from_slice(&serde_json::to_vec(&p).unwrap()).unwrap();
    assert_eq!(restored, p);
    let mut p = restored;
    let before = p.clone();
    p.merge_jmap_raw_preview(&preview, &raw, "https://other.example.org/jmap", "me");
    assert_eq!(p, before);
    p.merge_jmap_raw_preview(&preview, &raw, endpoint, "other");
    assert_eq!(p, before);
    // A contacts-only refresh leaves the previous calendar state unchanged.
    let contact_only = JmapPreview { calendars: None, contacts: Some((vec![book(b)], vec![card(b, "new-contact")])) };
    p.merge_jmap_raw_preview(&contact_only, &JmapRawPim { calendars: None, contacts: Some(source("contact-2")) }, endpoint, "me");
    assert_eq!(p.jmap_raw.calendars.as_ref().unwrap().state, "calendar-1");
    assert_eq!(p.jmap_raw.contacts.as_ref().unwrap().state, "contact-2");
    assert!(p.cards.iter().any(|c| c.card.uid == "new-contact"));
    // A server change invalidates both raw snapshots.
    p.leave_server();
    assert!(p.jmap_raw.is_empty());
}

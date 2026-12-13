//! A calendar server's sync of a lot of events merged here.

use mailcraft_model::ical::CalEvent;
use mailcraft_model::pim::{CalendarInfo, DavSync, StoredEvent};

use super::*;

const CAL: &str = "https://dav.example.org/cal/work/";

/// A sync of the calendar `CAL` that read `events` (and found `kept` unchanged).
fn sync(events: Vec<StoredEvent>, kept: Vec<String>) -> DavSync {
    DavSync {
        caldav_home: Some("https://dav.example.org/cal/".into()),
        calendars: Some(vec![CalendarInfo { id: CAL.into(), name: "Work".into(), ctag: "1".into(), ..Default::default() }]),
        events,
        kept,
        synced_calendars: vec![CAL.into()],
        checked: NOW,
        ..Default::default()
    }
}

/// `n` events of the calendar as the server has them.
fn served(n: usize) -> Vec<StoredEvent> {
    (0..n)
        .map(|i| {
            let start = NOW + i64::try_from(i).unwrap_or(0) * 3600;
            let event =
                CalEvent { uid: format!("e{i}@dav.example.org"), summary: format!("Meeting {i}"), start, end: start + 1800, ..Default::default() };
            StoredEvent { calendar: CAL.into(), href: format!("{CAL}e{i}.ics"), etag: "1".into(), event, dirty: false }
        })
        .collect()
}

/// A first sync of a calendar of 5,000 events, then one that finds them unchanged, then one that
/// reads them all again, timed. Run under the heavy lock:
/// `cargo test --release -p mailcraft-engine --lib measure_dav_merge -- --ignored --nocapture`.
#[test]
#[ignore = "a measurement: run in release"]
fn measure_dav_merge() {
    let mut s = Session::open(Some(temp("measure-dav-merge")), mailcraft_model::dates::Clock::new(NOW, 0));
    let id = s.run("account.add", &json!({"email": "ana@example.org", "password": "pw"})).unwrap()["account"].as_str().unwrap().to_string();
    let events = served(20_000);
    let hrefs: Vec<String> = events.iter().map(|e| e.href.clone()).collect();
    for (what, sync) in
        [("first", sync(events.clone(), Vec::new())), ("unchanged", sync(Vec::new(), hrefs.clone())), ("all again", sync(events, Vec::new()))]
    {
        let t = std::time::Instant::now();
        s.apply(Event::DavSynced { account: id.clone(), sync: Box::new(sync) });
        println!("MEASURE dav merge of 20000, {what}: {} ms", t.elapsed().as_millis());
        assert_eq!(s.pim[&id].events.len(), 20_000, "{what}");
    }
}

/// One of each part after a merge: an event the server sent twice is kept once, as it last sent
/// it; one changed here stays as it was changed; read again in full, nothing is doubled.
#[test]
fn a_merge_keeps_one_of_each_part() {
    let mut s = Session::open(Some(temp("dav-merge-parts")), mailcraft_model::dates::Clock::new(NOW, 0));
    let id = s.run("account.add", &json!({"email": "ana@example.org", "password": "pw"})).unwrap()["account"].as_str().unwrap().to_string();
    let mut events = served(3);
    let mut newer = events[1].clone();
    newer.event.summary = "Meeting 1, moved".into();
    events.push(newer);
    s.apply(Event::DavSynced { account: id.clone(), sync: Box::new(sync(events, Vec::new())) });
    let summaries = |s: &Session| {
        let mut v: Vec<String> = s.pim[&id].events.iter().map(|e| e.event.summary.clone()).collect();
        v.sort();
        v
    };
    assert_eq!(summaries(&s), ["Meeting 0", "Meeting 1, moved", "Meeting 2"]);
    s.run("event.update", &json!({"uid": "e0@dav.example.org", "summary": "Meeting 0, here"})).unwrap();
    s.apply(Event::DavSynced { account: id.clone(), sync: Box::new(sync(served(3), Vec::new())) });
    assert_eq!(summaries(&s), ["Meeting 0, here", "Meeting 1", "Meeting 2"]);
}

/// Issue #312: one occurrence changed here, the change refused for good (Exchange keeping a
/// field of it for itself): the series as the server has it comes back, and that occurrence
/// with it. Made here and never stored, the changed occurrence stayed, as if stored, for good.
#[test]
fn an_occurrence_changed_here_and_refused_gives_way_to_the_series() {
    let mut s = Session::open(Some(temp("dav-merge-refused-occurrence")), mailcraft_model::dates::Clock::new(NOW, 0));
    let id = s.run("account.add", &json!({"email": "ana@example.org", "password": "pw"})).unwrap()["account"].as_str().unwrap().to_string();
    let mut weekly = served(1);
    weekly[0].event.rrule = Some("FREQ=WEEKLY".into());
    s.apply(Event::DavSynced { account: id.clone(), sync: Box::new(sync(weekly.clone(), Vec::new())) });
    let at = NOW + 7 * 86_400;
    s.run("event.update", &json!({"uid": "e0@dav.example.org", "occurrence": at, "summary": "Meeting 0, that week"})).unwrap();
    let parts = |s: &Session| s.pim[&id].events.iter().map(|e| (e.event.recurrence_id, e.dirty)).collect::<Vec<_>>();
    assert_eq!(parts(&s), [(None, false), (Some(at), true)]);
    let mut refused = sync(weekly, Vec::new());
    refused.refused = vec!["e0@dav.example.org".into()];
    refused.errors = vec!["Meeting 0, that week: the server refused: Set action is invalid for property.; the server's copy is kept".into()];
    s.apply(Event::DavSynced { account: id.clone(), sync: Box::new(refused) });
    assert_eq!(parts(&s), [(None, false)], "the series as the server has it");
}

/// Issue #365: an Exchange appointment that names no zone is in the computer's, so that its
/// series keeps its time of day there when summer time ends (it was taken as UTC, an hour
/// off); one in a zone, UTC too, and an all-day one stay as they came.
#[test]
fn an_exchange_appointment_with_no_zone_is_in_the_computers() {
    let mut s = Session::open(Some(temp("no-zone")), mailcraft_model::dates::Clock::new(NOW, 0));
    s.clock = s.clock.in_zone(mailcraft_model::zone::Zone::named("Europe/Berlin"));
    let account = json!({"email": "riley@studio.example", "password": "pw", "ews": "https://mail.studio.example/EWS/Exchange.asmx"});
    let id = s.run("account.add", &account).unwrap()["account"].as_str().unwrap().to_string();
    let cal = mailcraft_model::pim::EWS_CALENDAR;
    // Mondays at 09:00 in Berlin, from before summer time ends (25 October 2026).
    let start = mailcraft_model::dates::days_from_civil(2026, 10, 19) * 86_400 + 7 * 3600;
    let part = |uid: &str, tzid: &str, all_day: bool| StoredEvent {
        calendar: cal.into(),
        href: uid.into(),
        etag: "1".into(),
        event: CalEvent {
            uid: uid.into(),
            summary: uid.into(),
            start,
            end: start + 1800,
            all_day,
            tzid: tzid.into(),
            rrule: Some("FREQ=WEEKLY;COUNT=3".into()),
            ..Default::default()
        },
        dirty: false,
    };
    let sync = DavSync {
        calendars: Some(vec![CalendarInfo { id: cal.into(), name: "Calendar".into(), ..Default::default() }]),
        synced_calendars: vec![cal.into()],
        events: vec![part("none", "", false), part("utc", "UTC", false), part("day", "", true)],
        checked: NOW,
        ..Default::default()
    };
    s.apply_dav(&id, &sync);
    let zone = |uid: &str| s.pim[&id].events.iter().find(|e| e.event.uid == uid).map(|e| e.event.tzid.clone());
    assert_eq!(zone("none").as_deref(), Some("Europe/Berlin"));
    assert_eq!(zone("utc").as_deref(), Some("UTC"));
    assert_eq!(zone("day").as_deref(), Some(""));
    let none: Vec<&CalEvent> = s.pim[&id].events.iter().filter(|e| e.event.uid == "none").map(|e| &e.event).collect();
    let after = mailcraft_model::ical::occurrences(&none, start + 86_400, start + 9 * 86_400);
    assert_eq!(after.iter().map(|o| o.start).collect::<Vec<_>>(), [start + 7 * 86_400 + 3600], "09:00 in winter time too");
}

/// A JMAP-only collaboration service is visible through the existing PIM cache,
/// but cannot be edited until its write transport is implemented. A later DAV
/// discovery takes precedence for its service without touching the other preview.
#[test]
fn jmap_preview_is_read_only_and_dav_takes_precedence() {
    use mailcraft_model::pim::{BookInfo, JmapPreview, LOCAL, StoredCard};
    use mailcraft_model::vcard::Card;
    let mut s = Session::open(Some(temp("jmap-preview")), mailcraft_model::dates::Clock::new(NOW, 0));
    let id = s
        .run(
            "account.add",
            &json!({
                "email": "ana@example.org", "password": "pw", "jmap": "https://mail.example.org/.well-known/jmap"
            }),
        )
        .unwrap()["account"]
        .as_str()
        .unwrap()
        .to_string();
    let cal = "jmap:A/calendar/C";
    let book = "jmap:A/book/B";
    let mut event = served(1).remove(0);
    event.calendar = cal.into();
    event.href = "jmap:A/event/E".into();
    event.event.uid = "preview-event".into();
    event.etag.clear();
    let card = StoredCard {
        book: book.into(),
        href: "jmap:A/contact/P".into(),
        card: Card { uid: "preview-contact".into(), name: "Preview Contact".into(), ..Default::default() },
        ..Default::default()
    };
    let preview = JmapPreview {
        calendars: Some((vec![CalendarInfo { id: cal.into(), name: "JMAP Calendar".into(), read_only: true, ..Default::default() }], vec![event])),
        contacts: Some((vec![BookInfo { id: book.into(), name: "JMAP Contacts".into(), read_only: true, ..Default::default() }], vec![card])),
    };
    for _ in 0..2 {
        s.apply(Event::DavSynced {
            account: id.clone(),
            sync: Box::new(DavSync { checked: NOW, jmap_preview: Some(Box::new(preview.clone())), ..Default::default() }),
        });
    }
    assert_eq!(s.pim[&id].events.iter().filter(|e| e.calendar == cal).count(), 1);
    assert_eq!(s.pim[&id].cards.iter().filter(|c| c.book == book).count(), 1);
    assert_eq!(s.pim[&id].default_calendar().map(|c| c.id.as_str()), Some(LOCAL));
    assert!(s.run("event.update", &json!({"uid":"preview-event", "summary":"Changed"})).is_err());
    assert!(s.run("contact.update", &json!({"uid":"preview-contact", "name":"Changed"})).is_err());
    s.apply(Event::DavSynced { account: id.clone(), sync: Box::new(sync(served(1), Vec::new())) });
    assert!(s.pim[&id].events.iter().any(|e| e.calendar == CAL));
    assert!(!s.pim[&id].events.iter().any(|e| e.calendar == cal));
    assert!(s.pim[&id].cards.iter().any(|c| c.book == book));
}

/// A failed DAV pass must not erase its cached home or advance the retry clock,
/// and the successful independent JMAP service still merges its preview.
#[test]
fn unavailable_dav_does_not_block_independent_jmap_contacts() {
    use mailcraft_model::pim::{BookInfo, JmapPreview};
    let mut s = Session::blank();
    let id =
        s.run("account.add", &json!({"email": "ana@example.org", "password": "pw", "jmap": "https://mail.example.org/session"})).unwrap()["account"]
            .as_str()
            .unwrap()
            .to_string();
    s.apply(Event::DavSynced { account: id.clone(), sync: Box::new(sync(served(1), Vec::new())) });
    let home = s.pim[&id].caldav_home.clone();
    let checked = s.pim[&id].dav_checked;
    let book = "jmap:A/book/B";
    let preview = JmapPreview {
        contacts: Some((vec![BookInfo { id: book.into(), name: "JMAP Contacts".into(), read_only: true, ..Default::default() }], Vec::new())),
        ..Default::default()
    };
    s.apply(Event::DavSynced {
        account: id.clone(),
        sync: Box::new(DavSync {
            checked: NOW + 60,
            pass: 1,
            dav_skipped: true,
            homes_kept: true,
            errors: vec!["DAV synchronization: refused".into()],
            jmap_preview: Some(Box::new(preview)),
            ..Default::default()
        }),
    });
    let pim = &s.pim[&id];
    assert_eq!(pim.caldav_home, home);
    assert_eq!(pim.dav_checked, checked);
    assert!(pim.events.iter().any(|e| e.calendar == CAL));
    assert!(pim.books.iter().any(|b| b.id == book));
}

/// The explicit edit command must persist the intent before the worker gets a
/// job, and a blocked intent survives until the user deliberately discards it.
#[test]
fn jmap_edit_commands_persist_and_resolve_blocked_intents() {
    use mailcraft_model::pim::{JmapEditAck, JmapEditStatus, JmapRawService, PIM_DOC, Pim};
    let mut s = Session::open(Some(temp("jmap-edit-queue")), mailcraft_model::dates::Clock::new(NOW, 0));
    let endpoint = "https://mail.example.org/.well-known/jmap";
    let id =
        s.run("account.add", &json!({"email":"ana@example.org","password":"pw","jmap":endpoint})).unwrap()["account"].as_str().unwrap().to_owned();
    let login = s.account(&id).unwrap().config.username.clone();
    s.pim_mut(&id).jmap_raw.contacts = Some(JmapRawService {
        endpoint: endpoint.into(),
        login,
        principal: "ana@example.org".into(),
        account: "P".into(),
        state: "s0".into(),
        objects: std::collections::BTreeMap::from([("person".into(), json!({"id":"person","uid":"person-uid","name":{"full":"Before"}}))]),
        writable_ids: std::collections::BTreeSet::from(["person".into()]),
    });
    let args = json!({"account":id,"objectId":"person","field":"contactName","value":"After"});
    assert_eq!(s.run("pim.jmapEdit", &args).unwrap()["queued"], true);
    let persisted: Pim = s.store.as_ref().unwrap().load_account_doc(&id, PIM_DOC).unwrap();
    assert_eq!(persisted.jmap_edits, s.pim[&id].jmap_edits);
    assert_eq!(s.run("pim.jmapEdits", &json!({"account":id})).unwrap()["edits"][0]["status"], "pending");
    assert!(s.run("pim.jmapDiscardEdit", &args).is_err(), "an in-flight edit cannot be cancelled");
    assert!(s.run("pim.jmapEdit", &args).is_err(), "one unresolved edit per object");
    let edit = persisted.jmap_edits[0].clone();
    s.apply(Event::DavSynced {
        account: id.clone(),
        sync: Box::new(DavSync {
            checked: NOW,
            pass: 1,
            jmap_edit_acks: vec![JmapEditAck { edit, status: Some(JmapEditStatus::Conflict) }],
            ..Default::default()
        }),
    });
    assert_eq!(s.run("pim.jmapEdits", &json!({"account":id})).unwrap()["edits"][0]["status"], "conflict");
    assert_eq!(s.run("pim.jmapDiscardEdit", &args).unwrap()["discarded"], true);
    let persisted: Pim = s.store.as_ref().unwrap().load_account_doc(&id, PIM_DOC).unwrap();
    assert!(persisted.jmap_edits.is_empty());
}

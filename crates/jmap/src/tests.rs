use super::*;
use crate::client::{expand, template_url};

#[test]
fn session_urls_dates_and_keywords() {
    assert_eq!(session_url("jmap.example.com"), "https://jmap.example.com/.well-known/jmap");
    assert_eq!(session_url("https://api.example.com/"), "https://api.example.com/.well-known/jmap");
    assert_eq!(session_url("https://api.example.com/jmap/session"), "https://api.example.com/jmap/session");
    assert_eq!(utc_date("1970-01-02T00:00:00Z"), Some(86_400));
    assert_eq!(utc_date("2024-05-01T09:30:00.123Z"), utc_date("2024-05-01T09:30:00Z"));
    assert_eq!(utc_date("2024-05-01T11:30:00+02:00"), utc_date("2024-05-01T09:30:00Z"));
    // A sign in a number is not a date (a negative hour or year was taken).
    for bad in ["", "2024-13-01T00:00:00Z", "yesterday", "2024-05-01", "2024-05-01T-1:30:00Z", "-999-05-01T09:30:00Z", "2024-05-01T09:30:00+-1:00"] {
        assert_eq!(utc_date(bad), None, "{bad}");
    }
    let f = keywords(Some(&json!({"$seen": true, "$Flagged": true, "$label1": true, "$draft": false, "bad word": true})));
    assert!(f.seen && f.flagged && !f.draft && f.has("$label1"));
    assert_eq!(flag_keyword(Flag::Deleted), None);
    let base = Url::parse("https://h.example/.well-known/jmap").unwrap();
    assert_eq!(
        template_url(&base, "/download/{accountId}/{blobId}/{name}?type={type}").unwrap(),
        "https://h.example/download/{accountId}/{blobId}/{name}?type={type}"
    );
    assert_eq!(expand("/d/{blobId}/{name}", &[("blobId", "b 1"), ("name", "m.eml")]), "/d/b%201/m.eml");
    assert!(template_url(&base, "http://h.example/upload/{accountId}/").is_err(), "no downgrade");
}

#[test]
fn mailbox_paths() {
    let mb = |id: &str, name: &str, parent: Option<&str>, role: FolderRole| Mailbox {
        id: id.into(),
        name: name.into(),
        parent: parent.map(str::to_string),
        role,
        total: 0,
        unread: 0,
    };
    let boxes = vec![
        mb("1", "Inbox", None, FolderRole::Inbox),
        mb("2", "Projects", None, FolderRole::Other),
        mb("3", "Café", Some("2"), FolderRole::Other),
        mb("4", "Lists", Some("1"), FolderRole::Other),
        mb("5", "a/b", None, FolderRole::Other),
        mb("6", "Loop", Some("7"), FolderRole::Other),
        mb("7", "Back", Some("6"), FolderRole::Other),
        mb("8", "Projects", None, FolderRole::Other),
    ];
    let f = folders("a1", &boxes);
    let paths: Vec<&str> = f.iter().map(|(f, _)| f.path.as_str()).collect();
    assert_eq!(paths[..4], ["INBOX", "Projects", "Projects/Caf&AOk-", "INBOX/Lists"]);
    assert_eq!(utf7::decode(paths[4]), "a∕b", "a slash in a name isn't a level");
    assert!(paths[5].ends_with("Loop") && paths[6].ends_with("Back"), "a parent loop ends: {paths:?}");
    assert_eq!(paths[7], "Projects~8", "duplicate names stay apart");
    // Whichever order the server lists them in, each mailbox keeps its path.
    let by_id = |f: Vec<(Folder, String)>| f.into_iter().map(|(f, id)| (id, f.path)).collect::<BTreeMap<_, _>>();
    let reversed: Vec<Mailbox> = boxes.iter().rev().cloned().collect();
    assert_eq!(by_id(folders("a1", &reversed)), by_id(f.clone()));
    assert_eq!(f[2].0.display_name(), "Café");
    let mut st = State::default();
    let (a, b) = (st.number("M1"), st.number("M2"));
    assert_eq!((a, b, st.number("M1"), st.id(b)), (1, 2, 1, Some("M2")));
    st.prune(&[b].into_iter().collect());
    assert_eq!(st.id(a), None);
    assert_eq!(st.number("M3"), 3, "numbers aren't reused");
}

/// A canned server: the session, then whatever the test hands back per API call.
struct Canned(std::cell::RefCell<Vec<Response>>);

impl Http for Canned {
    async fn send(&self, _req: Request) -> Result<Response> {
        let mut q = self.0.borrow_mut();
        if q.is_empty() { Err(Error::Io("no more answers".into())) } else { Ok(q.remove(0)) }
    }
}

#[test]
fn connect_checks_the_session() {
    let session = json!({
        "capabilities": {"urn:ietf:params:jmap:core": {"maxObjectsInGet": 50}, "urn:ietf:params:jmap:mail": {}},
        "primaryAccounts": {"urn:ietf:params:jmap:mail": "A1"},
        "apiUrl": "/api/", "downloadUrl": "/d/{accountId}/{blobId}", "uploadUrl": "/u/{accountId}/",
    });
    let ok = |v: &Value| Response { status: 200, body: v.to_string().into_bytes() };
    let c = block_on(Client::connect(Canned(vec![ok(&session)].into()), "jmap.example.com", "me", "pw", false)).unwrap();
    assert_eq!(c.api, "https://jmap.example.com/api/");
    assert_eq!(c.authorization(), "Basic bWU6cHc=");
    assert_eq!(c.events_url(), None);
    let refused = block_on(Client::connect(Canned(vec![Response { status: 401, body: Vec::new() }].into()), "h", "me", "x", false));
    assert!(matches!(refused, Err(Error::Auth(_))));
    let no_mail = json!({"capabilities": {}, "apiUrl": "/a"});
    assert!(matches!(block_on(Client::connect(Canned(vec![ok(&no_mail)].into()), "h", "me", "x", true)), Err(Error::Protocol(_))));
    let downgrade = json!({"capabilities": {"urn:ietf:params:jmap:mail": {}}, "primaryAccounts": {"urn:ietf:params:jmap:mail": "A"}, "apiUrl": "http://h/api", "downloadUrl": "/d", "uploadUrl": "/u"});
    assert!(matches!(block_on(Client::connect(Canned(vec![ok(&downgrade)].into()), "h", "me", "x", true)), Err(Error::Tls(_))));
}

/// A canned server that keeps the headers of what it was sent.
struct Heard(std::cell::RefCell<Vec<Response>>, std::cell::RefCell<Vec<Vec<(String, String)>>>);

impl Http for Heard {
    async fn send(&self, req: Request) -> Result<Response> {
        self.1.borrow_mut().push(req.headers);
        let mut q = self.0.borrow_mut();
        if q.is_empty() { Err(Error::Io("no more answers".into())) } else { Ok(q.remove(0)) }
    }
}

/// Issue #457: signed in by what's in front of the server (the site's own sign-in, carried by
/// the browser), no `Authorization` header goes with any request; the session says who it is.
#[test]
fn a_session_signed_in_by_the_site_sends_no_authorization() {
    let session = json!({
        "capabilities": {"urn:ietf:params:jmap:mail": {}},
        "primaryAccounts": {"urn:ietf:params:jmap:mail": "A1"},
        "username": "ana@example.org",
        "apiUrl": "/api/", "downloadUrl": "/d/{accountId}/{blobId}", "uploadUrl": "/u/{accountId}/",
    });
    let ok = |v: &Value| Response { status: 200, body: v.to_string().into_bytes() };
    let heard = Heard(vec![ok(&session), ok(&json!({"blobId": "B1"}))].into(), Default::default());
    let c = block_on(Client::connect_as(heard, "jmap.example.org", String::new())).unwrap();
    assert_eq!((c.authorization(), c.username()), ("", "ana@example.org"));
    assert_eq!(block_on(c.upload(b"Subject: x\r\n\r\n")).unwrap(), "B1");
    let sent = c.http().1.borrow().clone();
    assert_eq!(sent.len(), 2);
    assert!(sent.iter().flatten().all(|(k, _)| !k.eq_ignore_ascii_case("authorization")), "{sent:?}");
    // Signed in with a password, it goes as ever.
    let basic = Heard(vec![ok(&session)].into(), Default::default());
    let c = block_on(Client::connect(basic, "jmap.example.org", "ana", "pw", false)).unwrap();
    assert!(c.http().1.borrow()[0].iter().any(|(k, v)| k == "Authorization" && v.starts_with("Basic ")));
}

/// Gap 8: a draft of a forward names the message it forwards in its own header, which JMAP
/// lists with it; a list entry built without it (as Graph and EWS list drafts) takes it from
/// the draft's source once that's downloaded.
#[test]
fn a_forwards_draft_keeps_its_message() {
    let key = MessageKey { account: "a".into(), folder: "Drafts".into(), validity: 1, uid: 3 };
    let named = "a:7:42:Entwürfe";
    let field = " =?utf-8?Q?forward_a:7:42:Entw=C3=BCrfe?=";
    let e = json!({
        "id": "m3", "size": 120, "keywords": {"$draft": true},
        "headers": [{"name": "Subject", "value": " Fwd: Hi"}, {"name": "X-MailCraft-Source", "value": field}],
    });
    assert_eq!(email_summary(&e, key.clone()).forward_of, named, "listed by JMAP");
    let raw = format!("Subject: Fwd: Hi\r\nX-MailCraft-Source:{field}\r\n\r\nSee below.\r\n");
    let mut listed = Summary { key, subject: "Fwd: Hi".into(), ..Default::default() };
    fill_from_source(&mut listed, raw.as_bytes());
    assert_eq!(listed.forward_of, named, "from its source");
}

/// Mailboxes named alike are told apart by their ids, and the path that makes can be taken too:
/// by a mailbox named so, or by another id that reads the same in a path. Each still has a path
/// of its own, the same one whatever order the server lists them in (two shared one, which of
/// them depending on the order).
#[test]
fn mailboxes_named_alike_never_share_a_path() {
    let named = |id: &str, name: &str| Mailbox { id: id.into(), name: name.into(), parent: None, role: FolderRole::Other, total: 0, unread: 0 };
    let boxes =
        [named("7", "Work"), named("12", "Work"), named("3", "Work~12"), named("a-b", "Work"), named("ab", "Work"), named("x", ""), named("x!", "")];
    let by_id = |boxes: &[Mailbox]| folders("a1", boxes).into_iter().map(|(f, id)| (id, f.path)).collect::<BTreeMap<_, _>>();
    let paths = by_id(&boxes);
    let apart: std::collections::BTreeSet<&String> = paths.values().collect();
    assert_eq!(apart.len(), boxes.len(), "{paths:?}");
    assert_eq!((paths["7"].as_str(), paths["3"].as_str(), paths["ab"].as_str()), ("Work", "Work~12", "Work~ab"), "{paths:?}");
    for turn in 0..boxes.len() {
        let mut other = boxes.to_vec();
        other.rotate_left(turn);
        assert_eq!(by_id(&other), paths);
        other.reverse();
        assert_eq!(by_id(&other), paths);
    }
}

#[test]
#[ignore = "a measurement: cargo test --release -p mailcraft-jmap folders_cost -- --ignored --nocapture"]
fn folders_cost() {
    // 20,000 mailboxes under 200 parents, a tenth of them named as another is.
    let boxes: Vec<Mailbox> = (0..20_000u32)
        .map(|i| Mailbox {
            id: format!("m{i}"),
            name: if i < 200 || i % 10 != 0 { format!("Box {i}") } else { format!("Box {}", i - 200) },
            parent: (i >= 200).then(|| format!("m{}", i % 200)),
            role: FolderRole::Other,
            total: 0,
            unread: 0,
        })
        .collect();
    let t = std::time::Instant::now();
    let f = folders("a1", &boxes);
    println!("MEASURE folders of 20000 mailboxes: {} ms", t.elapsed().as_millis());
    assert_eq!(f.len(), 20_000);
}

/// A change waits in its queue for the network and the sign-in, and for nothing else: what the
/// server refused is given up and said.
#[test]
fn only_the_network_and_the_sign_in_keep_a_change_waiting() {
    let m = || "x".to_string();
    for waits in [Error::Io(m()), Error::Tls(m()), Error::Auth(m()), Error::Closed(m())] {
        assert!(waits.stops_the_queue(), "{waits}");
    }
    let refused = [Error::Protocol(m()), Error::No(m()), Error::Bad(m()), Error::Send(m()), Error::Store(StoreError::Busy { path: m() })];
    for given_up in refused {
        assert!(!given_up.stops_the_queue(), "{given_up}");
    }
}

/// A server can advertise services globally without granting them on every account.
#[test]
fn session_negotiates_services_per_account() {
    const CAL: &str = "urn:ietf:params:jmap:calendars";
    const CONTACTS: &str = "urn:ietf:params:jmap:contacts";
    const SIEVE: &str = "urn:ietf:params:jmap:sieve";
    let session = json!({
        "capabilities": {
            (CORE): {}, (MAIL): {}, (SUBMISSION): {}, (CAL): {"maxCalendarsPerEvent": 5},
            (CONTACTS): {}, (SIEVE): {}, "urn:stalwart:jmap": {"exampleLimit": 10}
        },
        "accounts": {
            "M": {"accountCapabilities": {(MAIL): {}}, "isReadOnly": false},
            "C": {"accountCapabilities": {(CAL): {}, (CONTACTS): {}}, "isReadOnly": false},
            "S": {"accountCapabilities": {(SIEVE): {}}, "isReadOnly": false},
            "Shared": {"accountCapabilities": {(CAL): {}}, "isReadOnly": true}
        },
        "primaryAccounts": {(MAIL): "M", (CAL): "C", (CONTACTS): "C", (SIEVE): "S", (SUBMISSION): "M"},
        "apiUrl": "/api/", "downloadUrl": "/d/{accountId}/{blobId}", "uploadUrl": "/u/{accountId}/"
    });
    let answer = |v: Value| Response { status: 200, body: v.to_string().into_bytes() };
    let reply = |method: &str, account: &str, id: &str| {
        answer(json!({"methodResponses": [[method, {"accountId": account, "list": [{"id": id}], "state": "1"}, "c0"]]}))
    };
    struct Recorded(std::cell::RefCell<Vec<Response>>, std::cell::RefCell<Vec<Request>>);
    impl Http for Recorded {
        async fn send(&self, req: Request) -> Result<Response> {
            self.1.borrow_mut().push(req);
            let mut replies = self.0.borrow_mut();
            if replies.is_empty() { Err(Error::Io("unexpected request".into())) } else { Ok(replies.remove(0)) }
        }
    }
    let http = Recorded(
        vec![
            answer(session.clone()),
            reply("Calendar/get", "Shared", "calendar1"),
            reply("AddressBook/get", "C", "book1"),
            reply("SieveScript/get", "S", "script1"),
            reply("Calendar/get", "M", "unexpected"),
        ]
        .into(),
        Default::default(),
    );
    let client = block_on(Client::connect(http, "https://mail.example.org/jmap/session", "me", "pw", false)).unwrap();
    let caps = client.capabilities();
    assert_eq!(caps.primary(MAIL), Some("M"));
    assert_eq!(caps.primary(CAL), Some("C"));
    assert_eq!(caps.primary(SIEVE), Some("S"));
    assert_eq!(caps.primary(SUBMISSION), None);
    assert!(!client.submission);
    assert!(caps.account("M", CAL).is_none());
    assert_eq!(caps.is_read_only("Shared"), Some(true));
    assert_eq!(caps.is_read_only("missing"), None);
    assert_eq!(caps.accounts_for(CAL).collect::<Vec<_>>(), ["C", "Shared"]);
    assert!(caps.advertised().any(|c| c == "urn:stalwart:jmap"));
    assert_eq!(caps.server(CAL).and_then(|v| v.get("maxCalendarsPerEvent")).and_then(Value::as_u64), Some(5));
    // No HTTP call is issued for a capability not granted to this account.
    assert!(matches!(block_on(client.calendars("M")), Err(Error::No(_))));
    assert_eq!(client.http().1.borrow().len(), 1);
    assert_eq!(block_on(client.calendars("Shared")).unwrap()[0]["id"], "calendar1");
    assert_eq!(block_on(client.address_books("C")).unwrap()[0]["id"], "book1");
    assert_eq!(block_on(client.sieve_scripts("S")).unwrap()[0]["id"], "script1");
    assert!(matches!(block_on(client.calendars("C")), Err(Error::Protocol(_))));
    let requests = client.http().1.borrow();
    for (index, capability, method, account) in
        [(1, CAL, "Calendar/get", "Shared"), (2, CONTACTS, "AddressBook/get", "C"), (3, SIEVE, "SieveScript/get", "S")]
    {
        let body: Value = serde_json::from_slice(&requests[index].body).unwrap();
        assert_eq!(body["using"], json!([CORE, capability]));
        assert_eq!(body["methodCalls"][0][0], method);
        assert_eq!(body["methodCalls"][0][1]["accountId"], account);
    }
    // A real Session with explicit accounts must not select a primary mail account
    // that does not grant mail.
    let mut invalid = session;
    invalid["primaryAccounts"][MAIL] = json!("C");
    let result = block_on(Client::connect(Canned(vec![answer(invalid)].into()), "mail.example.org", "me", "pw", false));
    assert!(matches!(result, Err(Error::Protocol(_))));
}

/// A legacy Session without account details can still read mail, but may not opt in to
/// a new collaboration service from global advertisement alone.
#[test]
fn incomplete_session_does_not_grant_new_services() {
    let session = json!({
        "capabilities": {(CORE): {}, (MAIL): {}, "urn:ietf:params:jmap:contacts": {}},
        "primaryAccounts": {(MAIL): "M", "urn:ietf:params:jmap:contacts": "M"},
        "apiUrl": "/api/", "downloadUrl": "/d/{accountId}/{blobId}", "uploadUrl": "/u/{accountId}/"
    });
    let client = block_on(Client::connect(
        Canned(vec![Response { status: 200, body: session.to_string().into_bytes() }].into()),
        "mail.example.org",
        "me",
        "pw",
        false,
    ))
    .unwrap();
    assert_eq!(client.capabilities().primary("urn:ietf:params:jmap:contacts"), None);
    assert!(matches!(block_on(client.address_books("M")), Err(Error::No(_))));
}

fn collaboration_session(capability: &str, max_get: u32) -> Response {
    let v = json!({
        "capabilities": {(CORE): {"maxObjectsInGet": max_get}, (MAIL): {}, (capability): {}},
        "accounts": {
            "M": {"accountCapabilities": {(MAIL): {}}, "isReadOnly": false},
            "P": {"accountCapabilities": {(capability): {}}, "isReadOnly": true}
        },
        "primaryAccounts": {(MAIL): "M", (capability): "P"},
        "apiUrl": "/api/", "downloadUrl": "/d/{accountId}/{blobId}", "uploadUrl": "/u/{accountId}/"
    });
    Response { status: 200, body: v.to_string().into_bytes() }
}

fn collaboration_reply(method: &str, arguments: Value) -> Response {
    let v = json!({"methodResponses": [[method, arguments, "c0"]]});
    Response { status: 200, body: v.to_string().into_bytes() }
}

#[test]
fn collaboration_snapshot_reads_short_pages_and_keeps_raw_properties() {
    for (capability, query, get, calendar) in [
        ("urn:ietf:params:jmap:calendars", "CalendarEvent/query", "CalendarEvent/get", true),
        ("urn:ietf:params:jmap:contacts", "ContactCard/query", "ContactCard/get", false),
    ] {
        let q = |position, ids: Value| collaboration_reply(query, json!({"accountId": "P", "queryState": "q1", "position": position, "ids": ids}));
        let g = |id: &str| {
            collaboration_reply(
                get,
                json!({"accountId": "P", "state": "s1", "notFound": [], "list": [{"id": id, "unknownExtension": {"kept": true}}]}),
            )
        };
        let http = Canned(
            vec![collaboration_session(capability, 2), q(0, json!(["one"])), g("one"), q(1, json!(["two"])), g("two"), q(2, json!([]))].into(),
        );
        let client = block_on(Client::connect(http, "mail.example.org", "me", "pw", false)).unwrap();
        let snapshot = if calendar { block_on(client.calendar_events("P")) } else { block_on(client.contact_cards("P")) }.unwrap();
        assert_eq!(snapshot.query_state, "q1");
        assert_eq!(snapshot.state.as_deref(), Some("s1"));
        assert_eq!(snapshot.objects.len(), 2);
        assert_eq!(snapshot.objects[0]["id"], "one");
        assert_eq!(snapshot.objects[1]["unknownExtension"]["kept"], true);
        assert!(client.http().0.borrow().is_empty());
    }
}

#[test]
fn collaboration_snapshot_rejects_partial_or_changing_results() {
    const CAP: &str = "urn:ietf:params:jmap:contacts";
    let query = |position, state: &str, ids: Value| {
        collaboration_reply(
            "ContactCard/query",
            json!({
                "accountId": "P", "queryState": state, "position": position, "ids": ids
            }),
        )
    };
    let get = |state: &str, list: Value, missing: Value| {
        collaboration_reply(
            "ContactCard/get",
            json!({
                "accountId": "P", "state": state, "list": list, "notFound": missing
            }),
        )
    };
    let start = || query(0, "q1", json!(["one"]));
    let first = || get("s1", json!([{"id": "one"}]), json!([]));
    let cases = [
        vec![start(), get("s1", json!([]), json!(["one"]))],
        vec![start(), get("s1", json!([]), json!([]))],
        vec![start(), get("s1", json!([{"id": "another"}]), json!([]))],
        vec![start(), first(), query(1, "q1", json!(["one"]))],
        vec![start(), first(), query(1, "q2", json!([]))],
        vec![start(), first(), query(1, "q1", json!(["two"])), get("s2", json!([{"id": "two"}]), json!([]))],
        vec![query(1, "q1", json!([]))],
    ];
    for replies in cases {
        let mut responses = vec![collaboration_session(CAP, 2)];
        responses.extend(replies);
        let client = block_on(Client::connect(Canned(responses.into()), "mail.example.org", "me", "pw", false)).unwrap();
        assert!(matches!(block_on(client.contact_cards("P")), Err(Error::Protocol(_) | Error::Closed(_))));
        assert!(client.http().0.borrow().is_empty());
    }
    let client = block_on(Client::connect(
        Canned(vec![collaboration_session(CAP, 2), query(0, "q1", json!([]))].into()),
        "mail.example.org",
        "me",
        "pw",
        false,
    ))
    .unwrap();
    let empty = block_on(client.contact_cards("P")).unwrap();
    assert!(empty.objects.is_empty());
    assert_eq!(empty.state, None);
    assert_eq!(empty.query_state, "q1");
}

#[test]
fn complete_calendar_preview_maps_objects_and_rejects_unknown_memberships() {
    use mailcraft_model::zone::Zone;
    const CAP: &str = "urn:ietf:params:jmap:calendars";
    for membership in ["C", "unknown"] {
        let answers = vec![
            collaboration_session(CAP, 2),
            collaboration_reply(
                "Calendar/get",
                json!({
                    "accountId": "P", "list": [{"id":"C","name":"Work"}], "state":"c1"
                }),
            ),
            collaboration_reply(
                "CalendarEvent/query",
                json!({
                    "accountId":"P", "queryState":"q1", "position":0, "ids":["E"]
                }),
            ),
            collaboration_reply(
                "CalendarEvent/get",
                json!({
                    "accountId":"P", "state":"s1", "notFound":[],
                    "list":[{"id":"E","uid":"event-1","calendarIds":{(membership):true},
                        "start":"2026-12-10T09:00:00","duration":"PT1H","title":"Meeting","timeZone":"UTC"}]
                }),
            ),
            collaboration_reply(
                "CalendarEvent/query",
                json!({
                    "accountId":"P", "queryState":"q1", "position":1, "ids":[]
                }),
            ),
        ];
        let client = block_on(Client::connect(Canned(answers.into()), "mail.example.org", "me", "pw", false)).unwrap();
        let result = block_on(crate::pim::read_calendar_preview(&client, "P", Zone::default()));
        if membership == "unknown" {
            assert!(matches!(result, Err(Error::Protocol(_))));
        } else {
            let (calendars, events) = result.unwrap();
            assert!(calendars[0].read_only);
            assert_eq!(events[0].calendar, calendars[0].id);
            assert_eq!(events[0].href, "jmap:P/event/E");
            assert_eq!(events[0].event.summary, "Meeting");
            assert!(!events[0].dirty);
        }
    }
}

#[test]
fn complete_contacts_preview_maps_primary_book_and_contact() {
    const CAP: &str = "urn:ietf:params:jmap:contacts";
    let answers = vec![
        collaboration_session(CAP, 2),
        collaboration_reply(
            "AddressBook/get",
            json!({
                "accountId":"P","list":[{"id":"B","name":"People"}],"state":"b1"
            }),
        ),
        collaboration_reply(
            "ContactCard/query",
            json!({
                "accountId":"P","queryState":"q1","position":0,"ids":["P1"]
            }),
        ),
        collaboration_reply(
            "ContactCard/get",
            json!({
                "accountId":"P","state":"s1","notFound":[],
                "list":[{"id":"P1","uid":"person-1","addressBookIds":{"B":true},
                    "name":{"full":"Ada Example"},"emails":{"e":{"address":"ada@example.org"}}}]
            }),
        ),
        collaboration_reply(
            "ContactCard/query",
            json!({
                "accountId":"P","queryState":"q1","position":1,"ids":[]
            }),
        ),
    ];
    let client = block_on(Client::connect(Canned(answers.into()), "mail.example.org", "me", "pw", false)).unwrap();
    let (books, cards) = block_on(crate::pim::read_contact_preview(&client, "P")).unwrap();
    assert!(books[0].read_only);
    assert_eq!(cards[0].book, books[0].id);
    assert_eq!(cards[0].href, "jmap:P/contact/P1");
    assert_eq!(cards[0].card.emails[0].value, "ada@example.org");
    assert!(!cards[0].dirty);
}

/// Record exact requests as well as replies for the state-aware collaboration APIs.
struct ServiceHttp(std::cell::RefCell<Vec<Response>>, std::cell::RefCell<Vec<Request>>);
impl Http for ServiceHttp {
    async fn send(&self, req: Request) -> Result<Response> {
        self.1.borrow_mut().push(req);
        let mut replies = self.0.borrow_mut();
        if replies.is_empty() { Err(Error::Io("unexpected service request".into())) } else { Ok(replies.remove(0)) }
    }
}

fn service_client(cap: &str, writable: Option<bool>, replies: Vec<Response>) -> Client<ServiceHttp> {
    let mut session = collaboration_session(cap, 2);
    let mut value: Value = serde_json::from_slice(&session.body).unwrap();
    if let Some(writable) = writable {
        value["accounts"]["P"]["isReadOnly"] = json!(!writable);
    } else {
        value["accounts"]["P"].as_object_mut().unwrap().remove("isReadOnly");
    }
    value["capabilities"][CORE]["maxObjectsInSet"] = json!(2);
    session.body = value.to_string().into_bytes();
    let mut responses = vec![session];
    responses.extend(replies);
    block_on(Client::connect(ServiceHttp(responses.into(), Default::default()), "mail.example.org", "me", "pw", false)).unwrap()
}

fn object(value: Value) -> Map<String, Value> {
    value.as_object().unwrap().clone()
}

#[test]
fn collaboration_writes_are_conditional_and_use_only_explicit_patch_paths() {
    for (cap, name, kind) in [
        ("urn:ietf:params:jmap:calendars", "CalendarEvent/set", ServiceKind::Event),
        ("urn:ietf:params:jmap:contacts", "ContactCard/set", ServiceKind::Contact),
        ("urn:ietf:params:jmap:calendars", "Calendar/set", ServiceKind::Calendar),
        ("urn:ietf:params:jmap:contacts", "AddressBook/set", ServiceKind::AddressBook),
    ] {
        let c = service_client(
            cap,
            Some(true),
            vec![
                collaboration_reply(name, json!({"accountId":"P","oldState":"s0","newState":"s1","created":{"new":{"id":"E"}}})),
                collaboration_reply(name, json!({"accountId":"P","oldState":"s1","newState":"s2","updated":{"E":null}})),
                collaboration_reply(name, json!({"accountId":"P","oldState":"s2","newState":"s3","destroyed":["E"]})),
            ],
        );
        let data = object(json!({"name":"Example"}));
        let patch = object(json!({"name/full":"Changed"}));
        for (old, new, operation) in [
            ("s0", "s1", ServiceMutation::Create(data.clone())),
            ("s1", "s2", ServiceMutation::Patch { id: "E".into(), patch: patch.clone() }),
            ("s2", "s3", ServiceMutation::Destroy("E".into())),
        ] {
            assert_eq!(
                block_on(c.mutate_service(kind, "P", old, operation)).unwrap(),
                MutationOutcome::Applied { new_state: new.into(), id: "E".into() }
            );
        }
        let requests = c.http().1.borrow();
        let body = |i: usize| serde_json::from_slice::<Value>(&requests[i].body).unwrap();
        assert_eq!(body(1)["using"], json!([CORE, cap]));
        assert_eq!(body(1)["methodCalls"][0][0], name);
        assert_eq!(body(1)["methodCalls"][0][1], json!({"accountId":"P","ifInState":"s0","create":{"new":data}}));
        assert_eq!(body(2)["methodCalls"][0][1], json!({"accountId":"P","ifInState":"s1","update":{"E":patch}}));
        assert_eq!(body(3)["methodCalls"][0][1], json!({"accountId":"P","ifInState":"s2","destroy":["E"]}));
    }
}

#[test]
fn collaboration_writes_reject_unsafe_paths_permissions_and_stale_state() {
    const CAP: &str = "urn:ietf:params:jmap:contacts";
    let patch = || ServiceMutation::Patch { id: "E".into(), patch: object(json!({"name/full":"Changed"})) };
    for writable in [None, Some(false)] {
        let c = service_client(CAP, writable, vec![]);
        assert!(matches!(block_on(c.mutate_service(ServiceKind::Contact, "P", "s1", patch())), Err(Error::No(_))));
        assert_eq!(c.http().1.borrow().len(), 1);
    }
    let c = service_client(CAP, Some(true), vec![]);
    for invalid in [json!({"uid":"changed"}), json!({"id":"changed"}), json!({"name":{},"name/full":"x"}), json!({"name/~2":"x"}), json!({})] {
        assert!(matches!(
            block_on(c.mutate_service(ServiceKind::Contact, "P", "s1", ServiceMutation::Patch { id: "E".into(), patch: object(invalid) })),
            Err(Error::Bad(_))
        ));
    }
    assert!(matches!(block_on(c.mutate_service(ServiceKind::Contact, "P", "", patch())), Err(Error::Bad(_))));
    assert_eq!(c.http().1.borrow().len(), 1);
    let c = service_client(
        CAP,
        Some(true),
        vec![
            collaboration_reply("error", json!({"type":"stateMismatch"})),
            collaboration_reply("ContactCard/set", json!({"accountId":"P","oldState":"s1","newState":"s1","notUpdated":{"E":{"type":"forbidden"}}})),
            collaboration_reply("ContactCard/set", json!({"accountId":"P","oldState":"s1","newState":"s2","updated":{"another":null}})),
            collaboration_reply("CalendarEvent/set", json!({"accountId":"P","oldState":"s1","newState":"s2","updated":{"E":null}})),
        ],
    );
    assert_eq!(block_on(c.mutate_service(ServiceKind::Contact, "P", "s1", patch())).unwrap(), MutationOutcome::StateMismatch);
    assert!(matches!(block_on(c.mutate_service(ServiceKind::Contact, "P", "s1", patch())), Err(Error::No(_))));
    for _ in 0..2 {
        assert!(matches!(block_on(c.mutate_service(ServiceKind::Contact, "P", "s1", patch())), Err(Error::Protocol(_))));
    }
    assert!(c.http().0.borrow().is_empty());
}

#[test]
fn collaboration_changes_normalize_overlaps_and_report_reset() {
    const CAP: &str = "urn:ietf:params:jmap:calendars";
    let c = service_client(
        CAP,
        Some(false),
        vec![
            collaboration_reply(
                "CalendarEvent/changes",
                json!({"accountId":"P","oldState":"s0","newState":"mid","hasMoreChanges":true,
            "created":["a","gone"],"updated":["a","b","gone"],"destroyed":["gone"]}),
            ),
            collaboration_reply(
                "CalendarEvent/changes",
                json!({"accountId":"P","oldState":"mid","newState":"s1","hasMoreChanges":false,
            "created":[],"updated":["c"],"destroyed":[]}),
            ),
            collaboration_reply("error", json!({"type":"cannotCalculateChanges"})),
            collaboration_reply(
                "CalendarEvent/changes",
                json!({"accountId":"P","oldState":"s1","newState":"s1","hasMoreChanges":true,
            "created":[],"updated":[],"destroyed":[]}),
            ),
        ],
    );
    let first = block_on(c.service_changes(ServiceKind::Event, "P", "s0", 10)).unwrap();
    assert_eq!(
        first,
        ChangeOutcome::Page(ChangePage {
            old_state: "s0".into(),
            new_state: "mid".into(),
            has_more: true,
            created: vec!["a".into()],
            updated: vec!["b".into()],
            destroyed: vec!["gone".into()]
        })
    );
    let second = block_on(c.service_changes(ServiceKind::Event, "P", "mid", 10)).unwrap();
    assert_eq!(
        second,
        ChangeOutcome::Page(ChangePage {
            old_state: "mid".into(),
            new_state: "s1".into(),
            has_more: false,
            created: vec![],
            updated: vec!["c".into()],
            destroyed: vec![]
        })
    );
    assert_eq!(block_on(c.service_changes(ServiceKind::Event, "P", "expired", 10)).unwrap(), ChangeOutcome::ResetRequired);
    assert!(matches!(block_on(c.service_changes(ServiceKind::Event, "P", "s1", 10)), Err(Error::Protocol(_))));
    let requests = c.http().1.borrow();
    let body: Value = serde_json::from_slice(&requests[2].body).unwrap();
    assert_eq!(body["methodCalls"][0][1], json!({"accountId":"P","sinceState":"mid","maxChanges":10}));
}

#[test]
fn targeted_collaboration_get_validates_ids_and_can_read_empty_state() {
    const CAP: &str = "urn:ietf:params:jmap:contacts";
    let c = service_client(
        CAP,
        Some(false),
        vec![
            collaboration_reply("ContactCard/get", json!({"accountId":"P","state":"s0","list":[],"notFound":[]})),
            collaboration_reply(
                "ContactCard/get",
                json!({"accountId":"P","state":"s1","list":[{"id":"a","extension":{"keep":true}}],"notFound":["b"]}),
            ),
            collaboration_reply("ContactCard/get", json!({"accountId":"P","state":"s1","list":[],"notFound":[]})),
        ],
    );
    let empty = block_on(c.service_get(ServiceKind::Contact, "P", &[])).unwrap();
    assert_eq!(empty.state, "s0");
    assert!(empty.objects.is_empty());
    let ids = vec!["a".into(), "b".into()];
    let read = block_on(c.service_get(ServiceKind::Contact, "P", &ids)).unwrap();
    assert_eq!(read.state, "s1");
    assert_eq!(read.not_found, ["b"]);
    assert_eq!(read.objects[0]["extension"]["keep"], true);
    assert!(matches!(block_on(c.service_get(ServiceKind::Contact, "P", &ids)), Err(Error::Protocol(_))));
    assert!(matches!(block_on(c.service_get(ServiceKind::Contact, "P", &["a".into(), "a".into()])), Err(Error::Bad(_))));
    assert_eq!(c.http().1.borrow().len(), 4);
}

fn raw_contact_cache() -> mailcraft_model::pim::JmapRawService {
    mailcraft_model::pim::JmapRawService {
        endpoint: "https://mail.example.org/.well-known/jmap".into(),
        login: "me".into(),
        principal: String::new(),
        account: "P".into(),
        state: "s0".into(),
        objects: BTreeMap::from([("a".into(), json!({"id":"a","extension":{"preserve":true}})), ("gone".into(), json!({"id":"gone"}))]),
        writable_ids: Default::default(),
    }
}

fn contact_get(state: &str, list: Value, missing: Value) -> Response {
    collaboration_reply("ContactCard/get", json!({"accountId":"P","state":state,"list":list,"notFound":missing}))
}

fn contact_changes(old: &str, new: &str, more: bool, created: Value, updated: Value, destroyed: Value) -> Response {
    collaboration_reply(
        "ContactCard/changes",
        json!({"accountId":"P","oldState":old,"newState":new,
        "hasMoreChanges":more,"created":created,"updated":updated,"destroyed":destroyed}),
    )
}

#[test]
fn raw_pim_delta_fetches_only_changed_objects_and_preserves_extensions() {
    const CAP: &str = "urn:ietf:params:jmap:contacts";
    let old = raw_contact_cache();
    let c = service_client(
        CAP,
        Some(false),
        vec![
            contact_changes("s0", "mid", true, json!(["b"]), json!([]), json!(["gone"])),
            contact_changes("mid", "s1", false, json!(["c"]), json!(["b"]), json!([])),
            contact_get("s1", json!([{"id":"b","name":{"full":"B"}},{"id":"c"}]), json!([])),
            contact_get("s1", json!([]), json!([])),
        ],
    );
    let next = block_on(c.refresh_pim_objects(ServiceKind::Contact, &old.endpoint, &old.login, "P", Some(&old))).unwrap();
    assert_eq!(next.state, "s1");
    assert_eq!(next.objects.keys().map(String::as_str).collect::<Vec<_>>(), ["a", "b", "c"]);
    assert_eq!(next.objects["a"], old.objects["a"]);
    assert_eq!(old.state, "s0");
    assert!(old.objects.contains_key("gone"));
    let requests = c.http().1.borrow();
    let body: Value = serde_json::from_slice(&requests[3].body).unwrap();
    assert_eq!(body["methodCalls"][0][1]["ids"], json!(["b", "c"]));
    assert_eq!(requests.len(), 5);
}

#[test]
fn raw_pim_rebootstraps_after_expiry_or_scope_change_even_when_empty() {
    const CAP: &str = "urn:ietf:params:jmap:contacts";
    let old = raw_contact_cache();
    for expired in [true, false] {
        let endpoint = if expired { old.endpoint.as_str() } else { "https://new.example.org/jmap" };
        let mut replies = Vec::new();
        if expired {
            replies.push(collaboration_reply("error", json!({"type":"cannotCalculateChanges"})));
        }
        replies.extend([
            contact_get("new", json!([]), json!([])),
            collaboration_reply("ContactCard/query", json!({"accountId":"P","position":0,"queryState":"q","ids":[]})),
            contact_get("new", json!([]), json!([])),
        ]);
        let c = service_client(CAP, Some(false), replies);
        let next = block_on(c.refresh_pim_objects(ServiceKind::Contact, endpoint, &old.login, "P", Some(&old))).unwrap();
        assert_eq!(next.state, "new");
        assert_eq!(next.endpoint, endpoint);
        assert!(next.objects.is_empty());
        assert!(c.http().0.borrow().is_empty());
    }
}

#[test]
fn raw_pim_delta_does_not_advance_when_server_changes_during_reads() {
    const CAP: &str = "urn:ietf:params:jmap:contacts";
    let old = raw_contact_cache();
    for (state, list, missing) in [("other", json!([{"id":"b"}]), json!([])), ("s1", json!([]), json!(["b"]))] {
        let c = service_client(
            CAP,
            Some(false),
            vec![contact_changes("s0", "s1", false, json!(["b"]), json!([]), json!([])), contact_get(state, list, missing)],
        );
        assert!(matches!(block_on(c.refresh_pim_objects(ServiceKind::Contact, &old.endpoint, &old.login, "P", Some(&old))), Err(Error::Closed(_))));
        assert_eq!(old.state, "s0");
        assert!(!old.objects.contains_key("b"));
    }
    let c = service_client(
        CAP,
        Some(false),
        vec![contact_changes("s0", "s1", false, json!([]), json!([]), json!(["gone"])), contact_get("s2", json!([]), json!([]))],
    );
    assert!(matches!(block_on(c.refresh_pim_objects(ServiceKind::Contact, &old.endpoint, &old.login, "P", Some(&old))), Err(Error::Closed(_))));
    assert!(old.objects.contains_key("gone"));
}

fn writable_book_reply(writable: bool) -> Response {
    collaboration_reply(
        "AddressBook/get",
        json!({"accountId":"P","list":[{"id":"B","myRights":{"mayWrite":writable}}],"state":"books","notFound":[]}),
    )
}

#[test]
fn queued_text_edit_reconciles_before_writing_and_never_replaces_the_name_object() {
    use mailcraft_model::pim::{JmapEdit, JmapEditField, JmapEditStatus};
    const CAP: &str = "urn:ietf:params:jmap:contacts";
    let mut raw = raw_contact_cache();
    raw.objects.insert(
        "a".into(),
        json!({"id":"a","uid":"person","addressBookIds":{"B":true},"name":{"full":"Before","components":[{"kind":"given","value":"Ada"}]}}),
    );
    let edit = JmapEdit::from_raw(&raw, "a", JmapEditField::ContactName, "After".into()).unwrap();
    let get = |value: &str| {
        contact_get("current", json!([{"id":"a","uid":"person","addressBookIds":{"B":true},"name":{"full":value,"x:unknown":1}}]), json!([]))
    };
    let c = service_client(
        CAP,
        Some(true),
        vec![
            get("Before"),
            writable_book_reply(true),
            collaboration_reply("ContactCard/set", json!({"accountId":"P","oldState":"current","newState":"next","updated":{"a":null}})),
        ],
    );
    let ack = block_on(c.deliver_pim_edit(&raw.endpoint, &raw.login, &edit)).unwrap().unwrap();
    assert_eq!(ack.edit, edit);
    assert_eq!(ack.status, None);
    let requests = c.http().1.borrow();
    let body: Value = serde_json::from_slice(&requests[3].body).unwrap();
    assert_eq!(body["methodCalls"][0][1], json!({"accountId":"P","ifInState":"current","update":{"a":{"name/full":"After"}}}));
    for (value, status) in [("After", None), ("Other", Some(JmapEditStatus::Conflict))] {
        let c = service_client(CAP, Some(true), vec![get(value)]);
        assert_eq!(block_on(c.deliver_pim_edit(&raw.endpoint, &raw.login, &edit)).unwrap().unwrap().status, status);
        assert_eq!(c.http().1.borrow().len(), 2);
    }
    let c = service_client(
        CAP,
        Some(true),
        vec![get("Before"), writable_book_reply(true), collaboration_reply("error", json!({"type":"stateMismatch"}))],
    );
    assert!(block_on(c.deliver_pim_edit(&raw.endpoint, &raw.login, &edit)).unwrap().is_none());
    let c = service_client(CAP, Some(true), vec![get("Before"), writable_book_reply(false)]);
    assert_eq!(block_on(c.deliver_pim_edit(&raw.endpoint, &raw.login, &edit)).unwrap().unwrap().status, Some(JmapEditStatus::Refused));
    assert_eq!(c.http().1.borrow().len(), 3, "no set without collection write permission");
    let c = service_client(CAP, Some(true), vec![]);
    assert_eq!(
        block_on(c.deliver_pim_edit("https://other.example.org/jmap", &raw.login, &edit)).unwrap().unwrap().status,
        Some(JmapEditStatus::ScopeChanged)
    );
    assert_eq!(c.http().1.borrow().len(), 1);
    let c = service_client(CAP, Some(false), vec![]);
    assert_eq!(block_on(c.deliver_pim_edit(&raw.endpoint, &raw.login, &edit)).unwrap().unwrap().status, Some(JmapEditStatus::Refused));
    assert_eq!(c.http().1.borrow().len(), 1);
}

#[test]
fn queued_text_edit_can_reconcile_a_lost_set_response_without_replaying() {
    use mailcraft_model::pim::{JmapEdit, JmapEditField};
    const CAP: &str = "urn:ietf:params:jmap:contacts";
    let mut raw = raw_contact_cache();
    raw.objects.insert("a".into(), json!({"id":"a","uid":"person","addressBookIds":{"B":true},"name":{"full":"Before"}}));
    let edit = JmapEdit::from_raw(&raw, "a", JmapEditField::ContactName, "After".into()).unwrap();
    // The test transport runs out of replies at /set, simulating a lost response.
    let c = service_client(
        CAP,
        Some(true),
        vec![
            contact_get("s0", json!([{"id":"a","uid":"person","addressBookIds":{"B":true},"name":{"full":"Before"}}]), json!([])),
            writable_book_reply(true),
        ],
    );
    assert!(matches!(block_on(c.deliver_pim_edit(&raw.endpoint, &raw.login, &edit)), Err(Error::Io(_))));
    assert_eq!(c.http().1.borrow().len(), 4);
    let c = service_client(
        CAP,
        Some(true),
        vec![contact_get("s1", json!([{"id":"a","uid":"person","addressBookIds":{"B":true},"name":{"full":"After"}}]), json!([]))],
    );
    assert_eq!(block_on(c.deliver_pim_edit(&raw.endpoint, &raw.login, &edit)).unwrap().unwrap().status, None);
    assert_eq!(c.http().1.borrow().len(), 2, "only Session and /get, no repeated /set");
}

#[test]
fn session_endpoints_must_use_the_approved_origin() {
    let session = json!({
        "capabilities": {(CORE): {}, (MAIL): {}},
        "primaryAccounts": {(MAIL): "A1"},
        "apiUrl": "/api/",
        "downloadUrl": "/d/{accountId}/{blobId}",
        "uploadUrl": "/u/{accountId}/",
        "eventSourceUrl": "/events?types={types}",
    });
    let connect = |v: &Value| {
        block_on(Client::connect(
            Canned(vec![Response { status: 200, body: v.to_string().into_bytes() }].into()),
            "https://mail.example.org/session",
            "me",
            "pw",
            false,
        ))
    };
    for key in ["apiUrl", "downloadUrl", "uploadUrl"] {
        for address in ["https://other.example/path", "//other.example/path", "https://mail.example.org:8443/path", "http://mail.example.org/path"] {
            let mut changed = session.clone();
            changed[key] = json!(address);
            assert!(matches!(connect(&changed), Err(Error::Tls(_))), "{key}: {address}");
        }
    }
    let mut changed = session.clone();
    changed["eventSourceUrl"] = json!("https://other.example/events");
    assert_eq!(connect(&changed).unwrap().events_url(), None);
    changed["apiUrl"] = json!("https://MAIL.example.org:443/api/");
    assert_eq!(connect(&changed).unwrap().api, "https://mail.example.org/api/");
    assert!(connect(&session).unwrap().events_url().is_some());
}

#[test]
fn sieve_blob_and_validation_use_the_service_account_without_storing_scripts() {
    const CAP: &str = "urn:ietf:params:jmap:sieve";
    let script = "keep;\r\n";
    let uploaded = json!({"accountId":"P","blobId":"S1","size":script.len(),"type":"application/sieve"});
    let invalid = json!({"accountId":"P","error":{"type":"invalidSieve","description":"line 1: unknown command"}});
    let c = service_client(
        CAP,
        Some(true),
        vec![
            Response { status: 200, body: script.as_bytes().to_vec() },
            Response { status: 201, body: uploaded.to_string().into_bytes() },
            collaboration_reply("SieveScript/validate", json!({"accountId":"P","error":null})),
            collaboration_reply("SieveScript/validate", invalid),
        ],
    );
    assert_eq!(block_on(c.download_sieve("P", "S0")).unwrap(), script);
    assert_eq!(block_on(c.upload_sieve("P", script)).unwrap(), "S1");
    assert_eq!(block_on(c.validate_sieve("P", "S1")).unwrap(), None);
    assert_eq!(block_on(c.validate_sieve("P", "S1")).unwrap().as_deref(), Some("line 1: unknown command"));
    let requests = c.http().1.borrow();
    assert_eq!(requests[1].method, "GET");
    assert!(requests[1].url.contains("/d/P/S0"));
    assert_eq!(requests[1].max, 1 << 20);
    assert_eq!(requests[2].method, "POST");
    assert!(requests[2].url.contains("/u/P/"));
    assert_eq!(requests[2].body, script.as_bytes());
    assert!(requests[2].headers.iter().any(|(k, v)| k == "Content-Type" && v == "application/sieve"));
    for request in &requests[3..] {
        let body: Value = serde_json::from_slice(&request.body).unwrap();
        assert_eq!(body["using"], json!([CORE, CAP]));
        assert_eq!(body["methodCalls"], json!([["SieveScript/validate", {"accountId":"P","blobId":"S1"}, "c0"]]));
    }
}

#[test]
fn sieve_rejects_ungranted_accounts_invalid_ids_and_read_only_uploads_before_http() {
    const CAP: &str = "urn:ietf:params:jmap:sieve";
    for writable in [None, Some(false)] {
        let c = service_client(CAP, writable, vec![Response { status: 200, body: b"keep;".to_vec() }]);
        assert!(matches!(block_on(c.upload_sieve("P", "keep;")), Err(Error::No(_))));
        assert!(matches!(block_on(c.validate_sieve("P", "S1")), Err(Error::No(_))));
        assert_eq!(c.http().1.borrow().len(), 1);
        assert_eq!(block_on(c.download_sieve("P", "S1")).unwrap(), "keep;");
    }
    let c = service_client(CAP, Some(true), vec![]);
    assert!(matches!(block_on(c.download_sieve("M", "S1")), Err(Error::No(_))));
    assert!(matches!(block_on(c.upload_sieve("M", "keep;")), Err(Error::No(_))));
    assert!(matches!(block_on(c.download_sieve("P", "..")), Err(Error::Bad(_))));
    assert!(matches!(block_on(c.validate_sieve("P", "")), Err(Error::Bad(_))));
    assert!(matches!(block_on(c.upload_sieve("P", "")), Err(Error::Bad(_))));
    assert!(matches!(block_on(c.upload_sieve("P", &"x".repeat((1 << 20) + 1))), Err(Error::Bad(_))));
    assert_eq!(c.http().1.borrow().len(), 1);
}

#[test]
fn sieve_rejects_invalid_blobs_and_malformed_validation_responses() {
    const CAP: &str = "urn:ietf:params:jmap:sieve";
    let c = service_client(
        CAP,
        Some(true),
        vec![
            Response { status: 200, body: vec![0xff] },
            Response { status: 200, body: Vec::new() },
            Response { status: 201, body: json!({"accountId":"M","blobId":"S1","size":5}).to_string().into_bytes() },
            collaboration_reply("SieveScript/validate", json!({"accountId":"M","error":null})),
            collaboration_reply("SieveScript/validate", json!({"accountId":"P"})),
            collaboration_reply("SieveScript/get", json!({"accountId":"P","error":null})),
        ],
    );
    for _ in 0..2 {
        assert!(matches!(block_on(c.download_sieve("P", "S1")), Err(Error::Protocol(_))));
    }
    assert!(matches!(block_on(c.upload_sieve("P", "keep;")), Err(Error::Protocol(_))));
    for _ in 0..3 {
        assert!(matches!(block_on(c.validate_sieve("P", "S1")), Err(Error::Protocol(_))));
    }
}

#[test]
fn sieve_upload_honors_both_negotiated_size_limits() {
    const CAP: &str = "urn:ietf:params:jmap:sieve";
    for (core, sieve) in [(4, 100), (100, 4)] {
        let mut session: Value = serde_json::from_slice(&collaboration_session(CAP, 2).body).unwrap();
        session["accounts"]["P"]["isReadOnly"] = json!(false);
        session["accounts"]["P"]["accountCapabilities"][CAP]["maxSizeScript"] = json!(sieve);
        session["capabilities"][CORE]["maxSizeUpload"] = json!(core);
        let http = ServiceHttp(vec![Response { status: 200, body: session.to_string().into_bytes() }].into(), Default::default());
        let c = block_on(Client::connect(http, "mail.example.org", "me", "pw", false)).unwrap();
        assert!(matches!(block_on(c.upload_sieve("P", "keep;")), Err(Error::Bad(_))));
        assert_eq!(c.http().1.borrow().len(), 1);
    }
}

fn sieve_listing_reply() -> Response {
    collaboration_reply(
        "SieveScript/get",
        json!({"accountId":"P","state":"s0","notFound":[],"list":[{"id":"Managed","name":"managed","blobId":"B1","isActive":true}]}),
    )
}

#[test]
fn sieve_creates_only_inactive_scripts_with_reviewed_state() {
    const CAP: &str = "urn:ietf:params:jmap:sieve";
    let created = json!({"accountId":"P","oldState":"s0","newState":"s1","created":{"new":{"id":"S2","isActive":false}}});
    let c = service_client(CAP, Some(true), vec![sieve_listing_reply(), sieve_listing_reply(), collaboration_reply("SieveScript/set", created)]);
    let listing = block_on(c.sieve_listing("P")).unwrap();
    assert_eq!(listing.state, "s0");
    assert_eq!(listing.scripts.len(), 1);
    assert!(listing.scripts[0].is_active);
    assert_eq!(listing.scripts[0].blob_id, "B1");
    assert_eq!(
        block_on(c.create_sieve("P", &listing.state, "Personal", "B2")).unwrap(),
        MutationOutcome::Applied { new_state: "s1".into(), id: "S2".into() }
    );
    let requests = c.http().1.borrow();
    let body: Value = serde_json::from_slice(&requests[3].body).unwrap();
    assert_eq!(body["using"], json!([CORE, CAP]));
    let args = json!({"accountId":"P","ifInState":"s0","create":{"new":{"name":"Personal","blobId":"B2"}}});
    assert_eq!(body["methodCalls"], json!([["SieveScript/set", args, "c0"]]));
}

#[test]
fn sieve_creation_refuses_stale_state_duplicate_names_and_unsafe_input() {
    const CAP: &str = "urn:ietf:params:jmap:sieve";
    let c = service_client(CAP, Some(true), vec![sieve_listing_reply(), sieve_listing_reply()]);
    assert_eq!(block_on(c.create_sieve("P", "old", "Personal", "B2")).unwrap(), MutationOutcome::StateMismatch);
    assert!(matches!(block_on(c.create_sieve("P", "s0", "managed", "B2")), Err(Error::No(_))));
    for name in ["", "bad\nname", "bad\u{2028}name"] {
        assert!(matches!(block_on(c.create_sieve("P", "s0", name, "B2")), Err(Error::Bad(_))));
    }
    assert!(matches!(block_on(c.create_sieve("P", "", "Personal", "B2")), Err(Error::Bad(_))));
    assert_eq!(c.http().1.borrow().len(), 3);
    let read_only = service_client(CAP, Some(false), vec![]);
    assert!(matches!(block_on(read_only.create_sieve("P", "s0", "Personal", "B2")), Err(Error::No(_))));
    assert_eq!(read_only.http().1.borrow().len(), 1);
}

#[test]
fn sieve_creation_checks_set_errors_and_unexpected_activation() {
    const CAP: &str = "urn:ietf:params:jmap:sieve";
    let rejected = json!({"accountId":"P","oldState":"s0","newState":"s0","notCreated":{"new":{"type":"invalidSieve","description":"line 1"}}});
    let activated = json!({"accountId":"P","oldState":"s0","newState":"s1","created":{"new":{"id":"S2","isActive":true}}});
    let c = service_client(
        CAP,
        Some(true),
        vec![
            sieve_listing_reply(),
            collaboration_reply("error", json!({"type":"stateMismatch"})),
            sieve_listing_reply(),
            collaboration_reply("SieveScript/set", rejected),
            sieve_listing_reply(),
            collaboration_reply("SieveScript/set", activated),
        ],
    );
    assert_eq!(block_on(c.create_sieve("P", "s0", "Personal", "B2")).unwrap(), MutationOutcome::StateMismatch);
    assert!(matches!(block_on(c.create_sieve("P", "s0", "Personal", "B2")), Err(Error::No(message)) if message.contains("line 1")));
    assert!(matches!(block_on(c.create_sieve("P", "s0", "Personal", "B2")), Err(Error::Protocol(_))));
    assert_eq!(c.http().1.borrow().len(), 7);
}

#[test]
fn sieve_listing_rejects_missing_permissions_and_incomplete_objects() {
    const CAP: &str = "urn:ietf:params:jmap:sieve";
    let mut list = json!({"accountId":"P","state":"s0","notFound":[],"list":[{"id":"S1","name":null,"blobId":"B1"}]});
    let incomplete = collaboration_reply("SieveScript/get", list.clone());
    list["list"][0]["isActive"] = json!(false);
    let valid = collaboration_reply("SieveScript/get", list.clone());
    list["notFound"] = json!(["S2"]);
    let partial = collaboration_reply("SieveScript/get", list);
    let c = service_client(CAP, Some(false), vec![incomplete, valid, partial]);
    assert!(matches!(block_on(c.sieve_listing("M")), Err(Error::No(_))));
    assert!(matches!(block_on(c.sieve_listing("P")), Err(Error::Protocol(_))));
    assert_eq!(block_on(c.sieve_listing("P")).unwrap().scripts[0].name, None);
    assert!(matches!(block_on(c.sieve_listing("P")), Err(Error::Protocol(_))));
}

#[test]
fn sieve_creation_respects_negotiated_name_and_count_limits() {
    const CAP: &str = "urn:ietf:params:jmap:sieve";
    let mut session: Value = serde_json::from_slice(&collaboration_session(CAP, 2).body).unwrap();
    session["accounts"]["P"]["isReadOnly"] = json!(false);
    session["accounts"]["P"]["accountCapabilities"][CAP] = json!({"maxSizeScriptName":512,"maxNumberScripts":1});
    let http = ServiceHttp(
        vec![Response { status: 200, body: session.to_string().into_bytes() }, sieve_listing_reply()].into(),
        Default::default(),
    );
    let c = block_on(Client::connect(http, "mail.example.org", "me", "pw", false)).unwrap();
    assert!(matches!(block_on(c.create_sieve("P", "s0", &"é".repeat(257), "B2")), Err(Error::Bad(_))));
    assert!(matches!(block_on(c.create_sieve("P", "s0", "Personal", "B2")), Err(Error::No(message)) if message.contains("overQuota")));
    assert_eq!(c.http().1.borrow().len(), 2);
}

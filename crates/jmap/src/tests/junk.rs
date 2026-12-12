//! Junk classification on JMAP mailbox moves (RFC 8621).

use super::*;

fn mailbox_listing() -> Response {
    collaboration_reply(
        "Mailbox/get",
        json!({"accountId":"M","list":[
            {"id":"I","name":"Inbox","role":"inbox"},
            {"id":"J","name":"Indésirables","role":"junk"},
            {"id":"T","name":"Deleted","role":"trash"},
            {"id":"A","name":"Archive","role":"archive"},
            {"id":"X","name":"Spam","role":null}
        ]}),
    )
}

fn moved() -> Response {
    collaboration_reply("Email/set", json!({"accountId":"M","updated":{"E":null}}))
}

fn move_key(uid: u32, folder: &str) -> MessageKey {
    MessageKey { account: "a".into(), folder: folder.into(), validity: VALIDITY, uid }
}

#[test]
fn junk_moves_set_exclusive_keywords_with_membership_changes() {
    let c = service_client("urn:ietf:params:jmap:sieve", Some(true), vec![mailbox_listing(), moved(), moved()]);
    let mut st = State::default();
    let folders = block_on(list_folders(&c, &mut st, "a")).unwrap();
    let junk = folders.iter().find(|f| f.role == FolderRole::Junk).unwrap().path.clone();
    let uid = st.number("E");
    block_on(apply_remote(&c, &st, &Op::Move { keys: vec![move_key(uid, "INBOX")], to: junk.clone() })).unwrap();
    let keys = vec![move_key(uid, &junk), move_key(uid, "Archive")];
    block_on(apply_remote(&c, &st, &Op::Move { keys, to: "INBOX".into() })).unwrap();
    let requests = c.http().1.borrow();
    let body = |i: usize| serde_json::from_slice::<Value>(&requests[i].body).unwrap();
    assert_eq!(body(2)["using"], json!([CORE, MAIL]));
    assert_eq!(body(2)["methodCalls"][0][0], "Email/set");
    assert_eq!(body(2)["methodCalls"][0][1]["accountId"], "M");
    assert_eq!(
        body(2)["methodCalls"][0][1]["update"],
        json!({"E":{"mailboxIds/I":null,"mailboxIds/J":true,"keywords/$junk":true,"keywords/$notjunk":null}})
    );
    assert_eq!(
        body(3)["methodCalls"][0][1]["update"],
        json!({"E":{"mailboxIds/J":null,"mailboxIds/A":null,"mailboxIds/I":true,"keywords/$junk":null,"keywords/$notjunk":true}})
    );
}

#[test]
fn junk_moves_do_not_guess_roles_or_report_ordinary_filing_as_not_junk() {
    let c = service_client("urn:ietf:params:jmap:sieve", Some(true), vec![mailbox_listing(), moved(), moved(), moved(), moved()]);
    let mut st = State::default();
    let folders = block_on(list_folders(&c, &mut st, "a")).unwrap();
    let junk = folders.iter().find(|f| f.role == FolderRole::Junk).unwrap().path.clone();
    let uid = st.number("E");
    for (from, to) in [("INBOX", "Spam"), (junk.as_str(), "Deleted"), (junk.as_str(), "Archive")] {
        block_on(apply_remote(&c, &st, &Op::Move { keys: vec![move_key(uid, from)], to: to.into() })).unwrap();
    }
    // A reloaded cache knows IDs but must not reuse a previous role listing.
    let mut old: State = serde_json::from_value(serde_json::to_value(&st).unwrap()).unwrap();
    old.numbers = old.ids.iter().map(|(id, number)| (*number, id.clone())).collect();
    block_on(apply_remote(&c, &old, &Op::Move { keys: vec![move_key(uid, "INBOX")], to: junk.clone() })).unwrap();
    block_on(apply_remote(&c, &st, &Op::Move { keys: vec![move_key(uid, &junk)], to: junk })).unwrap();
    let requests = c.http().1.borrow();
    assert_eq!(requests.len(), 6);
    for request in &requests[2..] {
        let body: Value = serde_json::from_slice(&request.body).unwrap();
        let patch = body["methodCalls"][0][1]["update"]["E"].as_object().unwrap();
        assert_eq!(patch.len(), 2);
        assert!(patch.keys().all(|key| key.starts_with("mailboxIds/")));
    }
}

#[test]
fn junk_move_reports_server_refusal() {
    let refused = collaboration_reply("Email/set", json!({"accountId":"M","notUpdated":{"E":{"type":"forbidden"}}}));
    let c = service_client("urn:ietf:params:jmap:sieve", Some(true), vec![mailbox_listing(), refused]);
    let mut st = State::default();
    let folders = block_on(list_folders(&c, &mut st, "a")).unwrap();
    let junk = folders.iter().find(|f| f.role == FolderRole::Junk).unwrap().path.clone();
    let uid = st.number("E");
    let op = Op::Move { keys: vec![move_key(uid, "INBOX")], to: junk };
    assert!(matches!(block_on(apply_remote(&c, &st, &op)), Err(Error::No(message)) if message.contains("forbidden")));
}

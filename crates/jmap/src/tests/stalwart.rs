use super::*;
use crate::stalwart::{CAPABILITY, FilterKind};

const SIEVE: &str = "urn:ietf:params:jmap:sieve";

fn vendor_client(writable: bool, replies: Vec<Response>) -> Client<ServiceHttp> {
    let mut session: Value = serde_json::from_slice(&collaboration_session(CAPABILITY, 100).body).unwrap();
    session["capabilities"][SIEVE] = json!({});
    session["accounts"]["P"]["accountCapabilities"][SIEVE] = json!({});
    session["accounts"]["P"]["isReadOnly"] = json!(!writable);
    session["primaryAccounts"][SIEVE] = json!("P");
    let mut responses = vec![Response { status: 200, body: session.to_string().into_bytes() }];
    responses.extend(replies);
    let http = ServiceHttp(responses.into(), Default::default());
    block_on(Client::connect(http, "mail.example.org", "me", "pw", false)).unwrap()
}

fn filters(method: &str, list: Value) -> Response {
    collaboration_reply(method, json!({"accountId":"P","state":"v1","notFound":[],"list":list}))
}

fn blocked() -> Response {
    filters("x:BlockedSender/get", json!([{"id":"B1","address":"@example.org"}]))
}

fn sieve(name: &str) -> Response {
    let script = json!({"id":"S1","blobId":"Blob","name":name,"isActive":true});
    collaboration_reply("SieveScript/get", json!({"accountId":"P","state":"s1","notFound":[],"list":[script]}))
}

#[test]
fn stalwart_reads_all_three_collections_without_losing_unknown_fields() {
    let rule = json!({"id":"R1","name":"Invoices","position":1,"isEnabled":true,"conditions":{},"actions":{},"future":7});
    let safe = filters("x:SafeSender/get", json!([{"id":"S2","address":"friend@example.org"}]));
    let c = vendor_client(false, vec![filters("x:MailRule/get", json!([rule])), blocked(), safe]);
    assert!(matches!(block_on(c.stalwart_filters("M", FilterKind::Rule)), Err(Error::No(_))));
    assert_eq!(block_on(c.stalwart_filters("P", FilterKind::Rule)).unwrap().objects["R1"]["future"], 7);
    assert_eq!(block_on(c.stalwart_filters("P", FilterKind::BlockedSender)).unwrap().objects["B1"]["address"], "@example.org");
    assert_eq!(block_on(c.stalwart_filters("P", FilterKind::SafeSender)).unwrap().objects["S2"]["address"], "friend@example.org");
    let requests = c.http().1.borrow();
    for (request, method) in requests[1..].iter().zip(["x:MailRule/get", "x:BlockedSender/get", "x:SafeSender/get"]) {
        let body: Value = serde_json::from_slice(&request.body).unwrap();
        assert_eq!(body["using"], json!([CORE, CAPABILITY]));
        assert_eq!(body["methodCalls"], json!([[method, {"accountId":"P","ids":null}, "c0"]]));
    }
}

#[test]
fn stalwart_refuses_personal_active_script_and_requires_consent() {
    let c = vendor_client(true, vec![blocked(), blocked(), sieve("Personal")]);
    let listing = block_on(c.stalwart_filters("P", FilterKind::BlockedSender)).unwrap();
    let change = ServiceMutation::Destroy("B1".into());
    assert!(matches!(block_on(c.change_stalwart_filter(&listing, change.clone(), false)), Err(Error::Bad(_))));
    assert_eq!(c.http().1.borrow().len(), 2);
    assert!(matches!(block_on(c.change_stalwart_filter(&listing, change, true)), Err(Error::No(e)) if e.contains("personal")));
    assert_eq!(c.http().1.borrow().len(), 4);
}

#[test]
fn stalwart_writes_only_the_reviewed_vendor_collection() {
    let made = json!({"accountId":"P","oldState":"v1","newState":"v2","created":{"new":{"id":"B2"}}});
    let c = vendor_client(true, vec![blocked(), blocked(), sieve("managed"), collaboration_reply("x:BlockedSender/set", made)]);
    let listing = block_on(c.stalwart_filters("P", FilterKind::BlockedSender)).unwrap();
    let change = ServiceMutation::Create(json!({"address":"@spam.example"}).as_object().unwrap().clone());
    let outcome = block_on(c.change_stalwart_filter(&listing, change, true)).unwrap();
    assert_eq!(outcome, MutationOutcome::Applied { new_state: "v2".into(), id: "B2".into() });
    let requests = c.http().1.borrow();
    let body: Value = serde_json::from_slice(&requests[4].body).unwrap();
    let args = json!({"accountId":"P","ifInState":"v1","create":{"new":{"address":"@spam.example"}}});
    assert_eq!(body["using"], json!([CORE, CAPABILITY]));
    assert_eq!(body["methodCalls"], json!([["x:BlockedSender/set", args, "c0"]]));
    assert_eq!(requests.len(), 5);
}

#[test]
fn stalwart_rejects_stale_review_and_read_only_writes() {
    let changed = collaboration_reply("x:BlockedSender/get", json!({"accountId":"P","state":"v2","notFound":[],"list":[]}));
    let c = vendor_client(true, vec![blocked(), changed]);
    let listing = block_on(c.stalwart_filters("P", FilterKind::BlockedSender)).unwrap();
    let change = ServiceMutation::Destroy("B1".into());
    assert_eq!(block_on(c.change_stalwart_filter(&listing, change.clone(), true)).unwrap(), MutationOutcome::StateMismatch);
    assert_eq!(c.http().1.borrow().len(), 3);
    let c = vendor_client(false, vec![blocked()]);
    let listing = block_on(c.stalwart_filters("P", FilterKind::BlockedSender)).unwrap();
    assert!(matches!(block_on(c.change_stalwart_filter(&listing, change, true)), Err(Error::No(_))));
    assert_eq!(c.http().1.borrow().len(), 2);
}

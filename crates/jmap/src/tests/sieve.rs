use super::*;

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
    let http = ServiceHttp(vec![Response { status: 200, body: session.to_string().into_bytes() }, sieve_listing_reply()].into(), Default::default());
    let c = block_on(Client::connect(http, "mail.example.org", "me", "pw", false)).unwrap();
    assert!(matches!(block_on(c.create_sieve("P", "s0", &"é".repeat(257), "B2")), Err(Error::Bad(_))));
    assert!(matches!(block_on(c.create_sieve("P", "s0", "Personal", "B2")), Err(Error::No(message)) if message.contains("overQuota")));
    assert_eq!(c.http().1.borrow().len(), 2);
}

fn personal_script() -> SieveScript {
    SieveScript { id: "S2".into(), name: Some("Personal".into()), blob_id: "B2".into(), is_active: false }
}

fn personal_listing(active: bool) -> Response {
    let mut list = vec![json!({"id":"S2","name":"Personal","blobId":"B2","isActive":false})];
    if active {
        list.push(json!({"id":"Managed","name":"managed","blobId":"B1","isActive":true}));
    }
    collaboration_reply("SieveScript/get", json!({"accountId":"P","state":"s0","notFound":[],"list":list}))
}

#[test]
fn sieve_edits_only_the_reviewed_inactive_script() {
    const CAP: &str = "urn:ietf:params:jmap:sieve";
    let updated = json!({"accountId":"P","oldState":"s0","newState":"s1","updated":{"S2":null}});
    let destroyed = json!({"accountId":"P","oldState":"s0","newState":"s1","destroyed":["S2"]});
    let c = service_client(
        CAP,
        Some(true),
        vec![
            personal_listing(false),
            collaboration_reply("SieveScript/set", updated.clone()),
            personal_listing(false),
            collaboration_reply("SieveScript/set", updated),
            personal_listing(false),
            collaboration_reply("SieveScript/set", destroyed),
        ],
    );
    let script = personal_script();
    for edit in [SieveEdit::Rename("Renamed".into()), SieveEdit::ReplaceBlob("B3".into()), SieveEdit::Destroy] {
        assert_eq!(block_on(c.edit_sieve("P", "s0", &script, edit)).unwrap(), MutationOutcome::Applied { new_state: "s1".into(), id: "S2".into() });
    }
    let requests = c.http().1.borrow();
    let args = [
        json!({"accountId":"P","ifInState":"s0","update":{"S2":{"name":"Renamed"}}}),
        json!({"accountId":"P","ifInState":"s0","update":{"S2":{"blobId":"B3"}}}),
        json!({"accountId":"P","ifInState":"s0","destroy":["S2"]}),
    ];
    for (i, expected) in args.into_iter().enumerate() {
        let body: Value = serde_json::from_slice(&requests[2 + 2 * i].body).unwrap();
        assert_eq!(body["using"], json!([CORE, CAP]));
        assert_eq!(body["methodCalls"], json!([["SieveScript/set", expected, "c0"]]));
    }
}

#[test]
fn sieve_edits_refuse_reserved_active_unnamed_and_potentially_included_scripts() {
    const CAP: &str = "urn:ietf:params:jmap:sieve";
    let c = service_client(CAP, Some(true), vec![personal_listing(true)]);
    for name in [Some("MANAGED".into()), Some("vacation".into()), None] {
        let script = SieveScript { name, ..personal_script() };
        assert!(matches!(block_on(c.edit_sieve("P", "s0", &script, SieveEdit::Destroy)), Err(Error::No(_))));
    }
    let active = SieveScript { is_active: true, ..personal_script() };
    assert!(matches!(block_on(c.edit_sieve("P", "s0", &active, SieveEdit::Destroy)), Err(Error::No(_))));
    let script = personal_script();
    assert!(matches!(block_on(c.edit_sieve("P", "s0", &script, SieveEdit::Rename("managed".into()))), Err(Error::Bad(_))));
    assert!(matches!(block_on(c.edit_sieve("P", "s0", &script, SieveEdit::Destroy)), Err(Error::No(_))));
    assert_eq!(c.http().1.borrow().len(), 2);
}

#[test]
fn sieve_edits_require_unchanged_metadata_and_check_mutation_results() {
    const CAP: &str = "urn:ietf:params:jmap:sieve";
    let unexpected = json!({"accountId":"P","oldState":"s0","newState":"s1","updated":{"S2":null,"Managed":{"isActive":false}}});
    let refused = json!({"accountId":"P","oldState":"s0","newState":"s0","notDestroyed":{"S2":{"type":"sieveIsActive"}}});
    let c = service_client(
        CAP,
        Some(true),
        vec![
            personal_listing(false),
            personal_listing(false),
            collaboration_reply("error", json!({"type":"stateMismatch"})),
            personal_listing(false),
            collaboration_reply("SieveScript/set", unexpected),
            personal_listing(false),
            collaboration_reply("SieveScript/set", refused),
        ],
    );
    let stale = SieveScript { blob_id: "Old".into(), ..personal_script() };
    assert_eq!(block_on(c.edit_sieve("P", "s0", &stale, SieveEdit::Destroy)).unwrap(), MutationOutcome::StateMismatch);
    let script = personal_script();
    assert_eq!(block_on(c.edit_sieve("P", "s0", &script, SieveEdit::Destroy)).unwrap(), MutationOutcome::StateMismatch);
    assert!(matches!(block_on(c.edit_sieve("P", "s0", &script, SieveEdit::ReplaceBlob("B3".into()))), Err(Error::Protocol(_))));
    assert!(matches!(block_on(c.edit_sieve("P", "s0", &script, SieveEdit::Destroy)), Err(Error::No(_))));
    assert_eq!(c.http().1.borrow().len(), 8);
}

#[test]
fn sieve_creation_refuses_reserved_names_even_when_absent() {
    const CAP: &str = "urn:ietf:params:jmap:sieve";
    let c = service_client(CAP, Some(true), vec![personal_listing(false), personal_listing(false)]);
    for name in ["Managed", "VACATION"] {
        assert!(matches!(block_on(c.create_sieve("P", "s0", name, "B3")), Err(Error::Bad(_))));
    }
    assert_eq!(c.http().1.borrow().len(), 3);
}

fn active_personal_listing() -> Response {
    collaboration_reply(
        "SieveScript/get",
        json!({"accountId":"P","state":"s0","notFound":[],"list":[{"id":"S2","name":"Personal","blobId":"B2","isActive":true}]}),
    )
}

#[test]
fn sieve_activation_and_deactivation_are_explicit_and_conditional() {
    const CAP: &str = "urn:ietf:params:jmap:sieve";
    let c = service_client(
        CAP,
        Some(true),
        vec![
            personal_listing(false),
            collaboration_reply("SieveScript/set", json!({"accountId":"P","oldState":"s0","newState":"s1","updated":{"S2":{"isActive":true}}})),
            active_personal_listing(),
            collaboration_reply("SieveScript/set", json!({"accountId":"P","oldState":"s0","newState":"s1","updated":{"S2":{"isActive":false}}})),
        ],
    );
    let inactive = personal_script();
    let active = SieveScript { is_active: true, ..personal_script() };
    let applied = MutationOutcome::Applied { new_state: "s1".into(), id: "S2".into() };
    assert_eq!(block_on(c.set_sieve_active("P", "s0", &inactive, true)).unwrap(), applied);
    assert_eq!(block_on(c.set_sieve_active("P", "s0", &active, false)).unwrap(), applied);
    let requests = c.http().1.borrow();
    let args = [
        json!({"accountId":"P","ifInState":"s0","onSuccessActivateScript":"S2"}),
        json!({"accountId":"P","ifInState":"s0","onSuccessDeactivateScript":true}),
    ];
    for (i, expected) in args.into_iter().enumerate() {
        let body: Value = serde_json::from_slice(&requests[2 + 2 * i].body).unwrap();
        assert_eq!(body["using"], json!([CORE, CAP]));
        assert_eq!(body["methodCalls"], json!([["SieveScript/set", expected, "c0"]]));
    }
    assert_eq!(requests.len(), 5);
}

#[test]
fn sieve_activation_protects_existing_filters_and_reserved_names() {
    const CAP: &str = "urn:ietf:params:jmap:sieve";
    let c = service_client(CAP, Some(true), vec![personal_listing(true)]);
    for name in [Some("MANAGED".into()), Some("vacation".into()), None] {
        let script = SieveScript { name, ..personal_script() };
        assert!(matches!(block_on(c.set_sieve_active("P", "s0", &script, true)), Err(Error::No(_))));
        let script = SieveScript { is_active: true, ..script };
        assert!(matches!(block_on(c.set_sieve_active("P", "s0", &script, false)), Err(Error::No(_))));
    }
    assert!(matches!(block_on(c.set_sieve_active("P", "s0", &personal_script(), true)), Err(Error::No(_))));
    assert_eq!(c.http().1.borrow().len(), 2);
    for writable in [None, Some(false)] {
        let c = service_client(CAP, writable, vec![]);
        assert!(matches!(block_on(c.set_sieve_active("P", "s0", &personal_script(), true)), Err(Error::No(_))));
        assert_eq!(c.http().1.borrow().len(), 1);
    }
}

#[test]
fn sieve_activation_rechecks_state_even_for_no_op_and_refuses_stale_deactivation() {
    const CAP: &str = "urn:ietf:params:jmap:sieve";
    let c = service_client(CAP, Some(true), vec![personal_listing(false), personal_listing(false), personal_listing(true)]);
    let script = personal_script();
    let unchanged = MutationOutcome::Applied { new_state: "s0".into(), id: "S2".into() };
    assert_eq!(block_on(c.set_sieve_active("P", "s0", &script, false)).unwrap(), unchanged);
    assert_eq!(block_on(c.set_sieve_active("P", "old", &script, false)).unwrap(), MutationOutcome::StateMismatch);
    let active = SieveScript { is_active: true, ..script };
    assert_eq!(block_on(c.set_sieve_active("P", "s0", &active, false)).unwrap(), MutationOutcome::StateMismatch);
    assert_eq!(c.http().1.borrow().len(), 4);
}

#[test]
fn sieve_activation_rejects_unconfirmed_or_unrelated_changes() {
    const CAP: &str = "urn:ietf:params:jmap:sieve";
    for updated in [json!({"S2":null}), json!({"S2":{"isActive":false}}), json!({"S2":{"isActive":true},"Managed":{"isActive":false}})] {
        let reply = json!({"accountId":"P","oldState":"s0","newState":"s1","updated":updated});
        let c = service_client(CAP, Some(true), vec![personal_listing(false), collaboration_reply("SieveScript/set", reply)]);
        assert!(matches!(block_on(c.set_sieve_active("P", "s0", &personal_script(), true)), Err(Error::Protocol(_))));
        assert_eq!(c.http().1.borrow().len(), 3);
    }
    let c = service_client(CAP, Some(true), vec![personal_listing(false), collaboration_reply("error", json!({"type":"stateMismatch"}))]);
    assert_eq!(block_on(c.set_sieve_active("P", "s0", &personal_script(), true)).unwrap(), MutationOutcome::StateMismatch);
    assert_eq!(c.http().1.borrow().len(), 3);
}

#[test]
fn sieve_activation_does_not_retry_lost_set_response() {
    const CAP: &str = "urn:ietf:params:jmap:sieve";
    let c = service_client(CAP, Some(true), vec![personal_listing(false)]);
    assert!(matches!(block_on(c.set_sieve_active("P", "s0", &personal_script(), true)), Err(Error::Io(_))));
    assert_eq!(c.http().1.borrow().len(), 3);
}

#[test]
fn primary_sieve_rules_distinguishes_absent_service_from_empty_listing() {
    const CAP: &str = "urn:ietf:params:jmap:sieve";
    let c = service_client("urn:ietf:params:jmap:contacts", Some(false), vec![]);
    assert!(block_on(c.primary_sieve_rules()).unwrap().is_none());
    assert_eq!(c.http().1.borrow().len(), 1);
    let empty = collaboration_reply("SieveScript/get", json!({"accountId":"P","state":"s0","notFound":[],"list":[]}));
    let c = service_client(CAP, Some(false), vec![empty, sieve_listing_reply()]);
    let rules = block_on(c.primary_sieve_rules()).unwrap().unwrap();
    assert_eq!(rules.sieve_scripts, Some(Vec::new()));
    let rules = block_on(c.primary_sieve_rules()).unwrap().unwrap();
    let scripts = rules.sieve_scripts.unwrap();
    assert_eq!(scripts[0].name.as_deref(), Some("managed"));
    assert!(scripts[0].is_active && rules.rules.is_empty());
    let requests = c.http().1.borrow();
    for req in &requests[1..] {
        let body: Value = serde_json::from_slice(&req.body).unwrap();
        assert_eq!(body["methodCalls"], json!([["SieveScript/get", {"accountId":"P","ids":null}, "c0"]]));
    }
}

#[test]
fn sieve_source_read_resolves_the_selected_id_on_the_service_account() {
    const CAP: &str = "urn:ietf:params:jmap:sieve";
    let script = "keep;\r\n";
    let blob = Response { status: 200, body: script.as_bytes().to_vec() };
    let c = service_client(CAP, Some(false), vec![sieve_listing_reply(), blob, sieve_listing_reply()]);
    let read = block_on(c.read_sieve_source("P", "Managed")).unwrap();
    assert_eq!(read.state, "s0");
    assert_eq!(read.script.blob_id, "B1");
    assert!(read.script.is_active);
    assert_eq!(read.source, script);
    let requests = c.http().1.borrow();
    assert_eq!(requests.len(), 4);
    assert_eq!(requests[2].method, "GET");
    assert!(requests[2].url.contains("/d/P/B1"));
}

#[test]
fn sieve_source_read_refuses_unknown_ids_and_concurrent_changes() {
    const CAP: &str = "urn:ietf:params:jmap:sieve";
    let c = service_client(CAP, Some(false), vec![sieve_listing_reply()]);
    assert!(matches!(block_on(c.read_sieve_source("P", "..")), Err(Error::Bad(_))));
    assert!(matches!(block_on(c.read_sieve_source("M", "Managed")), Err(Error::No(_))));
    assert!(matches!(block_on(c.read_sieve_source("P", "B1")), Err(Error::No(_))));
    assert_eq!(c.http().1.borrow().len(), 2);

    for key in ["state", "blobId"] {
        let script = json!({"id":"Managed","name":"managed","blobId":"B1","isActive":true});
        let mut after = json!({"accountId":"P","state":"s0","notFound":[],"list":[script]});
        if key == "state" {
            after["state"] = json!("s1");
        } else {
            after["list"][0]["blobId"] = json!("B2");
        }
        let blob = Response { status: 200, body: b"keep;".to_vec() };
        let c = service_client(CAP, Some(false), vec![sieve_listing_reply(), blob, collaboration_reply("SieveScript/get", after)]);
        assert!(matches!(block_on(c.read_sieve_source("P", "Managed")), Err(Error::No(_))));
        assert_eq!(c.http().1.borrow().len(), 4);
    }
}

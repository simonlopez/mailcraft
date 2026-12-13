use super::*;
use serde_json::json;

fn metadata(issuer: &str) -> Value {
    json!({
        "issuer": issuer,
        "registration_endpoint": "https://auth.example.org/auth/register",
        "authorization_endpoint": "https://auth.example.org/login",
        "token_endpoint": "https://auth.example.org/auth/token",
        "scopes_supported": ["urn:ietf:params:oauth:scope:mail", "offline_access"],
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "token_endpoint_auth_methods_supported": ["none"],
        "code_challenge_methods_supported": ["S256"],
        "authorization_response_iss_parameter_supported": true,
        "protected_resources": ["https://mail.example.org/jmap", "mail.example.org"]
    })
}

fn response(value: &Value) -> http::Response {
    http::Response { status: 200, headers: vec![("Content-Type".into(), "application/json".into())], body: value.to_string().into_bytes() }
}

fn registration() -> Value {
    json!({
        "client_id": "swc1.example",
        "redirect_uris": [LOOPBACK],
        "token_endpoint_auth_method": "none",
        "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"],
        "scope": format!("{MAIL} offline_access"),
        "client_secret": "must be ignored"
    })
}

fn registered(value: &Value) -> http::Response {
    http::Response { status: 201, ..response(value) }
}

#[test]
fn public_discovery_requires_digest_and_exact_selected_services() {
    let issuer = "https://auth.example.org";
    let document = json!({
        "protocols": { "jmap": { "url": "https://mail.example.org/jmap/session" } },
        "authentication": { "password": false, "oauth-public": { "issuer": issuer, "usernameEndpoint": "https://mail.example.org/jmap" } }
    });
    let digest = mailcraft_model::base64::encode(ring::digest::digest(&ring::digest::SHA256, &response(&document).body).as_ref());
    let mut lookup = |_: &str, _: u16| vec![crate::dns::Record::Txt(vec![format!("v=UAAC1; a=sha256; d={digest}")])];
    let mut fetch = |url: &str| {
        if url.starts_with("https://ua-auto-config.example.org/") { Some(response(&document)) } else { Some(response(&metadata(issuer))) }
    };
    let discovered = Discovery::discover_with("alice@example.org", &Default::default(), &mut lookup, &mut fetch, |req| {
        assert_eq!(req.url, "https://mail.example.org/jmap");
        assert!(req.headers.iter().all(|(name, _)| !name.eq_ignore_ascii_case("Authorization")));
        Ok(http::Response { status: 401, ..Default::default() })
    })
    .unwrap();
    let mut account =
        mailcraft_model::AccountConfig { jmap: Some("https://mail.example.org/jmap/session".into()), jmap_tls13: true, ..Default::default() };
    let candidate = discovered.candidate("alice@example.org").unwrap();
    assert_eq!(candidate.config.oauth.as_deref(), Some("public-client"));
    assert_eq!(candidate.config.jmap, account.jmap);
    assert!(candidate.source.contains(issuer));
    assert!(candidate.source.contains("identity https://mail.example.org/jmap"));
    let selected = discovered.selection(&account).unwrap();
    assert_eq!(selected.endpoints, ["https://mail.example.org/jmap/session"]);
    assert_eq!(selected.scopes, [MAIL]);
    account.jmap = Some("https://mail.example.org/jmap/other".into());
    assert!(discovered.selection(&account).is_err());
    assert!(
        Discovery::discover_with(
            "alice@example.org",
            &Default::default(),
            &mut |_, _| Vec::new(),
            &mut |_| panic!("no verified document"),
            |_| panic!("no verified identity"),
        )
        .is_err()
    );
}

#[test]
fn public_mail_choices_retain_only_selected_resource_endpoints() {
    use mailcraft_model::{Security, ServerConfig};

    let mut metadata = Metadata::test_metadata();
    metadata.protected_resources = Some(vec!["https://mail.example.org/jmap".into(), "mail.example.org".into()]);
    let server = |port| ServerConfig { host: "mail.example.org".into(), port, security: Security::Tls };
    let mut discovery = Discovery {
        services: super::super::Settings {
            jmap: Some("https://mail.example.org/jmap/session".into()),
            imap: Some(server(993)),
            pop: Some(server(995)),
            submit: Some(server(465)),
            ..Default::default()
        },
        metadata,
        identity: UsernameEndpoint::test_endpoint(),
    };
    let candidate = discovery.candidate("alice@example.org").unwrap();
    assert_eq!(candidate.config.public_mail_choices(), ["jmap", "imap", "pop"]);
    let jmap = candidate.config.select_public_mail("jmap").unwrap();
    assert!(jmap.pop.is_none() && jmap.imap.host.is_empty() && jmap.smtp.host.is_empty());
    assert_eq!(discovery.selection(&jmap).unwrap().endpoints, ["https://mail.example.org/jmap/session"]);
    for (choice, incoming) in [("imap", 993), ("pop", 995)] {
        let selected = candidate.config.select_public_mail(choice).unwrap();
        assert!(selected.jmap.is_none() && selected.public_jmap_pim.is_none());
        assert_eq!(selected.pop.as_ref().unwrap_or(&selected.imap).port, incoming);
        assert_eq!(selected.pacc_mail_tls13, [server(incoming), server(465)]);
        assert_eq!(discovery.selection(&selected).unwrap().endpoints, ["mail.example.org", "mail.example.org"]);
    }
    assert!(candidate.config.select_public_mail("none").is_none());
    let approved = candidate.source;
    discovery.services.imap.as_mut().unwrap().host = "other.example.org".into();
    assert_ne!(discovery.approval(), approved);
    assert!(discovery.selection(&candidate.config.select_public_mail("imap").unwrap()).is_err());
    assert_eq!(discovery.candidate("alice@example.org").unwrap().config.public_mail_choices(), ["jmap", "pop"]);
}

#[test]
fn jmap_pim_scope_selection_does_not_infer_consent_or_dav_fallback() {
    let mut metadata = Metadata::test_metadata();
    metadata.scopes.push(CALENDARS.into());
    let discovery = Discovery {
        services: super::super::Settings { jmap: Some("https://mail.example.org/jmap/session".into()), ..Default::default() },
        metadata,
        identity: UsernameEndpoint::test_endpoint(),
    };
    let mut account = discovery.candidate("alice@example.org").unwrap().config;
    assert_eq!(account.public_jmap_pim, Some((true, false)));
    account.public_jmap_pim = None;
    assert_eq!(discovery.selection(&account).unwrap().scopes, [MAIL]);
    account.public_jmap_pim = Some((true, false));
    let selected = discovery.selection(&account).unwrap();
    assert_eq!(selected.scopes, [MAIL, CALENDARS]);
    assert_eq!(selected.endpoints, ["https://mail.example.org/jmap/session"]);
    account.public_jmap_pim = Some((true, true));
    assert!(discovery.selection(&account).is_err());
}

#[test]
fn username_probe_is_anonymous_and_checks_each_redirect_before_sending() {
    let issuer = "https://auth.example.org";
    let m = metadata_with(issuer, &mut |_| Some(response(&metadata(issuer)))).unwrap();
    let mut asked = Vec::new();
    let endpoint = m
        .username_endpoint_with("https://mail.example.org/jmap", |req| {
            assert!(req.headers.iter().all(|(k, _)| !k.eq_ignore_ascii_case("Authorization")));
            asked.push(req.url.clone());
            Ok(if asked.len() == 1 {
                http::Response { status: 307, headers: vec![("Location".into(), "/jmap/session".into())], ..Default::default() }
            } else {
                http::Response { status: 401, ..Default::default() }
            })
        })
        .unwrap();
    assert_eq!(endpoint.address(), "https://mail.example.org/jmap/session");
    assert_eq!(endpoint.issuer(), issuer);
    let mut asked = 0;
    assert!(
        m.username_endpoint_with("https://mail.example.org/jmap", |_| {
            asked += 1;
            Ok(http::Response { status: 307, headers: vec![("Location".into(), "/unlisted".into())], ..Default::default() })
        })
        .is_err()
    );
    assert_eq!(asked, 1);
}

#[test]
fn username_verification_requires_exact_final_json_identity() {
    let endpoint = UsernameEndpoint { issuer: "https://auth.example.org".into(), address: "https://mail.example.org/jmap".into() };
    let username = endpoint
        .verify_with("test-token", |req| {
            assert_eq!(req.url, endpoint.address());
            assert!(req.headers.iter().any(|(k, v)| k == "Authorization" && v == "Bearer test-token"));
            Ok(response(&json!({"username":"Alice@example.org","other":true})))
        })
        .unwrap();
    assert_eq!(username, "Alice@example.org");
    for bad in [json!({}), json!({"username":""}), json!({"username":"a b"}), json!({"username":"a\n"}), json!({"username":"é"})] {
        assert!(endpoint.verify_with("test-token", |_| Ok(response(&bad))).is_err());
    }
    assert!(endpoint.verify_with("test-token", |_| Ok(http::Response { status: 302, ..Default::default() })).is_err());
}

#[test]
fn selects_longest_resource_at_path_boundaries_and_deduplicates() {
    let issuer = "https://auth.example.org";
    let mut document = metadata(issuer);
    document["protected_resources"] = json!([
        "https://mail.example.org",
        "https://MAIL.example.org:443/dav/",
        "https://mail.example.org/dav/cal",
        "mail.example.org",
        "xn--bcher-kva.example"
    ]);
    let m = metadata_with(issuer, &mut |_| Some(response(&document))).unwrap();
    let endpoints = [
        "https://mail.example.org/dav/cal/one?x=1",
        "https://mail.example.org/dav/card/#fragment",
        "https://mail.example.org/dav/cal/two",
        "https://mail.example.org/davenport",
        "MAIL.example.org",
        "bücher.example",
    ];
    assert_eq!(
        m.resource_indicators(&endpoints).unwrap(),
        [
            "https://mail.example.org/dav/cal",
            "https://MAIL.example.org:443/dav/",
            "https://mail.example.org",
            "mail.example.org",
            "xn--bcher-kva.example"
        ]
    );
}

#[test]
fn refuses_counterfeit_resources_and_missing_metadata_list() {
    let issuer = "https://auth.example.org";
    let m = metadata_with(issuer, &mut |_| Some(response(&metadata(issuer)))).unwrap();
    for target in [
        "https://mail.example.org.evil.example/jmap",
        "https://mail.example.org@evil.example/jmap",
        "https://mail.example.org:8443/jmap",
        "https://mail.example.org/jmap-other",
        "https://mail.example.org/jmap/../other",
        "https://mail.example.org/jmap/%2e%2e/other",
        "http://mail.example.org/jmap",
        "mail.example.org:993",
        "mail.example.org.evil.example",
    ] {
        assert!(!m.permits_resource(target), "{target}");
    }
    assert!(m.permits_resource("https://mail.example.org/jmap/session"));
    assert!(m.resource_indicators(&["mail.example.org", "other.example.org"]).is_err());
    let mut document = metadata(issuer);
    document.as_object_mut().unwrap().remove("protected_resources");
    let m = metadata_with(issuer, &mut |_| Some(response(&document))).unwrap();
    assert!(!m.permits_resource("https://auth.example.org/jmap"));
}

#[test]
fn registration_is_explicit_and_requests_only_selected_services() {
    let issuer = "https://auth.example.org";
    let metadata = metadata_with(issuer, &mut |_| Some(response(&metadata(issuer)))).unwrap();
    let mut requests = 0;
    assert!(
        metadata
            .register_with(&[CONTACTS], |_| {
                requests += 1;
                Ok(registered(&registration()))
            })
            .is_err()
    );
    assert_eq!(requests, 0);
    let got = metadata
        .register_with(&[MAIL, MAIL], |req| {
            assert_eq!(req.url, "https://auth.example.org/auth/register");
            assert_eq!(req.method, "POST");
            assert!(!req.headers.iter().any(|(name, _)| name.eq_ignore_ascii_case("Authorization")));
            let body: Value = serde_json::from_slice(&req.body).unwrap();
            assert_eq!(body["redirect_uris"], json!([LOOPBACK]));
            assert_eq!(body["scope"], format!("{MAIL} offline_access"));
            assert_eq!(body["token_endpoint_auth_method"], "none");
            assert!(body.get("client_secret").is_none());
            Ok(registered(&registration()))
        })
        .unwrap();
    assert_eq!(got.client_id, "swc1.example");
    assert_eq!(got.scope, format!("{MAIL} offline_access"));
    assert!(!format!("{got:?}").contains("swc1"));
}

#[test]
fn refuses_missing_scope_changed_callback_and_incompatible_registration() {
    let required = vec![MAIL.to_string(), "offline_access".into()];
    assert!(registration_response(&registered(&registration()), "https://auth.example.org", &required).is_ok());
    for (key, value) in [
        ("client_id", json!("")),
        ("redirect_uris", json!(["https://other.example.org/callback"])),
        ("scope", json!(MAIL)),
        ("token_endpoint_auth_method", json!("client_secret_basic")),
        ("dpop_bound_access_tokens", json!(true)),
        ("grant_types", json!(["authorization_code"])),
    ] {
        let mut bad = registration();
        bad[key] = value;
        assert!(registration_response(&registered(&bad), "https://auth.example.org", &required).is_err(), "{key}");
    }
    assert!(registration_response(&response(&registration()), "https://auth.example.org", &required).is_err());
}

#[test]
fn constructs_both_well_known_paths_and_rejects_ambiguous_issuers() {
    assert_eq!(
        metadata_urls("https://auth.example.org/tenant").unwrap(),
        [
            "https://auth.example.org/.well-known/oauth-authorization-server/tenant",
            "https://auth.example.org/tenant/.well-known/openid-configuration"
        ]
    );
    for invalid in [
        "http://auth.example.org",
        "https://user@auth.example.org",
        "https://auth.example.org?tenant=x",
        "https://auth.example.org#x",
        "https://auth.example.org/a/../b",
        "https://auth.example.org/%2e",
    ] {
        assert!(metadata_urls(invalid).is_none());
    }
}

#[test]
fn validates_exact_issuer_and_mandatory_public_client_properties() {
    let issuer = "https://auth.example.org";
    let good = metadata(issuer);
    let valid = |v: &Value| valid_metadata(issuer, v.to_string().as_bytes());
    assert!(valid(&good));
    for (key, value) in [
        ("issuer", json!("https://auth.example.org/")),
        ("token_endpoint", json!("http://auth.example.org/token")),
        ("registration_endpoint", json!(null)),
        ("response_types_supported", json!(["token"])),
        ("grant_types_supported", json!(["authorization_code"])),
        ("token_endpoint_auth_methods_supported", json!(["client_secret_basic"])),
        ("code_challenge_methods_supported", json!(["plain"])),
        ("authorization_response_iss_parameter_supported", json!(false)),
    ] {
        let mut bad = good.clone();
        bad[key] = value;
        assert!(!valid(&bad), "{key}");
    }
}

#[test]
fn oidc_fallback_does_not_follow_redirects_or_bypass_invalid_metadata() {
    let issuer = "https://auth.example.org";
    let urls = metadata_urls(issuer).unwrap();
    let mut asked = Vec::new();
    assert!(metadata_available(issuer, &mut |url| {
        asked.push(url.to_string());
        if url == urls[0] {
            Some(http::Response { status: 302, headers: vec![("Location".into(), "https://other.example.org".into())], ..Default::default() })
        } else {
            assert_eq!(url, urls[1]);
            Some(response(&metadata(issuer)))
        }
    }));
    assert_eq!(asked, urls);
    let mut asked = 0;
    assert!(!metadata_available(issuer, &mut |_| {
        asked += 1;
        Some(response(&metadata("https://wrong.example.org")))
    }));
    assert_eq!(asked, 1);
}

#[test]
fn discovery_approves_resolved_dav_context_and_preserves_independent_services() {
    let issuer = "https://auth.example.org";
    let initial = "https://mail.example.org/.well-known/caldav";
    let final_url = "https://calendar.example.org/dav/";
    let identity = "https://mail.example.org/jmap";
    let document = json!({
        "protocols": {
            "jmap": {"url": "https://mail.example.org/jmap/session"},
            "caldav": {"url": initial},
            "carddav": {"url": "https://mail.example.org/.well-known/carddav"}
        },
        "authentication": {"password": false, "oauth-public": {"issuer": issuer, "usernameEndpoint": identity}}
    });
    let mut oauth = metadata(issuer);
    oauth["scopes_supported"] = json!([MAIL, CALENDARS, CONTACTS]);
    oauth["protected_resources"] = json!([identity, final_url]);
    let digest = mailcraft_model::base64::encode(ring::digest::digest(&ring::digest::SHA256, &response(&document).body).as_ref());
    let mut lookup = |_: &str, _: u16| vec![crate::dns::Record::Txt(vec![format!("v=UAAC1; a=sha256; d={digest}")])];
    let mut fetch = |url: &str| {
        if url.starts_with("https://ua-auto-config.example.org/") { Some(response(&document)) } else { Some(response(&oauth)) }
    };
    let mut probes = Vec::new();
    let discovery = Discovery::discover_with("alice@example.org", &Default::default(), &mut lookup, &mut fetch, |req| {
        assert!(req.headers.iter().all(|(name, _)| !name.eq_ignore_ascii_case("Authorization")));
        probes.push(req.url.clone());
        let target = match req.url.as_str() {
            url if url == initial => Some(final_url),
            "https://mail.example.org/.well-known/carddav" => Some("https://unlisted.example.org/card/"),
            url if url == identity || url == final_url => None,
            _ => panic!("unexpected probe"),
        };
        Ok(match target {
            Some(url) => http::Response { status: 307, headers: vec![("Location".into(), url.into())], ..Default::default() },
            None => http::Response { status: 401, ..Default::default() },
        })
    })
    .unwrap();
    assert_eq!(probes, [identity, initial, final_url, "https://mail.example.org/.well-known/carddav"]);
    let candidate = discovery.candidate("alice@example.org").unwrap();
    assert!(candidate.source.contains(final_url));
    assert!(!candidate.source.contains("unlisted.example.org"));
    let mut selected = candidate.config.select_public_mail("jmap").unwrap();
    selected.public_jmap_pim = None;
    let dav = selected.dav.as_ref().unwrap();
    assert_eq!(dav.caldav, final_url);
    assert!(dav.carddav.is_empty());
    assert_eq!(discovery.selection(&selected).unwrap().endpoints, ["https://mail.example.org/jmap/session", final_url]);
}

//! How an account's servers are signed in to (issue #123): chosen as it's added or changed, kept
//! with it, and refused where there's nothing to choose.

use super::*;
use mailcraft_model::{AccountConfig, SignInMethod};

/// NTLM for the incoming server and no sign-in for the outgoing one, as a company's own Exchange
/// may want: kept with the account (in its settings file, never "automatic"), a change
/// reconnecting with it, and left as it was when not given.
#[test]
fn sign_in_methods_are_chosen_kept_and_reconnected_with() {
    let mut s = sample_session("sign-in-methods");
    let add = json!({"email": "riley@corp.example", "password": "pw", "username": "CORP\\riley", "imapHost": "mail.corp.example",
        "smtpHost": "mail.corp.example", "signIn": "ntlm", "smtpSignIn": "none"});
    let id = s.run("account.add", &add).unwrap()["account"].as_str().unwrap().to_string();
    let methods = |s: &Session| s.account(&id).map(|a| (a.config.sign_in, a.config.smtp_sign_in));
    assert_eq!(methods(&s), Some((SignInMethod::Ntlm, SignInMethod::None)));
    assert!(matches!(s.take_jobs().as_slice(), [Job::Start { account, .. }] if account.sign_in == SignInMethod::Ntlm));
    let file_path = s.store.as_ref().unwrap().root().join("accounts.json");
    let saved = || std::fs::read_to_string(&file_path).unwrap();
    let file = saved();
    assert!(file.contains("\"ntlm\"") && file.contains("\"none\""), "{file}");
    // Changed: the account reconnects with it.
    s.run("account.update", &json!({"account": id, "smtpSignIn": "password"})).unwrap();
    assert_eq!(methods(&s), Some((SignInMethod::Ntlm, SignInMethod::Password)));
    assert!(matches!(s.take_jobs().as_slice(), [Job::Start { account, .. }] if account.smtp_sign_in == SignInMethod::Password));
    // Not given: as it was.
    s.run("account.update", &json!({"account": id, "name": "Riley"})).unwrap();
    assert_eq!(methods(&s), Some((SignInMethod::Ntlm, SignInMethod::Password)));
    // Unknown, or no sign-in for the incoming server: refused, nothing changed.
    for bad in [json!({"account": id, "signIn": "kerberos"}), json!({"account": id, "signIn": "none"}), json!({"account": id, "smtpSignIn": 3})] {
        let refused = s.run("account.update", &bad);
        assert!(refused.is_err() || bad["smtpSignIn"] == json!(3), "{bad}");
        assert_eq!(methods(&s), Some((SignInMethod::Ntlm, SignInMethod::Password)), "{bad}");
    }
    // Back to automatic: nothing written for it.
    s.run("account.update", &json!({"account": id, "signIn": "automatic", "smtpSignIn": "automatic"})).unwrap();
    assert_eq!(methods(&s), Some((SignInMethod::Automatic, SignInMethod::Automatic)));
    assert!(!saved().contains("sign_in"), "{}", saved());
}

/// Accounts that don't sign in to IMAP, POP or SMTP with a password have no method to choose: an
/// Exchange server through EWS (NTLM already, by itself), JMAP, one signing in with Microsoft.
#[test]
fn only_password_accounts_choose_how_they_sign_in() {
    let mut s = sample_session("sign-in-methods-not");
    s.oauth_available = vec!["microsoft".into()];
    for add in [
        json!({"email": "riley@contoso.example", "password": "pw", "ews": "mail.contoso.example", "signIn": "ntlm"}),
        json!({"email": "riley@jmap.example", "password": "pw", "jmap": "https://jmap.example/session", "smtpSignIn": "none"}),
        json!({"email": "riley@contoso.onmicrosoft.com", "oauth": "microsoft", "signIn": "password"}),
    ] {
        let e = s.run("account.add", &add).unwrap_err();
        assert!(e.to_string().contains("choose how"), "{add}: {e}");
    }
    // Automatic is what every account has: given, it's no choice.
    let ews = json!({"email": "riley@contoso.example", "password": "pw", "ews": "mail.contoso.example", "signIn": "automatic"});
    assert!(s.run("account.add", &ews).is_ok());
}

/// Issue #260: a portable copy asked for a password can keep it on this computer. The choice goes
/// out ahead of the start with the password, so the keychain has it when the password comes; one
/// found kept there is ticked when asked again; removing the account forgets it. An installed
/// copy keeps every password in the keychain and has nothing to choose.
#[test]
fn a_portable_copy_keeps_a_password_on_this_computer_when_asked() {
    let mut s = sample_session("remember-portable");
    s.portable = true;
    let add = json!({"email": "zoe@example.org", "password": "pw", "imapHost": "mail.example.org", "smtpHost": "mail.example.org"});
    let id = s.run("account.add", &add).unwrap()["account"].as_str().unwrap().to_string();
    s.take_jobs();
    s.run("account.setPassword", &json!({"account": id, "password": "pw", "remember": true})).unwrap();
    assert!(
        matches!(s.take_jobs().as_slice(), [Job::Remember { account, on: true }, Job::Start { password: Some(p), .. }] if account.id == id && p.0 == "pw")
    );
    assert!(s.remembered.contains(&id));
    // Unticked when asked again: memory only, and what this computer kept forgotten.
    s.run("account.setPassword", &json!({"account": id, "password": "pw2", "remember": false})).unwrap();
    assert!(matches!(s.take_jobs().as_slice(), [Job::Remember { on: false, .. }, Job::Start { .. }]));
    assert!(!s.remembered.contains(&id));
    // Not said: as it was.
    s.run("account.setPassword", &json!({"account": id, "password": "pw3"})).unwrap();
    assert!(matches!(s.take_jobs().as_slice(), [Job::Start { .. }]));
    // Found kept at a start: ticked; for an account that's gone, nothing.
    s.apply(Event::Remembered { account: id.clone() });
    s.apply(Event::Remembered { account: "a99".into() });
    assert_eq!(s.remembered.iter().collect::<Vec<_>>(), [&id]);
    s.run("account.remove", &json!({"account": id})).unwrap();
    assert!(s.remembered.is_empty(), "forgotten with the account");
    // A password for an account that's gone is refused, and nothing is chosen.
    assert!(s.run("account.setPassword", &json!({"account": id, "password": "pw", "remember": true})).is_err());
    assert!(s.remembered.is_empty() && s.take_jobs().iter().all(|j| !matches!(j, Job::Remember { .. })));

    // Installed: nothing to choose.
    let mut s = sample_session("remember-installed");
    let id = s.run("account.add", &add).unwrap()["account"].as_str().unwrap().to_string();
    s.take_jobs();
    s.run("account.setPassword", &json!({"account": id, "password": "pw", "remember": false})).unwrap();
    assert!(matches!(s.take_jobs().as_slice(), [Job::Start { .. }]));
    assert!(s.remembered.is_empty());
}

#[test]
fn public_client_add_requires_current_approval_and_preserves_exact_identity() {
    let mut s = sample_session("public-client-add");
    s.oauth_available = vec!["public-client".into()];
    let email = "alice@example.org";
    let approval = "PACC OAuth: issuer https://auth.example.org";
    let dav = mailcraft_model::DavSettings {
        caldav: "https://mail.example.org/cal/".into(),
        carddav: "https://mail.example.org/card/".into(),
        username: None,
    };
    let candidate = AccountConfig {
        email: email.into(),
        username: email.into(),
        oauth: Some("public-client".into()),
        jmap: Some("https://mail.example.org/jmap/session".into()),
        jmap_tls13: true,
        public_jmap_pim: Some((true, true)),
        dav: Some(dav.clone()),
        pacc_dav_tls13: Some(dav),
        ..Default::default()
    };
    s.discovered.insert(email.into(), Some((Some(candidate), approval.into())));
    assert!(s.run("account.add", &json!({"email": email, "password": "do-not-send"})).is_err());
    assert!(s.run("account.addPublic", &json!({"email": email, "username": email, "approval": "old"})).is_err());
    assert!(s.run("account.addPublic", &json!({"email": email, "username": email, "approval": approval, "mailProtocol": "imap"})).is_err());
    let mut params = json!({"email": email, "username": email, "approval": approval, "calendars": true, "contacts": false, "mailProtocol": "jmap"});
    params["jmapCalendars"] = json!(true);
    assert!(s.run("account.addPublic", &params).is_err());
    params["jmapCalendars"] = json!(false);
    params["jmapContacts"] = json!(true);
    let id = s.run("account.addPublic", &params).unwrap()["account"].as_str().unwrap().to_string();
    let config = &s.account(&id).unwrap().config;
    assert_eq!(config.oauth_user.as_deref(), Some(email));
    assert!(config.jmap_tls13);
    assert_eq!(config.public_jmap_pim, Some((false, true)));
    assert_eq!(config.dav.as_ref(), config.pacc_dav_tls13.as_ref());
    assert!(config.dav.as_ref().unwrap().carddav.is_empty());
    assert!(s.take_jobs().iter().any(|j| matches!(j, Job::SignInPublic { account, approval: text, .. } if account.id == id && text == approval)));

    for wrong in [None, Some("wrong@example.org"), Some("Alice@example.org"), Some(" alice@example.org ")] {
        s.apply(Event::SignedIn { account: id.clone(), user: wrong.map(str::to_string) });
        assert!(!s.take_jobs().iter().any(|j| matches!(j, Job::Start { .. } | Job::StartPublic { .. })));
    }
    s.apply(Event::SignedIn { account: id.clone(), user: Some(email.into()) });
    assert_eq!(s.account(&id).unwrap().config.oauth_user.as_deref(), Some(email));
    let jobs = s.take_jobs();
    assert!(!jobs.iter().any(|j| matches!(j, Job::Start { .. })));
    assert!(jobs.iter().any(|j| matches!(j, Job::StartPublic { account, rules } if account.id == id && rules == &s.discover_rules())));

    // Reauthorization requires refreshed discovery and explicit approval;
    // it cannot change the user name or selected services via command params.
    assert!(s.run("account.signIn", &json!({"account": id})).is_err());
    assert!(s.run("account.setPassword", &json!({"account": id, "password": "do-not-store"})).is_err());
    let saved = s.account(&id).unwrap().config.clone();
    s.run("account.discoverPublicAgain", &json!({"account": id})).unwrap();
    assert!(s.take_jobs().iter().any(|j| matches!(j, Job::Discover { email: asked, .. } if asked == email)));
    assert!(s.run("account.signIn", &json!({"account": id, "approval": approval})).is_err());
    s.apply(Event::Discovered { email: email.into(), config: Some(Box::new(saved.clone())), source: approval.into() });
    s.run("account.signIn", &json!({"account": id, "approval": approval, "username": "wrong"})).unwrap();
    assert!(s.take_jobs().iter().any(|j| matches!(j, Job::SignInPublic { account, .. } if account == &saved)));
}

#[test]
fn public_client_start_always_uses_current_discovery_rules() {
    let mut s = sample_session("public-client-start-policy");
    let account = AccountConfig { id: "public-test".into(), oauth: Some("public-client".into()), ..Default::default() };
    let rules = s.discover_rules();
    s.org.lookups.dns = !rules.dns;
    s.push_job(Job::Start { account: account.clone(), password: None });
    s.push_job(Job::StartPublic { account: account.clone(), rules });
    s.push_job(Job::SignInPublic { account: account.clone(), rules: Default::default(), approval: "reviewed".into() });
    let current = s.discover_rules();
    let jobs = s.take_jobs();
    assert_eq!(jobs.len(), 3);
    for job in &jobs[..2] {
        assert!(matches!(job, Job::StartPublic { account: a, rules } if a == &account && rules == &current));
    }
    assert!(matches!(&jobs[2], Job::SignInPublic { account: a, rules, approval } if a == &account && rules == &current && approval == "reviewed"));
}

#[test]
fn redirected_pacc_dav_requires_exact_approval_and_selected_mail_server() {
    let mut s = Session::blank();
    let email = "alice@example.org";
    let mut found = mailcraft_model::AccountConfig::guess(email);
    found.imap.host = "imap.example.org".into();
    found.pacc_mail_tls13 = vec![found.imap.clone()];
    let dav = mailcraft_model::DavSettings {
        caldav: "https://dav.example.org/cal/".into(),
        carddav: "https://dav.example.org/card/".into(),
        username: None,
    };
    found.dav = Some(dav.clone());
    found.pacc_dav_tls13 = Some(dav.clone());
    found.pacc_dav_redirect_from = Some(found.imap.clone());
    s.apply(Event::Discovered { email: email.into(), config: Some(Box::new(found.clone())), source: "PACC".into() });
    let mut args = json!({
        "email": email, "password": "pw", "imapHost": found.imap.host, "imapPort": found.imap.port,
        "imapSecurity": found.imap.security.code(), "caldav": dav.caldav, "carddav": dav.carddav
    });
    assert!(s.run("account.add", &args).is_err());
    args["paccDavApproved"] = json!([dav.caldav]);
    assert!(s.run("account.add", &args).is_err());
    args["paccDavApproved"] = json!([dav.caldav, dav.carddav]);
    args["imapHost"] = json!("unapproved.example.org");
    assert!(s.run("account.add", &args).is_err());
    args["imapHost"] = json!(found.imap.host);
    let id = s.run("account.add", &args).unwrap()["account"].as_str().unwrap().to_string();
    let saved = &s.account(&id).unwrap().config;
    assert_eq!(saved.pacc_dav_redirect_from, found.pacc_dav_redirect_from);
    assert_eq!(saved.pacc_dav_tls13, Some(dav));
    assert!(s.run("account.update", &json!({"account": id, "imapHost": "unapproved.example.org"})).is_err());
}

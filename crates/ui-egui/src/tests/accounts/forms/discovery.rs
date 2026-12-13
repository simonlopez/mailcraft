//! JMAP-first discovery, alternative protocols and explicit endpoint approval.

use super::*;

const URL: &str = "https://jmap.provider.example:8443/session";

fn discovered() -> Session {
    let mut s = session();
    let mut config = AccountConfig::guess("zoe@example.org");
    config.imap = ServerConfig { host: "imap.provider.example".into(), port: 993, security: Security::Tls };
    config.pop = Some(ServerConfig { host: "pop.provider.example".into(), port: 995, security: Security::Tls });
    config.smtp = ServerConfig { host: "smtp.provider.example".into(), port: 587, security: Security::StartTls };
    config.username = "zoe.park".into();
    config.jmap = Some(URL.into());
    s.discovered.insert("zoe@example.org".into(), Some((Some(config), "test discovery".into())));
    s
}

#[test]
fn discovered_jmap_is_selected_and_filled_but_not_used_without_approval() {
    let s = discovered();
    let mut d = add("zoe@example.org", false, |_| {});
    let l = look(&s, &mut d, None);
    assert_eq!(l.params["jmap"], URL);
    assert_eq!(l.params["username"], "zoe@example.org");
    assert!(l.has("JMAP session address") && l.has(URL) && l.has("Use this JMAP server"), "{}", l.dump());
    let l = look(&s, &mut d, Some("Connect"));
    assert!(!l.acts.iter().any(|a| a.starts_with("submit account.")), "{}", l.dump());
    let l = look(&s, &mut d, Some("Use this JMAP server › Connect"));
    assert!(l.acts.iter().any(|a| a.starts_with("submit account.check") && a.contains(URL)), "{}", l.dump());
}

#[test]
fn browser_discovery_requires_approval_and_authenticated_check() {
    let mut s = discovered();
    s.jmap_only = true;
    let mut d = add("zoe@example.org", false, |_| {});
    let l = look(&s, &mut d, None);
    assert_eq!(l.params["jmap"], URL);
    assert!(l.has("Use this JMAP server"));
    let l = look(&s, &mut d, Some("Connect"));
    assert!(!l.acts.iter().any(|a| a.starts_with("submit account.")));
    let l = look(&s, &mut d, Some("Use this JMAP server › Connect"));
    assert!(l.acts.iter().any(|a| a.starts_with("submit account.check") && a.contains(URL)), "{}", l.dump());

    // A different address invalidates an approved candidate before a check starts.
    let mut d = add("zoe@example.org", false, |_| {});
    let _ = look(&s, &mut d, Some("Use this JMAP server"));
    if let Dialog::AddAccount(f) = &mut d {
        f.email = "kim@example.net".into();
    }
    let l = look(&s, &mut d, None);
    assert_eq!(l.params["jmap"], "");
    assert!(l.params.get("imapHost").is_none());
}

#[test]
fn alternative_protocols_keep_discovered_servers_and_selection() {
    let s = discovered();
    let mut d = add("zoe@example.org", false, |_| {});
    let l = look(&s, &mut d, Some("JMAP › IMAP and SMTP"));
    assert!(l.params.get("jmap").is_none());
    assert_eq!(l.params["imapHost"], "imap.provider.example");
    assert_eq!(l.params["smtpHost"], "smtp.provider.example");
    assert_eq!(l.params["smtpPort"], 587);
    assert_eq!(l.params["username"], "zoe.park");
    let l = look(&s, &mut d, Some("IMAP and SMTP › POP and SMTP"));
    assert_eq!(l.params["popHost"], "pop.provider.example");
    assert_eq!(l.params["smtpHost"], "smtp.provider.example");
    assert_eq!(l.params["username"], "zoe.park");
    let l = look(&s, &mut d, Some("POP and SMTP › JMAP"));
    assert_eq!(l.params["jmap"], URL);
    assert_eq!(l.params["username"], "zoe@example.org");
    assert!(l.has("Use this JMAP server"));
}

#[test]
fn discovery_does_not_override_explicit_protocol_or_manual_jmap_url() {
    let s = discovered();
    let mut d = add("zoe@example.org", true, |f| f.kind_chosen = true);
    let l = look(&s, &mut d, None);
    assert_eq!(l.params["imapHost"], "imap.provider.example");
    assert!(l.params.get("jmap").is_none());
    let mut d = add("zoe@example.org", true, |f| {
        f.kind = AccountKind::Jmap;
        f.kind_chosen = true;
        f.jmap_url = "https://manual.example/session".into();
        f.username = "manual".into();
    });
    let l = look(&s, &mut d, Some("Connect"));
    assert_eq!(l.params["jmap"], "https://manual.example/session");
    assert_eq!(l.params["username"], "manual");
    assert!(l.acts.iter().any(|a| a.starts_with("submit account.check")), "{}", l.dump());
}

#[test]
fn changing_email_invalidates_the_discovered_endpoint_and_approval() {
    let s = discovered();
    let mut d = add("zoe@example.org", false, |_| {});
    let _ = look(&s, &mut d, Some("Use this JMAP server"));
    if let Dialog::AddAccount(f) = &mut d {
        f.email = "kim@example.net".into();
    }
    let l = look(&s, &mut d, None);
    assert_eq!(l.params["jmap"], "");
    assert!(!l.has(URL), "{}", l.dump());
    if let Dialog::AddAccount(f) = &mut d {
        f.email = "zoe@example.org".into();
    }
    let l = look(&s, &mut d, None);
    assert_eq!(l.params["jmap"], URL);
    assert!(l.has("Use this JMAP server"), "{}", l.dump());
}

#[test]
fn pop_only_discovery_selects_pop_without_overriding_explicit_imap() {
    let mut s = session();
    let mut config = AccountConfig::guess("zoe@example.org");
    config.imap = ServerConfig::default();
    config.pop = Some(ServerConfig { host: "pop.provider.example".into(), port: 995, security: Security::Tls });
    config.smtp = ServerConfig { host: "smtp.provider.example".into(), port: 465, security: Security::Tls };
    s.discovered.insert("zoe@example.org".into(), Some((Some(config), "PACC".into())));
    let mut d = add("zoe@example.org", false, |_| {});
    let l = look(&s, &mut d, None);
    assert_eq!(l.params["pop"], true);
    assert_eq!(l.params["popHost"], "pop.provider.example");
    let mut d = add("zoe@example.org", true, |f| f.kind_chosen = true);
    let l = look(&s, &mut d, None);
    assert!(l.params.get("pop").is_none());
}

#[test]
fn partial_pacc_keeps_missing_servers_empty_until_entered_manually() {
    let mut s = session();
    let mut config = AccountConfig::guess("zoe@example.org");
    config.imap = ServerConfig { host: "mail.provider.example".into(), port: 993, security: Security::Tls };
    config.smtp = ServerConfig::default();
    s.discovered.insert("zoe@example.org".into(), Some((Some(config), "PACC (partial)".into())));
    let mut d = add("zoe@example.org", false, |_| {});
    let l = look(&s, &mut d, Some("Connect"));
    assert_eq!(l.params["imapHost"], "mail.provider.example");
    assert_eq!(l.params["smtpHost"], "");
    assert!(!l.acts.iter().any(|a| a.starts_with("submit account.")));
    assert!(l.has("PACC (partial)"));
    let l = look(&s, &mut d, Some("IMAP and SMTP › POP and SMTP"));
    assert_eq!(l.params["popHost"], "");
    if let Dialog::AddAccount(f) = &mut d {
        f.pop_host = "pop.provider.example".into();
        f.smtp_host = "smtp.provider.example".into();
        f.smtp_port = "465".into();
    }
    assert!(look(&s, &mut d, Some("Connect")).acts.iter().any(|a| a.starts_with("submit account.check")));
}

#[test]
fn pacc_mail_endpoints_need_independent_approval_before_checking() {
    let mut s = session();
    let mut config = AccountConfig::guess("zoe@example.org");
    config.imap = ServerConfig { host: "mail.provider.example".into(), port: 993, security: Security::Tls };
    config.smtp = ServerConfig { host: "submit.provider.example".into(), port: 465, security: Security::Tls };
    config.pop = Some(ServerConfig { host: "mail.provider.example".into(), port: 995, security: Security::Tls });
    config.pacc_mail_tls13 = vec![config.imap.clone(), config.smtp.clone(), config.pop.clone().unwrap()];
    s.discovered.insert("zoe@example.org".into(), Some((Some(config), "PACC".into())));
    let mut d = add("zoe@example.org", true, |_| {});
    let l = look(&s, &mut d, Some("Connect"));
    assert!(!l.acts.iter().any(|a| a.starts_with("submit account.")));
    let l = look(&s, &mut d, Some("IMAP: mail.provider.example:993 (TLS 1.3) › Connect"));
    assert!(!l.acts.iter().any(|a| a.starts_with("submit account.")));
    let l = look(&s, &mut d, Some("SMTP: submit.provider.example:465 (TLS 1.3)"));
    assert!(!l.has("IMAP: mail.provider.example:993 (TLS 1.3)"));
    let l = look(&s, &mut d, Some("IMAP and SMTP › POP and SMTP › Connect"));
    assert!(l.has("POP3: mail.provider.example:995 (TLS 1.3)"));
    assert!(!l.acts.iter().any(|a| a.starts_with("submit account.")));
    let l = look(&s, &mut d, Some("POP3: mail.provider.example:995 (TLS 1.3) › Connect"));
    assert!(l.acts.iter().any(|a| a.starts_with("submit account.check")));
}

#[test]
fn pacc_dav_urls_require_approval_and_jmap_alternatives_are_shown() {
    let mut s = session();
    let mut config = AccountConfig::guess("zoe@example.org");
    let dav = mailcraft_engine::model::DavSettings {
        caldav: "https://mail.example.org/cal/".into(),
        carddav: "https://mail.example.org/card/".into(),
        username: None,
    };
    config.dav = Some(dav.clone());
    config.pacc_dav_tls13 = Some(dav.clone());
    s.discovered.insert("zoe@example.org".into(), Some((Some(config.clone()), "PACC".into())));
    let mut d = add("zoe@example.org", false, |_| {});
    let l = look(&s, &mut d, Some("CalDAV: https://mail.example.org/cal/ › Connect"));
    assert!(!l.acts.iter().any(|a| a.starts_with("submit account.")));
    let l = look(&s, &mut d, Some("CardDAV: https://mail.example.org/card/ › Connect"));
    assert!(l.acts.iter().any(|a| a.starts_with("submit account.check") && a.contains(&dav.carddav)));
    config.jmap = Some("https://mail.example.org/session".into());
    config.jmap_dav_fallback = Some(dav);
    s.discovered.insert("zoe@example.org".into(), Some((Some(config), "PACC; JMAP PACC".into())));
    let mut d = add("zoe@example.org", false, |_| {});
    let l = look(&s, &mut d, None);
    assert!(l.has("CalDAV: https://mail.example.org/cal/"));
    assert!(l.has("CardDAV: https://mail.example.org/card/"));
    let l = look(&s, &mut d, Some("Use this JMAP server › Connect"));
    assert!(l.acts.iter().any(|a| a.starts_with("submit account.check") && a.contains("https://mail.example.org/session")));
}

#[test]
fn discovered_dav_is_not_forwarded_after_manual_server_or_address_changes() {
    let mut s = session();
    let mut config = AccountConfig::guess("zoe@example.org");
    config.dav = Some(mailcraft_engine::model::DavSettings {
        caldav: "https://mail.example.org/dav/cal/".into(),
        carddav: "https://mail.example.org/dav/card/".into(),
        username: None,
    });
    s.discovered.insert("zoe@example.org".into(), Some((Some(config), "PACC".into())));
    let mut d = add("zoe@example.org", false, |_| {});
    let l = look(&s, &mut d, None);
    assert_eq!(l.params["caldav"], "https://mail.example.org/dav/cal/");
    if let Dialog::AddAccount(f) = &mut d {
        f.servers_edited = true;
    }
    assert!(look(&s, &mut d, None).params.get("caldav").is_none());
    if let Dialog::AddAccount(f) = &mut d {
        f.servers_edited = false;
        f.email = "kim@example.net".into();
    }
    assert!(look(&s, &mut d, None).params.get("caldav").is_none());
}

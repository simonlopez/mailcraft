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

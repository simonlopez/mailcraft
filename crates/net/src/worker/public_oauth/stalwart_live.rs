//! Opt-in interoperability test with a real, dedicated Stalwart account.
//! Never run against production mailboxes or in unattended CI.
//! See docs/oauth-stalwart.md for the prerequisites and test matrix.

use super::*;
use std::io::{self, Write};
use std::process::Command;

fn required(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| panic!("set {name} as described in docs/oauth-stalwart.md"))
}

fn service(name: &str) -> String {
    let choice = std::env::var(name).unwrap_or_else(|_| "none".into());
    assert!(matches!(choice.as_str(), "none" | "jmap" | "dav"), "{name} must be none, jmap or dav");
    choice
}

/// Do not include an OAuth response, header, URL with query, or token in test
/// failures. The failed stage is enough to start a local, redacted investigation.
fn checked<T>(label: &str, result: Result<T>) -> T {
    result.unwrap_or_else(|_| panic!("Stalwart interoperability failed: {label}"))
}

fn browser(url: &str) {
    // No shell, no URL in the test output. The browser receives the one-time
    // authorization URL exactly as the production worker generated it.
    let mut command = if cfg!(target_os = "windows") {
        let mut command = Command::new("rundll32.exe");
        command.arg("url.dll,FileProtocolHandler");
        command
    } else if cfg!(target_os = "macos") {
        Command::new("open")
    } else {
        Command::new("xdg-open")
    };
    command.arg(url).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null());
    assert!(command.status().is_ok_and(|status| status.success()), "could not launch the local system browser");
}

fn selected_account(discovery: &Discovery, email: &str, username: &str) -> AccountConfig {
    let candidate = checked("service candidates", discovery.candidate(email)).config;
    let mail = required("MAILCRAFT_STALWART_MAIL");
    let mut account = candidate.select_public_mail(&mail).expect("requested protocol is not advertised");
    let calendars = service("MAILCRAFT_STALWART_CALENDARS");
    let contacts = service("MAILCRAFT_STALWART_CONTACTS");
    let selected = (calendars == "jmap", contacts == "jmap");
    let offered = account.public_jmap_pim.unwrap_or_default();
    assert!(!selected.0 || offered.0, "JMAP Calendars scope is not advertised");
    assert!(!selected.1 || offered.1, "JMAP Contacts scope is not advertised");
    account.public_jmap_pim = (selected != (false, false)).then_some(selected);
    let mut dav = account.dav.take().unwrap_or_default();
    if calendars == "dav" {
        assert!(!dav.caldav.is_empty(), "CalDAV is not advertised");
    } else {
        dav.caldav.clear();
    }
    if contacts == "dav" {
        assert!(!dav.carddav.is_empty(), "CardDAV is not advertised");
    } else {
        dav.carddav.clear();
    }
    account.dav = (!dav.caldav.is_empty() || !dav.carddav.is_empty()).then_some(dav);
    account.pacc_dav_tls13.clone_from(&account.dav);
    account.id = "stalwart-live".into();
    account.username = username.into();
    account.oauth_user = Some(username.into());
    assert!(account.has_server(), "select at least one service");
    account
}

fn read_services(account: &AccountConfig, grant: &Grant) -> Result<()> {
    assert!(grant.tokens().user == account.oauth_user, "the verified identity changed");
    assert!(!grant.tokens().expired(), "published access token is already expired");
    if let Some(url) = &account.jmap {
        let selected = account.public_jmap_pim.unwrap_or_default();
        let client = jmap::Client::connect_oauthbearer_pim(url, grant, selected)?;
        jmap::list_folders(&client, &mut jmap::State::default(), &account.id)?;
        if selected.0 {
            let id = client.capabilities().primary("urn:ietf:params:jmap:calendars").expect("no authenticated calendar capability");
            client.calendars(id)?;
        }
        if selected.1 {
            let id = client.capabilities().primary("urn:ietf:params:jmap:contacts").expect("no authenticated contacts capability");
            client.address_books(id)?;
        }
        // Scope refusal is tested on a real authenticated client, even when
        // the grant also covers a separately selected DAV service.
        if !selected.0
            && let Some(id) = client.capabilities().primary("urn:ietf:params:jmap:calendars")
        {
            assert!(client.calendars(id).is_err(), "unapproved JMAP calendar read succeeded");
        }
        if !selected.1
            && let Some(id) = client.capabilities().primary("urn:ietf:params:jmap:contacts")
        {
            assert!(client.address_books(id).is_err(), "unapproved JMAP contact read succeeded");
        }
    } else if !account.is_calendar_only() {
        if let Some(pop) = &account.pop {
            let mut client = crate::pop::Client::connect_oauthbearer(pop, grant)?;
            client.list()?;
            client.quit()?;
        } else {
            let mut client = Client::connect_oauthbearer(&account.imap, grant)?;
            client.noop()?;
            client.logout();
        }
        // AUTH and QUIT only: no message, recipient, or SMTP transaction.
        smtp::sign_in_oauthbearer(&account.smtp, grant)?;
    }
    if let Some(dav) = &account.dav {
        for (kind, address) in [(Kind::Calendars, &dav.caldav), (Kind::Contacts, &dav.carddav)] {
            if !address.is_empty() {
                let client = Dav::oauthbearer(kind, address, grant)?;
                let home = client.home_given(kind, address)?;
                client.collections(kind, &home)?;
            }
        }
    }
    Ok(())
}

fn saved_token(creds: &dyn Credentials, account: &AccountConfig) -> String {
    let saved = checked("load refresh-only credential", creds.load_public_grant(account)).expect("missing stored credential");
    checked("verify stored account binding", saved.matches_account(account));
    saved.refresh_token().to_string()
}

#[test]
#[ignore = "requires a dedicated Stalwart instance, DNS, trusted TLS 1.3, a local browser and explicit consent"]
fn stalwart_public_client_live() {
    assert_eq!(required("MAILCRAFT_STALWART_LIVE"), "yes", "explicit opt-in is required");
    let email = required("MAILCRAFT_STALWART_EMAIL");
    let username = required("MAILCRAFT_STALWART_USER");
    let rules = mailcraft_model::DiscoverRules::default();
    let discovery = checked("digest-checked PACC and OAuth metadata", Discovery::discover(&email, &rules));
    let account = selected_account(&discovery, &email, &username);
    let selection = checked("exact service and scope selection", discovery.selection(&account));
    let approval = discovery.approval();

    eprintln!("Dedicated test account: {email}; expected user: {username}");
    eprintln!("{approval}");
    eprintln!("Selected endpoints: {:?}; selected scopes: {:?}", selection.endpoints, selection.scopes);
    eprint!("Type approve to register a public client and open your browser: ");
    io::stderr().flush().expect("flush approval prompt");
    let mut answer = String::new();
    io::stdin().read_line(&mut answer).expect("read approval");
    assert!(answer.trim() == "approve", "authorization was not approved");

    // Use the real pool's interactive job; no fixture token or password.
    let creds = Arc::new(MemoryCredentials::default());
    let mut pool = Pool::new(Store::memory(), creds.clone());
    pool.submit(Job::SignInPublic { account: account.clone(), rules: rules.clone(), approval });
    let deadline = Instant::now() + Duration::from_secs(8 * 60);
    loop {
        assert!(Instant::now() < deadline, "timed out waiting for browser authorization");
        match pool.wait(Duration::from_secs(1)) {
            Some(Event::OpenUrl { url }) => browser(&url),
            Some(Event::SignedIn { account: id, user }) if id == account.id => {
                assert!(user == account.oauth_user, "unexpected verified sign-in identity");
                break;
            }
            Some(Event::Status { account: id, status: SyncStatus::NeedsPassword { .. } }) if id == account.id => {
                panic!("Stalwart interoperability failed: registration, authorization, exchange, identity or persistence");
            }
            _ => {}
        }
    }

    let owner = pool.public_grants.get(&account.id).expect("missing shared grant owner").clone();
    let first = saved_token(creds.as_ref(), &account);
    let (generation, ()) = checked("initial protocol read", owner.with(creds.as_ref(), None, |grant| read_services(&account, grant)));
    let (renewed, ()) = checked("rotate and reconnect", owner.with(creds.as_ref(), Some(generation), |grant| read_services(&account, grant)));
    assert!(renewed > generation, "generation did not advance");
    let rotated = saved_token(creds.as_ref(), &account);
    assert!(first != rotated, "refresh token did not rotate");

    // A second worker rejecting the previous generation must not rotate again.
    let (same, ()) = checked("stale worker rejection", owner.with(creds.as_ref(), Some(generation), |_| Ok(())));
    assert_eq!(same, renewed);
    assert!(saved_token(creds.as_ref(), &account) == rotated, "stale worker rotated the refresh token");

    // Simulate process restart: discard the active owner but retain the
    // refresh-only secret store. A changed local approval must fail before
    // contacting the token endpoint, then the exact account can resume.
    owner.retire();
    drop(pool);
    let mut changed = account.clone();
    changed.oauth_user = Some(format!("{username}-not-approved"));
    let rejected = PublicAccount::pending(&changed, rules.clone());
    assert!(rejected.with(creds.as_ref(), None, |_| -> Result<()> { panic!("changed account obtained a grant") }).is_err());
    assert!(saved_token(creds.as_ref(), &account) == rotated, "rejected account changed the credential");

    let resumed = PublicAccount::pending(&account, rules);
    checked("restart with fresh discovery and rotated credential", resumed.with(creds.as_ref(), None, |grant| read_services(&account, grant)));
    assert!(saved_token(creds.as_ref(), &account) != rotated, "resume did not rotate the stored refresh token");
    resumed.retire();
    creds.delete_public_grant(&account);
    assert!(checked("check local credential removal", creds.load_public_grant(&account)).is_none());
    eprintln!("Stalwart OAuth interoperability passed for the selected services.");
}

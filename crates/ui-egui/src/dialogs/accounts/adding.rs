//! Adding an email account. Top to bottom, as it's filled in: the address, name and password
//! (what looking the settings up found, under them); the server settings, opened when they're
//! wanted (closed, a line naming the servers); keeping the mail online only; and a way to add
//! calendars and contacts alone instead. The main button connects, or signs in through the
//! browser where that's the only way. Connecting checks the settings first (`checking`): the
//! account is added once they pass, or anyway when what failed may not be them.

use super::*;
use mailcraft_engine::ProviderServers;
use mailcraft_engine::model::ServerConfig;

pub(super) fn add_account(ui: &mut Ui, f: &mut AccountForm, s: &Session, t: &Tokens, acts: &mut Vec<Action>) -> bool {
    ui.set_width(crate::sizes::DIALOG_M);
    title(ui, t, "Add an email account");
    if s.jmap_only {
        // The browser: JMAP only, and its address is needed.
        (f.kind, f.advanced) = (AccountKind::Jmap, true);
        about(
            ui,
            t,
            tl!(
                "In the browser, MailCraft works with JMAP providers. Your password stays in this tab only and is only ever sent to your mail server."
            ),
        );
    } else {
        about(
            ui,
            t,
            tl!("Works with IMAP, POP, JMAP and Exchange. Your password is kept in this computer's keychain and sent only to your mail server."),
        );
    }
    ui.add_space(10.0);
    // Connect's check answered: the account added as it was checked, once it passed; Server
    // settings opened when what failed is there.
    if let Some((c, checked)) = f.check.fresh(s) {
        if c.passed() {
            acts.push(Action::Submit("account.add", checked));
        } else {
            if !s.jmap_only && f.check.said(s, f.smtp_sign_in.own).in_servers() {
                f.advanced = true;
            }
            checking::scroll_to_said(ui);
        }
    }
    let mut said = f.check.said(s, f.smtp_sign_in.own);
    // Never save a JMAP account whose authenticated Session check failed, even when the
    // failure would normally permit adding an unavailable traditional mail server anyway.
    if f.check.checked_params().is_some_and(|p| p.get("jmap").is_some()) {
        said.anyway = false;
    }
    basics(ui, f, s, &said, acts);
    if let Some((candidate, approval)) = public_candidate(f, s) {
        return public_account(ui, f, s, t, acts, candidate, approval);
    }
    offer_jmap(ui, f, s, t);
    // What looking the servers up found: only IMAP and POP have servers to look up.
    if f.kind.imap_or_pop() {
        found_note(ui, f, s, t);
    }
    // Outlook.com, Hotmail and Live take no passwords from mail apps any more.
    let consumer = !matches!(f.kind, AccountKind::Jmap | AccountKind::Ews) && mailcraft_engine::model::microsoft_consumer(&f.email);
    let provider = browser_sign_in(f, s);
    if pacc_ready(f, s)
        && let Some(p) = browser_note(ui, f, t, consumer, provider)
    {
        submit_signed_in(f, p, acts);
    }
    // A Google address signing in with a password: an app password, before it's refused.
    if f.kind.imap_or_pop() && mailcraft_engine::model::google_mail(&f.email, &f.imap_host) {
        super::google_app_password(ui, t, acts, false);
    }
    ui.add_space(8.0);
    if !s.jmap_only {
        let summary = servers_named(f);
        disclosure(ui, t, &mut f.advanced, "Server settings", summary.as_deref());
    }
    if f.advanced {
        egui::Frame::new().fill(t.chrome).corner_radius(8).inner_margin(Margin::same(12)).show(ui, |ui| server_settings(ui, f, s, t, &said, acts));
    } else {
        // Closed again: what failed there is still said.
        for field in [Field::Incoming, Field::Outgoing, Field::SmtpPassword] {
            checking::under(ui, t, &said, field);
        }
    }
    offer_pacc_mail(ui, f, s, t);
    offer_pacc_dav(ui, f, s, t);
    if f.kind != AccountKind::Pop {
        let mut on = f.online_only.unwrap_or(s.portable);
        online_only(ui, t, &mut on);
        f.online_only = Some(on);
    }
    if let Some(e) = &f.error {
        ui.add_space(6.0);
        crate::dialogs::field_error(ui, t, e);
    }
    // A server's own certificate, asked about here: trusted, the settings are checked again. One
    // made out to other names: the mail service's own servers it's for put in, and checked.
    if let Some(shown) = &said.certificate {
        let found = checking::found_for(s, shown);
        let to = |k: fn(&ProviderServers) -> Option<&ServerConfig>| found.and_then(k);
        let named = [
            (f.imap_host.as_str(), to(|p| p.imap.as_ref())),
            (f.pop_host.as_str(), to(|p| p.pop.as_ref())),
            (f.smtp_host.as_str(), to(|p| p.smtp.as_ref())),
        ];
        let servers = if f.kind.imap_or_pop() { checking::instead(&named, &shown.host) } else { Vec::new() };
        match checking::certificate(ui, s, t, shown, &servers) {
            checking::Chosen::Trust => {
                f.check.trusted.push(shown.fingerprint.clone());
                if let Some(p) = f.check.checked_params() {
                    f.check.ask(s, p, acts);
                }
            }
            checking::Chosen::UseServers => {
                checking::use_servers(
                    vec![
                        ((&mut f.imap_host, &mut f.imap_port, &mut f.imap_security), to(|p| p.imap.as_ref())),
                        ((&mut f.pop_host, &mut f.pop_port, &mut f.pop_security), to(|p| p.pop.as_ref())),
                        ((&mut f.smtp_host, &mut f.smtp_port, &mut f.smtp_security), to(|p| p.smtp.as_ref())),
                    ],
                    &shown.host,
                );
                if pacc_ready(f, s) {
                    f.check.ask(s, f.params(), acts);
                }
            }
            checking::Chosen::Nothing => {}
        }
    }
    if !s.jmap_only {
        ui.add_space(8.0);
        // The link on a line of its own, whole (it broke mid-phrase after a long question).
        ui.label(RichText::new(tl!("Only calendars and contacts, with no email?")).color(t.dim).small());
        if ui.link(RichText::new(tl!("Add a CalDAV and CardDAV account")).color(t.accent).small()).clicked() {
            f.calendar_only = true;
        }
    }
    // The main button: signing in through the browser where that's the only way (Microsoft 365,
    // or Outlook.com where this copy can), else connecting with the password.
    let browser_only = f.kind == AccountKind::Graph || (consumer && provider.is_some());
    if browser_only {
        let label = tf!("Sign in with {provider}", provider = "Microsoft");
        let ready = provider.is_some() && !f.email.trim().is_empty() && pacc_ready(f, s);
        let (ok, cancel) = buttons(ui, t, &label, ready);
        if ok && let Some(p) = provider {
            submit_signed_in(f, p, acts);
        }
        return !cancel;
    }
    let running = f.check.running(s);
    let partial = f.found_source.as_deref().is_some_and(|s| s.starts_with("PACC (partial)"));
    let complete = if partial && f.kind.imap_or_pop() {
        let (host, port) = if f.kind == AccountKind::Pop { (&f.pop_host, &f.pop_port) } else { (&f.imap_host, &f.imap_port) };
        let valid = |host: &str, port: &str| !host.trim().is_empty() && port.trim().parse::<u16>().is_ok_and(|p| p > 0);
        valid(host, port) && valid(&f.smtp_host, &f.smtp_port)
    } else {
        true
    };
    let ready = !running
        && pacc_ready(f, s)
        && complete
        && !consumer
        && !f.email.trim().is_empty()
        && !f.password.is_empty()
        && (f.kind != AccountKind::Jmap || (!f.jmap_url.trim().is_empty() && jmap_approved(f)))
        && (s.jmap_only || f.kind_chosen || !s.discovered.get(&f.email.trim().to_ascii_lowercase()).is_some_and(Option::is_none));
    let anyway = (said.anyway && !running).then_some("Add anyway");
    let (ok, add_anyway, cancel) = buttons_also(ui, t, "Connect", ready, anyway, running.then_some(checking::RUNNING));
    if ok {
        if f.kind == AccountKind::Imap && f.imap_host.is_empty() && f.found_for.is_none() {
            f.guess();
        }
        if !partial && f.kind == AccountKind::Pop && f.pop_host.trim().is_empty() {
            f.guess_pop();
        }
        f.error = None;
        // Checked first on both native and browser backends, added once it passes.
        f.check.ask(s, f.params(), acts);
    }
    if add_anyway && let Some(p) = f.check.checked_params() {
        f.error = None;
        acts.push(Action::Submit("account.add", p));
    }
    !cancel
}

/// The address (its settings looked up and filled in once it's typed), the name and the
/// password: each label over its field, the fields the dialog's width (as when it's changed;
/// they were beside their labels, 300 points wide).
fn basics(ui: &mut Ui, f: &mut AccountForm, s: &Session, said: &Said, acts: &mut Vec<Action>) {
    let w = ui.available_width();
    let h = crate::sizes::CONTROL_H;
    {
        field_label(ui, "Email address");
        let r = ui.add_sized([w, h], crate::widgets::line_edit(&mut f.email).hint_text(tl!("you@example.com")));
        if r.changed() && !f.servers_edited {
            f.guess();
            f.found_for = None;
            f.found_source = None;
            f.found_caldav.clear();
            f.found_carddav.clear();
            if !f.kind_chosen && f.kind == AccountKind::Pop {
                f.select_kind(AccountKind::Imap);
            }
        }
        // Look the settings up once the address is typed (when the box is left).
        let email = f.email.trim().to_ascii_lowercase();
        if f.public_for.as_deref() != Some(email.as_str()) {
            f.public_for = Some(email.clone());
            f.public_calendars = false;
            f.public_contacts = false;
            f.public_jmap_calendars = false;
            f.public_jmap_contacts = false;
            f.public_mail.clear();
            f.public_approval.clear();
        }
        f.pacc_approved.retain(|(address, _)| address == &email);
        f.pacc_dav_approved.retain(|(address, _)| address == &email);
        if (r.lost_focus() || (f.advanced && !s.jmap_only))
            && mailcraft_engine::model::addr::is_valid_email(&email)
            && !s.discovered.contains_key(&email)
        {
            acts.push(Action::Run("account.discover", json!({"email": email})));
        }
        if !s.jmap_only
            && !f.servers_edited
            && f.found_for.as_deref() != Some(email.as_str())
            && let Some(Some((Some(c), source))) = s.discovered.get(&email)
        {
            f.imap_host = c.imap.host.clone();
            f.imap_port = c.imap.port.to_string();
            f.imap_security = c.imap.security;
            f.smtp_host = c.smtp.host.clone();
            f.smtp_port = c.smtp.port.to_string();
            f.smtp_security = c.smtp.security;
            // The provider's POP server when it named one, else one named after the IMAP server.
            match &c.pop {
                Some(p) => {
                    f.pop_host = p.host.clone();
                    f.pop_port = p.port.to_string();
                    f.pop_security = p.security;
                }
                None if source.starts_with("PACC (partial)") => {
                    f.pop_host.clear();
                    f.pop_port = "995".into();
                    f.pop_security = Security::Tls;
                }
                None => f.guess_pop(),
            }
            let username = if c.username.eq_ignore_ascii_case(&email) { String::new() } else { c.username.clone() };
            if f.kind == AccountKind::Jmap {
                f.other_username = username;
            } else {
                f.username = username;
            }
            let dav = c.dav.clone().unwrap_or_default();
            (f.found_caldav, f.found_carddav) = (dav.caldav, dav.carddav);
            f.found_for = Some(email.clone());
            f.found_source = Some(source.clone());
            if source.starts_with("PACC (partial)") {
                f.advanced = true;
            }
            if !f.kind_chosen && f.kind == AccountKind::Imap && c.jmap.is_none() && c.imap.host.is_empty() && c.pop.is_some() {
                f.select_kind(AccountKind::Pop);
            }
        }
        if !f.check.running(s) {
            prefer_jmap(f, s, &email);
        }
        ui.add_space(6.0);
        field_label(ui, "Your name");
        ui.add_sized([w, h], crate::widgets::line_edit(&mut f.name).hint_text(tl!("Shown on mail you send")));
        // Exchange signs in with Microsoft in the browser; so do Outlook.com, Hotmail and
        // Live, which take no passwords from mail apps (when this copy can sign in there).
        let browser_only = f.kind == AccountKind::Graph
            || (f.kind.imap_or_pop() && mailcraft_engine::model::microsoft_consumer(&f.email) && s.oauth_available.iter().any(|p| p == "microsoft"));
        if public_candidate(f, s).is_some() {
            f.password.clear();
        } else if !browser_only {
            ui.add_space(6.0);
            field_label(ui, "Password");
            widgets::password_field(ui, &mut f.password, "");
            checking::under(ui, &Tokens::of(ui), said, Field::Password);
        }
    }
}

/// A verified public-client discovery result has a separate, password-free
/// setup path. The source is the exact nonsecret metadata approval snapshot.
fn public_candidate<'a>(f: &AccountForm, s: &'a Session) -> Option<(&'a AccountConfig, &'a str)> {
    let email = f.email.trim().to_ascii_lowercase();
    let Some(Some((Some(candidate), approval))) = s.discovered.get(&email) else { return None };
    (!s.jmap_only && candidate.oauth.as_deref() == Some("public-client") && approval.starts_with("PACC OAuth: "))
        .then_some((candidate, approval.as_str()))
}

fn public_account(
    ui: &mut Ui,
    f: &mut AccountForm,
    s: &Session,
    t: &Tokens,
    acts: &mut Vec<Action>,
    candidate: &AccountConfig,
    approval: &str,
) -> bool {
    ui.add_space(8.0);
    about(ui, t, tl!("Your provider offers OAuth sign-in in your browser. No password is stored."));
    about(ui, t, tl!("Review the authorization server and selected service addresses before continuing."));
    about(ui, t, approval);
    let choices = candidate.public_mail_choices();
    if f.public_approval != approval {
        f.public_approval = approval.to_string();
        f.public_mail.clear();
        f.public_calendars = false;
        f.public_contacts = false;
        f.public_jmap_calendars = false;
        f.public_jmap_contacts = false;
    }
    if !choices.contains(&f.public_mail.as_str()) {
        f.public_mail = choices.first().copied().unwrap_or_default().to_string();
    }
    field_label(ui, "Mail protocol");
    for choice in choices {
        let label = match choice {
            "jmap" => "JMAP",
            "imap" => "IMAP / SMTP",
            "pop" => "POP3 / SMTP",
            _ => tl!("Only calendars and contacts"),
        };
        ui.radio_value(&mut f.public_mail, choice.to_string(), label);
    }
    let Some(selected) = candidate.select_public_mail(&f.public_mail) else {
        about(ui, t, tl!("No compatible OAuth mail protocol was found."));
        return !buttons(ui, t, "Approve and sign in", false).1;
    };
    let candidate = &selected;
    if let Some(url) = &candidate.jmap {
        about(ui, t, &format!("JMAP: {url} (TLS 1.3)"));
    } else if !candidate.is_local() {
        let (name, server) = candidate.pop.as_ref().map_or(("IMAP", &candidate.imap), |pop| ("POP3", pop));
        about(ui, t, &format!("{name}: {}:{} (TLS 1.3)", server.host, server.port));
        about(ui, t, &format!("SMTP: {}:{} (TLS 1.3)", candidate.smtp.host, candidate.smtp.port));
    }
    let offered = candidate.public_jmap_pim.unwrap_or_default();
    if offered.0 {
        widgets::checkbox_wrapped(ui, &mut f.public_jmap_calendars, tl!("Sync calendars through JMAP"));
        if f.public_jmap_calendars {
            f.public_calendars = false;
        }
    } else {
        f.public_jmap_calendars = false;
    }
    if offered.1 {
        widgets::checkbox_wrapped(ui, &mut f.public_jmap_contacts, tl!("Sync contacts through JMAP"));
        if f.public_jmap_contacts {
            f.public_contacts = false;
        }
    } else {
        f.public_jmap_contacts = false;
    }
    if let Some(dav) = &candidate.dav {
        if !dav.caldav.is_empty() && !f.public_jmap_calendars {
            widgets::checkbox_wrapped(ui, &mut f.public_calendars, tl!("Sync calendars and tasks"));
            about(ui, t, &format!("CalDAV: {}", dav.caldav));
        } else {
            f.public_calendars = false;
        }
        if !dav.carddav.is_empty() && !f.public_jmap_contacts {
            widgets::checkbox_wrapped(ui, &mut f.public_contacts, tl!("Sync contacts"));
            about(ui, t, &format!("CardDAV: {}", dav.carddav));
        } else {
            f.public_contacts = false;
        }
    } else {
        f.public_calendars = false;
        f.public_contacts = false;
    }
    ui.add_space(6.0);
    field_label(ui, "User name");
    ui.add_sized([ui.available_width(), crate::sizes::CONTROL_H], crate::widgets::line_edit(&mut f.username).hint_text(f.email.as_str()));
    about(ui, t, tl!("The sign-in must return this exact user name."));
    if candidate.can_be_online_only() {
        let mut on = f.online_only.unwrap_or(s.portable);
        online_only(ui, t, &mut on);
        f.online_only = Some(on);
    }
    if let Some(e) = &f.error {
        crate::dialogs::field_error(ui, t, e);
    }
    let username = if f.username.trim().is_empty() { f.email.trim() } else { f.username.trim() };
    let ready = s.oauth_available.iter().any(|p| p == "public-client")
        && (!candidate.is_local() || f.public_calendars || f.public_contacts)
        && !username.is_empty()
        && username.len() < 320
        && username.bytes().all(|b| b.is_ascii_graphic());
    let (ok, cancel) = buttons(ui, t, "Approve and sign in", ready);
    if ok {
        acts.push(Action::Submit(
            "account.addPublic",
            json!({
                "email": f.email.trim(), "name": f.name.trim(), "username": username, "approval": approval,
                "calendars": f.public_calendars, "contacts": f.public_contacts, "onlineOnly": f.online_only.unwrap_or(false),
                "jmapCalendars": f.public_jmap_calendars, "jmapContacts": f.public_jmap_contacts, "mailProtocol": f.public_mail
            }),
        ));
    }
    !cancel
}

/// Update the independent JMAP candidate once per address, even when traditional server
/// fields were edited. An explicit protocol choice or manual endpoint is never overwritten.
fn prefer_jmap(f: &mut AccountForm, s: &Session, email: &str) {
    if let Some((old_email, old_url)) = &f.jmap_candidate
        && old_email != email
    {
        if f.jmap_url.trim() == old_url {
            f.jmap_url.clear();
        }
        f.jmap_candidate = None;
        f.jmap_approved = false;
        if !s.jmap_only && !f.kind_chosen && f.kind == AccountKind::Jmap {
            f.select_kind(AccountKind::Imap);
        }
    }
    let Some(Some((Some(c), _))) = s.discovered.get(email) else { return };
    let Some(url) = c.jmap.as_deref().filter(|url| !url.is_empty()) else { return };
    if f.jmap_candidate.as_ref().is_some_and(|(address, found)| address == email && found == url) {
        return;
    }
    // A changed discovery result invalidates its old approval and replaces only the old
    // automatic value. A manually typed URL stays as it is.
    let automatic = f.jmap_url.is_empty() || f.jmap_candidate.as_ref().is_some_and(|(_, old)| f.jmap_url.trim() == old);
    f.jmap_candidate = Some((email.to_owned(), url.to_owned()));
    f.jmap_approved = false;
    if automatic {
        f.jmap_url = url.to_owned();
    }
    if !f.kind_chosen && !f.servers_edited && f.kind.imap_or_pop() {
        f.select_kind(AccountKind::Jmap);
    }
    if f.kind == AccountKind::Jmap {
        f.advanced = true;
    }
}

/// A discovered endpoint is only a candidate, not an authenticated server. Manual endpoints
/// remain usable; a discovered endpoint needs explicit approval for this address and URL.
fn jmap_approved(f: &AccountForm) -> bool {
    f.jmap_candidate.as_ref().is_none_or(|(email, url)| url != f.jmap_url.trim() || (f.jmap_approved && email.eq_ignore_ascii_case(f.email.trim())))
}

/// Show the final destination and ask for approval before the first authenticated check.
fn offer_jmap(ui: &mut Ui, f: &mut AccountForm, s: &Session, t: &Tokens) {
    let Some((email, url)) = &f.jmap_candidate else { return };
    if !email.eq_ignore_ascii_case(f.email.trim()) || (f.kind == AccountKind::Jmap && jmap_approved(f)) {
        return;
    }
    ui.add_space(4.0);
    about(ui, t, &tf!("Possible JMAP server: {url}", url = url));
    if let Some(Some((Some(config), source))) = s.discovered.get(email) {
        if source.contains("JMAP") {
            about(ui, t, source);
        }
        // These alternatives already share the approved Session origin, and
        // are used only if the corresponding authenticated JMAP service is absent.
        if config.jmap.as_ref() == Some(url)
            && let Some(dav) = &config.jmap_dav_fallback
        {
            for (name, address) in [("CalDAV", &dav.caldav), ("CardDAV", &dav.carddav)] {
                if !address.is_empty() {
                    about(ui, t, &format!("{name}: {address}"));
                }
            }
        }
    }
    about(ui, t, tl!("Only use this server if you trust it with your password."));
    if ui.add_enabled(!f.check.running(s), egui::Button::new(tl!("Use this JMAP server"))).clicked() {
        f.jmap_url = url.clone();
        f.jmap_approved = true;
        f.kind_chosen = true;
        f.select_kind(AccountKind::Jmap);
        f.advanced = true;
    }
}

/// Only the exact currently selected endpoints that the verified PACC document named.
fn pacc_selected(f: &AccountForm, s: &Session) -> Vec<(&'static str, ServerConfig)> {
    if !f.kind.imap_or_pop() {
        return Vec::new();
    }
    let email = f.email.trim().to_ascii_lowercase();
    let Some(Some((Some(config), _))) = s.discovered.get(&email) else { return Vec::new() };
    let endpoint =
        |host: &str, port: &str, security| ServerConfig { host: host.trim().to_string(), port: port.trim().parse().unwrap_or_default(), security };
    let incoming = if f.kind == AccountKind::Pop {
        ("POP3", endpoint(&f.pop_host, &f.pop_port, f.pop_security))
    } else {
        ("IMAP", endpoint(&f.imap_host, &f.imap_port, f.imap_security))
    };
    let outgoing = ("SMTP", endpoint(&f.smtp_host, &f.smtp_port, f.smtp_security));
    [incoming, outgoing].into_iter().filter(|(_, server)| config.pacc_mail_tls13.contains(server)).collect()
}

fn pacc_pending(f: &AccountForm, s: &Session) -> Vec<(&'static str, ServerConfig)> {
    let email = f.email.trim().to_ascii_lowercase();
    pacc_selected(f, s).into_iter().filter(|(_, server)| !f.pacc_approved.contains(&(email.clone(), server.clone()))).collect()
}

/// Approval is per service, address, host, port and security, never per provider.
fn offer_pacc_mail(ui: &mut Ui, f: &mut AccountForm, s: &Session, t: &Tokens) {
    let email = f.email.trim().to_ascii_lowercase();
    let selected = pacc_selected(f, s);
    f.pacc_approved.retain(|(address, server)| address == &email && selected.iter().any(|(_, current)| current == server));
    let pending = pacc_pending(f, s);
    if pending.is_empty() {
        return;
    }
    ui.add_space(6.0);
    about(ui, t, tl!("Use your mail service's server?"));
    about(ui, t, tl!("Only use this server if you trust it with your password."));
    for (protocol, server) in pending {
        let label = format!("{protocol}: {}:{} (TLS 1.3)", server.host, server.port);
        if ui.add_enabled(!f.check.running(s), egui::Button::new(label)).clicked() {
            f.pacc_approved.push((email.clone(), server));
        }
    }
}

/// Traditional accounts can have verified DAV URLs included in their setup.
fn pacc_dav_selected(f: &AccountForm, s: &Session) -> Vec<(&'static str, String)> {
    let email = f.email.trim().to_ascii_lowercase();
    if !f.kind.imap_or_pop() || f.servers_edited || f.found_for.as_deref() != Some(email.as_str()) {
        return Vec::new();
    }
    let Some(Some((Some(config), _))) = s.discovered.get(&email) else { return Vec::new() };
    let Some(dav) = &config.pacc_dav_tls13 else { return Vec::new() };
    [("CalDAV", &f.found_caldav, &dav.caldav), ("CardDAV", &f.found_carddav, &dav.carddav)]
        .into_iter()
        .filter(|(_, chosen, verified)| !chosen.is_empty() && chosen == verified)
        .map(|(name, address, _)| (name, address.clone()))
        .collect()
}

fn pacc_dav_pending(f: &AccountForm, s: &Session) -> Vec<(&'static str, String)> {
    let email = f.email.trim().to_ascii_lowercase();
    pacc_dav_selected(f, s).into_iter().filter(|(_, address)| !f.pacc_dav_approved.contains(&(email.clone(), address.clone()))).collect()
}

fn pacc_ready(f: &AccountForm, s: &Session) -> bool {
    pacc_pending(f, s).is_empty() && pacc_dav_pending(f, s).is_empty()
}

fn offer_pacc_dav(ui: &mut Ui, f: &mut AccountForm, s: &Session, t: &Tokens) {
    let email = f.email.trim().to_ascii_lowercase();
    let selected = pacc_dav_selected(f, s);
    f.pacc_dav_approved.retain(|(account, address)| account == &email && selected.iter().any(|(_, current)| current == address));
    let pending = pacc_dav_pending(f, s);
    if pending.is_empty() {
        return;
    }
    ui.add_space(6.0);
    about(ui, t, tl!("Only use this server if you trust it with your password."));
    for (name, address) in pending {
        let label = format!("{name}: {address}");
        if ui.add_enabled(!f.check.running(s), egui::Button::new(label)).clicked() {
            f.pacc_dav_approved.push((email.clone(), address));
        }
    }
}

/// The server settings, opened: the kind of server, what it is, then that kind's own rows.
fn server_settings(ui: &mut Ui, f: &mut AccountForm, s: &Session, t: &Tokens, said: &Said, acts: &mut Vec<Action>) {
    let w = ui.available_width();
    if !s.jmap_only {
        let mut chosen = f.kind;
        // Five kinds remain available, including the automatically configured alternatives.
        let kinds = [AccountKind::Imap, AccountKind::Pop, AccountKind::Jmap, AccountKind::Graph, AccountKind::Ews];
        ui.add_enabled_ui(!f.check.running(s), |ui| kind_choice(ui, "account-kind", &mut chosen, &kinds));
        if chosen != f.kind {
            f.kind_chosen = true;
            f.select_kind(chosen);
            if chosen == AccountKind::Pop && f.pop_host.is_empty() && !f.found_source.as_deref().is_some_and(|s| s.starts_with("PACC (partial)")) {
                f.guess_pop();
            }
        }
        ui.add_space(2.0);
        about(ui, t, kind_about(f.kind));
    }
    ui.add_space(8.0);
    let pop = match f.kind {
        AccountKind::Imap => false,
        AccountKind::Pop => true,
        AccountKind::Graph => return,
        AccountKind::Ews => {
            field_label(ui, "Exchange server");
            ui.add_sized(
                [w, crate::sizes::CONTROL_H],
                crate::widgets::line_edit(&mut f.ews_url).hint_text(tl!("Found automatically when left empty")),
            );
            ui.add_space(6.0);
            field_label(ui, "User name");
            ui.add_sized(
                [w, crate::sizes::CONTROL_H],
                crate::widgets::line_edit(&mut f.username).hint_text(tl!("DOMAIN\\user, or the email address")),
            );
            user_agent_field(ui, t, w, &mut f.user_agent);
            checking::under(ui, t, said, Field::Incoming);
            return;
        }
        AccountKind::Jmap => {
            field_label(ui, "JMAP session address");
            if ui
                .add_sized([w, crate::sizes::CONTROL_H], crate::widgets::line_edit(&mut f.jmap_url).hint_text("https://api.example.com/jmap/session"))
                .changed()
            {
                f.kind_chosen = true;
                f.jmap_approved = false;
            }
            ui.add_space(6.0);
            field_label(ui, "User name");
            ui.add_sized([w, crate::sizes::CONTROL_H], crate::widgets::line_edit(&mut f.username).hint_text(tl!("Usually the email address")));
            checking::under(ui, t, said, Field::Incoming);
            return;
        }
    };
    // Who signs in, for both servers.
    field_label(ui, "User name");
    let mut edited =
        ui.add_sized([w, crate::sizes::CONTROL_H], crate::widgets::line_edit(&mut f.username).hint_text(tl!("Usually the email address"))).changed();
    ui.add_space(8.0);
    // Each server: where it is, then how it's signed in to.
    edited |= if pop {
        server_row(ui, w, Server::Pop, "", &mut f.pop_host, &mut f.pop_port, &mut f.pop_security, !s.org.require_encryption)
    } else {
        server_row(ui, w, Server::Imap, "", &mut f.imap_host, &mut f.imap_port, &mut f.imap_security, !s.org.require_encryption)
    };
    checking::under(ui, t, said, Field::Incoming);
    f.sign_in.incoming_ui(ui);
    ui.add_space(8.0);
    edited |= server_row(ui, w, Server::Smtp, "", &mut f.smtp_host, &mut f.smtp_port, &mut f.smtp_security, !s.org.require_encryption);
    checking::under(ui, t, said, Field::Outgoing);
    f.sign_in.outgoing_ui(ui);
    // Its own user name only matters when it's signed in to.
    if f.sign_in.outgoing != mailcraft_engine::model::SignInMethod::None {
        f.smtp_sign_in.ui(ui, w);
        checking::under(ui, t, said, Field::SmtpPassword);
    }
    f.servers_edited |= edited;
    clear_text_warning(ui, t, if pop { f.pop_security } else { f.imap_security }, f.smtp_security);
    if pop {
        // What most leave as it is, each in a part of its own, closed, saying what it's set to.
        ui.add_space(6.0);
        f.pop_keep.ui(ui, t);
        // Outlook's "use an existing data file": mail kept from before comes in first.
        let hint = tl!("Mail from an old .pst or .mailcraft file comes in first");
        let note = if f.pst.trim().is_empty() { hint } else { f.pst.trim() };
        disclosure(ui, t, &mut f.pst_open, "Existing data file (optional)", Some(note));
        if f.pst_open {
            indented(ui, |ui| {
                if widgets::field_and_button(ui, &mut f.pst, hint, tl!("Browse…")) {
                    acts.push(Action::PickAccountDataFile);
                }
            });
        }
    }
}

/// "Mail server" over its drop-down of `kinds`: the same in adding an account and changing one.
pub(super) fn kind_choice(ui: &mut Ui, id: &str, kind: &mut AccountKind, kinds: &[AccountKind]) {
    field_label(ui, "Mail server");
    let r = egui::ComboBox::from_id_salt(id)
        .width(ui.available_width().min(280.0))
        .selected_text(kind_name(*kind))
        .show_choices(ui, |ui| {
            for k in kinds {
                ui.selectable_value(kind, *k, kind_name(*k));
            }
        })
        .response
        // Its name over it is painted, not handed on.
        .accessible_name(tl!("Mail server"));
    crate::drop_down::keys(ui, &r, kind, kinds);
}

/// Each kind of mail server's name, as it's chosen.
fn kind_name(kind: AccountKind) -> &'static str {
    match kind {
        AccountKind::Imap => tl!("IMAP and SMTP"),
        AccountKind::Pop => tl!("POP and SMTP"),
        AccountKind::Jmap => tl!("JMAP"),
        AccountKind::Graph => tl!("Exchange (Microsoft 365)"),
        AccountKind::Ews => tl!("Exchange server (EWS)"),
    }
}

/// What each kind of mail server is, in a line, said under the choice.
fn kind_about(kind: AccountKind) -> &'static str {
    match kind {
        AccountKind::Imap => tl!("Mail stays on the server and looks the same on every device."),
        AccountKind::Pop => tl!("Mail is downloaded to this computer. The server can keep a copy for a while."),
        AccountKind::Jmap => tl!("A newer way to reach your mail, offered by some providers such as Fastmail."),
        AccountKind::Graph => tl!(
            "Syncs through Microsoft Graph, for work and school accounts where IMAP is switched off. You sign in with Microsoft in the browser: no password is stored."
        ),
        AccountKind::Ews => {
            tl!("For Exchange servers run by your organisation, through Exchange Web Services. Signs in with your network user name and password.")
        }
    }
}

/// The servers in a line, for the server settings while they're closed; none before there are
/// any to name.
fn servers_named(f: &AccountForm) -> Option<String> {
    Some(match f.kind {
        AccountKind::Graph => tl!("Exchange (Microsoft 365)").to_string(),
        AccountKind::Ews if !f.ews_url.trim().is_empty() => tf!("Server: {url} (EWS)", url = f.ews_url.trim()),
        AccountKind::Jmap if !f.jmap_url.trim().is_empty() => tf!("Server: {url} (JMAP)", url = f.jmap_url.trim()),
        AccountKind::Pop if !f.pop_host.is_empty() => tf!(
            "Servers: {pop} (POP {pop_port}), {smtp} (SMTP {smtp_port})",
            pop = f.pop_host,
            pop_port = f.pop_port,
            smtp = f.smtp_host,
            smtp_port = f.smtp_port
        ),
        _ if !f.imap_host.is_empty() => tf!(
            "Servers: {imap} (IMAP {imap_port}), {smtp} (SMTP {smtp_port})",
            imap = f.imap_host,
            imap_port = f.imap_port,
            smtp = f.smtp_host,
            smtp_port = f.smtp_port
        ),
        _ => return None,
    })
}

/// What looking the address's settings up came to, under the address: found, still looking, or
/// nothing published.
fn found_note(ui: &mut Ui, f: &AccountForm, s: &Session, t: &Tokens) {
    let email = f.email.trim().to_ascii_lowercase();
    match (&f.found_source, s.discovered.get(&email)) {
        // Said plainly (it named where they came from: "the ISP database", in English), in grey:
        // nothing to act on.
        (Some(source), _) if source.starts_with("guessed IMAP/SMTP settings") && f.found_for.as_deref() == Some(email.as_str()) => {
            ui.add_space(4.0);
            about(ui, t, tl!("No published IMAP/SMTP settings: check the server names under Server settings."));
        }
        (Some(source), _) if f.found_for.as_deref() == Some(email.as_str()) => {
            ui.add_space(4.0);
            let domain = email.rsplit_once('@').map_or(email.as_str(), |(_, d)| d);
            about(ui, t, &tf!("Found the server settings for {domain}.", domain = domain));
            if source.contains("PACC") || source.contains("JMAP") {
                about(ui, t, source);
            }
        }
        (_, Some(None)) => {
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label(RichText::new(tl!("Looking up the server settings…")).color(t.faint).small());
            });
        }
        (_, Some(Some((None, _)))) => {
            ui.add_space(4.0);
            about(ui, t, tl!("No published settings: the usual server names are filled in. Check them under Server settings."));
        }
        _ => {}
    }
}

/// The provider to sign in with through the browser (OAuth), when this copy can: Microsoft for
/// Exchange (Microsoft 365), else the one the incoming server belongs to.
fn browser_sign_in(f: &AccountForm, s: &Session) -> Option<&'static str> {
    let p = if f.kind == AccountKind::Graph {
        Some("microsoft")
    } else if f.kind != AccountKind::Jmap {
        // Preserve the existing OAuth option for EWS as well as IMAP/POP.
        // JMAP must not inherit the provider inferred from an unrelated IMAP host.
        mailcraft_engine::model::oauth_provider_for(&f.imap_host)
    } else {
        None
    };
    p.filter(|p| s.oauth_available.iter().any(|a| a == p))
}

/// Under the password: why an account can't be added without browser sign-in this copy lacks;
/// or, for a provider that takes a password and also signs in through the browser, that way
/// (the provider, when it's clicked).
fn browser_note(ui: &mut Ui, f: &AccountForm, t: &Tokens, consumer: bool, provider: Option<&'static str>) -> Option<&'static str> {
    let warn = |ui: &mut Ui, s: &str| {
        ui.add_space(6.0);
        ui.add(egui::Label::new(RichText::new(s).color(t.warn).small()).wrap());
    };
    if consumer && provider.is_none() {
        warn(
            ui,
            tl!(
                "Outlook.com, Hotmail and Live addresses only connect with Sign in with Microsoft: Microsoft no longer accepts passwords from mail apps. This copy of MailCraft wasn't built with Microsoft sign-in, so it can't add this account."
            ),
        );
        return None;
    }
    if f.kind == AccountKind::Graph && provider.is_none() {
        warn(ui, tl!("Signing in with Microsoft isn't set up in this copy of MailCraft."));
        return None;
    }
    // The main button signs in through the browser when it's the only way; here it's the other.
    let p = provider.filter(|_| f.kind != AccountKind::Graph && !consumer)?;
    ui.add_space(6.0);
    let name = if p == "google" { "Google" } else { "Microsoft" };
    let mut clicked = false;
    // Outlined: Connect is the dialog's main button (both were filled in the app colour).
    ui.horizontal(|ui| {
        let label = tf!("Sign in with {provider}", provider = name);
        clicked = widgets::outline_button(ui, crate::icons::Icon::Person, &label, t, !f.email.trim().is_empty()).clicked();
        ui.label(RichText::new(tl!("in your browser: no password stored")).color(t.faint).small());
    });
    clicked.then_some(p)
}

/// `account.add` signing in through the browser with `provider`: no password, nor a way to sign
/// in with one.
fn submit_signed_in(f: &mut AccountForm, provider: &str, acts: &mut Vec<Action>) {
    f.error = None;
    let mut params = f.params();
    params["oauth"] = json!(provider);
    if let Some(o) = params.as_object_mut() {
        for key in ["password", "signIn", "smtpSignIn"] {
            o.remove(key);
        }
    }
    acts.push(Action::Submit("account.add", params));
}

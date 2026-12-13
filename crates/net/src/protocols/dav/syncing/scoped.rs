//! Public-client DAV: each service gets its own scoped HTTP transport.
//! A single result is merged by the engine, but no cross-service writes.

use super::*;

/// Explicit approved starting addresses, with one client per service.
/// The absent service's data is not read, pushed or cleared.
pub(crate) fn sync_public(
    clients: (Option<(&Dav, &str)>, Option<(&Dav, &str)>),
    at: &Where,
    pim: &Pim,
    now: i64,
    local: mailcraft_model::zone::Zone,
) -> Result<DavSync> {
    let (calendar, contacts) = clients;
    let mut out = DavSync { checked: now, homes_kept: true, ..Default::default() };
    if calendar.is_none() && contacts.is_none() {
        out.dav_skipped = true;
        return Ok(out);
    }

    // Validate both starting addresses and cached homes before doing any
    // writes. Never discover an unapproved address or use a legacy client.
    let home = |kind, (dav, address): (&Dav, &str), cached: &Option<String>| -> Result<String> {
        if dav.public_kind() != Some(kind) {
            return Err(NetError::Refused("DAV client does not match the approved OAuth service".into()));
        }
        dav.check_href(address)?;
        if let Some(cached) = cached.as_ref().filter(|h| !h.is_empty()) {
            dav.check_href(cached)?;
            return Ok(cached.clone());
        }
        dav.home_given(kind, address)
    };
    if let Some(pair) = calendar {
        out.caldav_home = Some(home(Kind::Calendars, pair, &pim.caldav_home)?);
    }
    if let Some(pair) = contacts {
        out.carddav_home = Some(home(Kind::Contacts, pair, &pim.carddav_home)?);
    }
    out.homes_kept = (calendar.is_none() || out.caldav_home == pim.caldav_home) && (contacts.is_none() || out.carddav_home == pim.carddav_home);

    let origins = |home: &Option<String>| -> Vec<String> { home.iter().filter_map(|h| Url::parse(h).ok()).map(|u| u.origin()).collect() };
    if let Some((dav, _)) = calendar {
        let home = out.caldav_home.as_deref().ok_or_else(|| NetError::Protocol("missing approved calendar home".into()))?;
        out.auto_schedule = Some(dav.schedules(home)?);
        let schedules = out.auto_schedule.unwrap_or(pim.auto_schedule);
        let run = Run { dav, at: *at, pim, now, local, schedules, origins: origins(&out.caldav_home) };
        let mut refetch = Vec::new();
        run.push_deletions(&mut out, &mut refetch)?;
        run.push_events(&mut out, &mut refetch)?;
        run.push_tasks(&mut out, &mut refetch)?;
        run.make_task_lists(&mut out)?;
        run.read_calendars(&refetch, &mut out)?;
        let asked = server_default(dav, pim, &out, schedules);
        out.default_calendar_failed = asked.as_ref().is_some_and(Option::is_none);
        out.default_calendar = asked.flatten();
    }
    if let Some((dav, _)) = contacts {
        let run = Run { dav, at: *at, pim, now, local, schedules: false, origins: origins(&out.carddav_home) };
        let mut refetch = Vec::new();
        run.push_deletions(&mut out, &mut refetch)?;
        run.push_cards(&mut out)?;
        run.read_books(&mut out)?;
    }
    // Preserve unselected homes in the engine's existing combined result.
    if calendar.is_none() {
        out.caldav_home = pim.caldav_home.clone();
    }
    if contacts.is_none() {
        out.carddav_home = pim.carddav_home.clone();
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::oauth::public_client::Grant;

    #[test]
    fn public_dav_rejects_wrong_service_and_unapproved_cached_home_before_io() {
        let grant = Grant::test_dav_grant(true);
        let calendar = Dav::oauthbearer(Kind::Calendars, "https://mail.example.org/cal/", &grant).unwrap();
        let contacts = Dav::oauthbearer(Kind::Contacts, "https://mail.example.org/card/", &grant).unwrap();
        let mut pim = Pim::default();
        pim.caldav_home = Some("https://mail.example.org/card/".into());
        let at = Where::default();
        let local = mailcraft_model::zone::Zone::UTC;
        assert!(sync_public((Some((&contacts, "https://mail.example.org/card/")), None), &at, &pim, 1, local).is_err());
        assert!(sync_public((Some((&calendar, "https://mail.example.org/cal/")), None), &at, &pim, 1, local).is_err());
        let skipped = sync_public((None, None), &at, &pim, 1, local).unwrap();
        assert!(skipped.dav_skipped && skipped.homes_kept);
        assert!(skipped.calendars.is_none() && skipped.books.is_none());
    }

    #[test]
    fn public_dav_multiget_checks_href_before_io() {
        let grant = Grant::test_dav_grant(true);
        let calendar = Dav::oauthbearer(Kind::Calendars, "https://mail.example.org/cal/", &grant).unwrap();
        let collection = "https://mail.example.org/cal/one/";
        assert!(calendar.multiget(Kind::Contacts, collection, &[]).is_err());
        for href in ["https://mail.example.org/card/a.vcf", "https://mail.example.org/cal/two/a.ics", "https://other.example.org/cal/one/a.ics"] {
            assert!(calendar.multiget(Kind::Calendars, collection, &[href.into()]).is_err());
        }
        assert!(calendar.discover(Kind::Calendars, "alice@example.org", "mail.example.org").is_err());
    }
}

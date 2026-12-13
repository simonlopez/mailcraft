//! Resolve PACC DAV context paths without credentials, before user approval.
//! The grant is bound to the final context path, not the discovery front door.

use super::*;

/// A digest-checked starting address may be outside the protected-resource
/// list (a well-known front door). Every new origin must be explicitly listed
/// by the validated issuer before probing it, even anonymously. The final
/// destination must be listed regardless of whether a redirect occurred.
pub(super) fn resolve(
    metadata: &Metadata,
    address: &str,
    scope: &str,
    mut send: impl FnMut(&http::Request) -> Result<http::Response>,
) -> Result<String> {
    let denied = || NetError::Refused("DAV discovery did not resolve an approved OAuth resource".into());
    metadata.selected_scopes(&[scope])?;
    let checked = |address: &str| https(address, true).filter(|url| url.port == 443 && !url.path.contains(';')).ok_or_else(denied);
    let mut url = checked(address)?;
    for _ in 0..=http::MAX_REDIRECTS {
        let address = format!("{}{}", url.origin(), url.path);
        let req = http::Request {
            method: "PROPFIND".into(),
            url: address.clone(),
            headers: vec![
                ("Depth".into(), "0".into()),
                ("Content-Type".into(), "application/xml; charset=utf-8".into()),
                ("Accept".into(), "application/xml, text/xml".into()),
            ],
            body: b"<?xml version=\"1.0\"?><propfind xmlns=\"DAV:\"><prop><current-user-principal/></prop></propfind>".to_vec(),
            max: 1 << 20,
        };
        let response = send(&req)?;
        if let Some(next) = http::next_hop(&url, &response)? {
            let target = format!("{}{}", next.origin(), next.path);
            let next = checked(&target)?;
            if next.origin() != url.origin() && !metadata.permits_resource(&target) {
                return Err(denied());
            }
            url = next;
            continue;
        }
        if !matches!(response.status, 207 | 401) || !metadata.permits_resource(&address) {
            return Err(denied());
        }
        return Ok(address);
    }
    Err(NetError::Protocol("too many DAV discovery redirects".into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn metadata() -> Metadata {
        let mut metadata = Metadata::test_metadata();
        metadata.scopes.extend([CALENDARS.into(), CONTACTS.into()]);
        metadata.protected_resources = Some(vec!["https://calendar.example.org/dav/".into(), "https://contacts.example.org/card/".into()]);
        metadata
    }

    fn redirect(to: &str) -> http::Response {
        http::Response { status: 307, headers: vec![("Location".into(), to.into())], ..Default::default() }
    }

    #[test]
    fn anonymous_cross_origin_probe_selects_final_resource() {
        let metadata = metadata();
        let initial = "https://mail.example.org/.well-known/caldav";
        let final_url = "https://calendar.example.org/dav/";
        let mut urls = Vec::new();
        let resolved = resolve(&metadata, initial, CALENDARS, |req| {
            assert_eq!(req.method, "PROPFIND");
            assert!(req.headers.iter().any(|(name, value)| name == "Depth" && value == "0"));
            assert!(req.headers.iter().all(|(name, _)| !name.eq_ignore_ascii_case("Authorization") && !name.eq_ignore_ascii_case("Cookie")));
            urls.push(req.url.clone());
            Ok(if urls.len() == 1 { redirect(final_url) } else { http::Response { status: 401, ..Default::default() } })
        })
        .unwrap();
        assert_eq!(urls, [initial, final_url]);
        assert_eq!(resolved, final_url);
        assert!(metadata.resource_indicators(&[initial]).is_err());
        assert_eq!(metadata.resource_indicators(&[&resolved]).unwrap(), [final_url]);
    }

    #[test]
    fn anonymous_probe_refuses_unlisted_origins_downgrades_and_unsafe_paths() {
        let metadata = metadata();
        let initial = "https://mail.example.org/.well-known/caldav";
        for to in [
            "https://other.example.org/dav/",
            "https://calendar.example.org:8443/dav/",
            "http://calendar.example.org/dav/",
            "https://calendar.example.org/dav/%2e%2e/",
            "https://calendar.example.org/dav/other?query=1",
            "https://calendar.example.org/dav-other/",
        ] {
            let mut requests = 0;
            assert!(
                resolve(&metadata, initial, CALENDARS, |_| {
                    requests += 1;
                    Ok(redirect(to))
                })
                .is_err()
            );
            assert_eq!(requests, 1, "{to}");
        }
        assert!(resolve(&metadata, initial, "unadvertised-scope", |_| panic!("unapproved scope probed")).is_err());
        assert!(resolve(&metadata, initial, CALENDARS, |_| Ok(http::Response { status: 401, ..Default::default() })).is_err());
    }

    #[test]
    fn anonymous_probe_bounds_loops_and_requires_successful_final_response() {
        let metadata = metadata();
        let start = "https://calendar.example.org/dav/";
        let mut requests = 0;
        assert!(
            resolve(&metadata, start, CALENDARS, |_| {
                requests += 1;
                Ok(redirect("/dav/"))
            })
            .is_err()
        );
        assert_eq!(requests, http::MAX_REDIRECTS + 1);
        for status in [200, 403, 404, 500] {
            assert!(resolve(&metadata, start, CALENDARS, |_| Ok(http::Response { status, ..Default::default() })).is_err());
        }
    }

    #[test]
    fn resolved_dav_address_is_the_approved_endpoint_not_the_front_door() {
        let mut metadata = metadata();
        metadata.protected_resources.as_mut().unwrap().push("https://mail.example.org/jmap".into());
        let initial = "https://mail.example.org/.well-known/caldav";
        let final_url = "https://calendar.example.org/dav/";
        let resolved = resolve(&metadata, initial, CALENDARS, |req| {
            Ok(if req.url == initial { redirect(final_url) } else { http::Response { status: 207, ..Default::default() } })
        })
        .unwrap();
        let mut discovery = Discovery {
            services: super::super::super::Settings { caldav: Some(resolved), ..Default::default() },
            metadata,
            identity: UsernameEndpoint::test_endpoint(),
        };
        let candidate = discovery.candidate("alice@example.org").unwrap();
        assert!(candidate.source.contains(final_url));
        assert_eq!(candidate.config.dav.as_ref().unwrap().caldav, final_url);
        assert_eq!(discovery.selection(&candidate.config).unwrap().endpoints, [final_url]);
        let mut changed = candidate.config.clone();
        changed.dav.as_mut().unwrap().caldav = initial.into();
        changed.pacc_dav_tls13.clone_from(&changed.dav);
        assert!(discovery.selection(&changed).is_err());
        discovery.services.caldav = Some("https://calendar.example.org/dav/new/".into());
        assert_ne!(discovery.approval(), candidate.source);
        assert!(discovery.selection(&candidate.config).is_err());
    }
}

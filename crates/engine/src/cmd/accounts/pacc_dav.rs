//! Explicit approval for the final origin of a password-based PACC DAV redirect.

use super::*;

pub(super) fn approve_redirect(v: &Value, discovered: Option<&AccountConfig>, config: &mut AccountConfig) -> Result<(), CmdError> {
    let Some(candidate) = discovered else { return Ok(()) };
    let Some(original) = &candidate.pacc_dav_redirect_from else { return Ok(()) };
    let (Some(verified), Some(chosen)) = (&candidate.pacc_dav_tls13, &config.dav) else { return Ok(()) };
    // A manually entered unrelated DAV server remains a manual configuration.
    // A partially selected discovered redirect cannot shed its TLS provenance.
    if ![&chosen.caldav, &chosen.carddav].into_iter().any(|a| !a.is_empty() && (a == &verified.caldav || a == &verified.carddav)) {
        return Ok(());
    }
    let approved = |address: &str| {
        address.is_empty()
            || v.get("paccDavApproved")
                .and_then(Value::as_array)
                .is_some_and(|urls| urls.iter().any(|url| url.as_str() == Some(address)))
    };
    let incoming = config.pop.as_ref().unwrap_or(&config.imap);
    if config.oauth.is_some()
        || config.is_api()
        || incoming != original
        || !config.pacc_mail_tls13.contains(incoming)
        || chosen != verified
        || config.pacc_dav_tls13.as_ref() != Some(verified)
        || !approved(&chosen.caldav)
        || !approved(&chosen.carddav)
    {
        return Err(CmdError::Params("approve the exact redirected DAV addresses for the selected PACC mail server".into()));
    }
    config.pacc_dav_redirect_from = Some(original.clone());
    Ok(())
}

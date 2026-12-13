//! Native public-client account grants: explicit installation, worker ownership,
//! and retirement. The account wizard must approve the actual endpoint and
//! confirmed identity before installing a grant. No legacy password fallback.

use super::*;
use crate::autoconfig::oauth_public::{CALENDARS, CONTACTS, Discovery, MAIL};
use crate::dav::{Dav, Kind};
use crate::oauth::public_client::{self, AuthorizationCode, Grant, PROVIDER, SharedGrant};
use mailcraft_model::SignInMethod;

pub(super) fn is_public(account: &AccountConfig) -> bool {
    account.oauth.as_deref() == Some(PROVIDER)
}

fn missing() -> NetError {
    NetError::Auth("the public-client OAuth account needs an approved authorization".into())
}

/// Retain the exact connection configuration approved with the grant.
pub(super) struct PublicAccount {
    account: AccountConfig,
    state: Mutex<PublicState>,
}

enum PublicState {
    Pending(mailcraft_model::DiscoverRules),
    Authorizing,
    Failed,
    Active(Box<SharedGrant>),
    Retired,
}

impl PublicAccount {
    fn validate(account: &AccountConfig, grant: &Grant, creds: &dyn Credentials) -> Result<()> {
        if account.id.is_empty()
            || !is_public(account)
            || account.graph.is_some()
            || account.ews.is_some()
            || account.pacc_dav_redirect_from.is_some()
            || account.oauth_user.is_none()
            || account.oauth_user != grant.tokens().user
        {
            return Err(missing());
        }
        if let Some(url) = &account.jmap {
            if !account.jmap_tls13 || account.pop.is_some() {
                return Err(missing());
            }
            grant.http_bearer(&jmap::session_url(url), MAIL)?;
        } else if !account.is_calendar_only() {
            // No separately named SMTP login, manual port or legacy password
            // sign-in may silently inherit an approved public-client grant.
            let (incoming, port) = account.pop.as_ref().map_or((&account.imap, 993), |pop| (pop, 995));
            if account.smtp_username.is_some()
                || account.sign_in != SignInMethod::Automatic
                || account.smtp_sign_in != SignInMethod::Automatic
                || !account.pacc_mail_tls13.contains(incoming)
                || !account.pacc_mail_tls13.contains(&account.smtp)
            {
                return Err(missing());
            }
            grant.mail_bearer(incoming, port)?;
            grant.mail_bearer(&account.smtp, 465)?;
        }
        if let Some((calendars, contacts)) = account.public_jmap_pim {
            let url = account.jmap.as_deref().ok_or_else(missing)?;
            if account.dav.as_ref().is_some_and(|dav| (calendars && !dav.caldav.is_empty()) || (contacts && !dav.carddav.is_empty())) {
                return Err(missing());
            }
            for (selected, scope) in [(calendars, CALENDARS), (contacts, CONTACTS)] {
                if selected {
                    grant.http_bearer(&jmap::session_url(url), scope)?;
                }
            }
        }
        // Validate each explicit DAV service independently. No automatic
        // alternative, separate password or unapproved address is inherited.
        if let Some(settings) = &account.dav {
            if settings.username.is_some()
                || (!settings.caldav.is_empty() || !settings.carddav.is_empty()) && account.pacc_dav_tls13.as_ref() != Some(settings)
            {
                return Err(missing());
            }
            for (kind, address) in [(Kind::Calendars, &settings.caldav), (Kind::Contacts, &settings.carddav)] {
                if !address.is_empty() {
                    Dav::oauthbearer(kind, address, grant)?;
                }
            }
        }
        // Exchange/resume must already have saved this exact verified grant.
        let stored = creds.load_public_grant(account)?.ok_or_else(missing)?;
        if stored.encode()? != grant.saved()?.encode()? {
            return Err(missing());
        }
        Ok(())
    }

    fn active(account: &AccountConfig, grant: Grant) -> Self {
        Self { account: account.clone(), state: Mutex::new(PublicState::Active(Box::new(SharedGrant::new(grant)))) }
    }

    fn pending(account: &AccountConfig, rules: mailcraft_model::DiscoverRules) -> Self {
        Self { account: account.clone(), state: Mutex::new(PublicState::Pending(rules)) }
    }

    fn authorizing(account: &AccountConfig) -> Self {
        Self { account: account.clone(), state: Mutex::new(PublicState::Authorizing) }
    }

    fn still_authorizing(&self) -> bool {
        self.state.lock().is_ok_and(|state| matches!(*state, PublicState::Authorizing))
    }

    fn cancel_authorization(&self) {
        if let Ok(mut state) = self.state.lock()
            && matches!(*state, PublicState::Authorizing | PublicState::Failed)
        {
            *state = PublicState::Retired;
        }
    }

    fn authorization_failed(&self) -> bool {
        self.state.lock().is_ok_and(|state| matches!(*state, PublicState::Authorizing | PublicState::Failed))
    }

    /// The browser wait never owns this mutex. Removal or replacement may
    /// retire the attempt before the code returns, in which case no exchange
    /// or credential write takes place. Persist and publish under one lock.
    fn finish_authorization(&self, code: AuthorizationCode, creds: &dyn Credentials) -> Result<()> {
        let mut state = self.state.lock().map_err(|_| missing())?;
        if !matches!(*state, PublicState::Authorizing) {
            return Err(missing());
        }
        *state = PublicState::Retired;
        let result = code.exchange_for_account(&self.account, |saved| creds.save_public_grant(&self.account, saved)).and_then(|grant| {
            Self::validate(&self.account, &grant, creds)?;
            Ok(grant)
        });
        match result {
            Ok(grant) => {
                *state = PublicState::Active(Box::new(SharedGrant::new(grant)));
                Ok(())
            }
            Err(error) => {
                creds.delete_public_grant(&self.account);
                *state = PublicState::Failed;
                Err(error)
            }
        }
    }

    fn update_rules(&self, rules: &mailcraft_model::DiscoverRules) {
        if let Ok(mut state) = self.state.lock()
            && let PublicState::Pending(current) = &mut *state
        {
            current.clone_from(rules);
        }
    }

    /// The account thread resolves fresh discovery before contacting the token
    /// endpoint. Both account workers share this one pending/active owner.
    fn with<T>(&self, creds: &dyn Credentials, rejected: Option<u64>, use_grant: impl FnOnce(&Grant) -> Result<T>) -> Result<(u64, T)> {
        let mut state = self.state.lock().map_err(|_| missing())?;
        if let PublicState::Pending(rules) = &*state {
            let saved = creds.load_public_grant(&self.account)?.ok_or_else(missing)?;
            saved.matches_account(&self.account)?;
            let discovery = Discovery::discover(&self.account.email, rules)?;
            let selection = discovery.selection(&self.account)?;
            let endpoints: Vec<&str> = selection.endpoints.iter().map(String::as_str).collect();
            let username = self.account.oauth_user.as_deref().ok_or_else(missing)?;
            let mut grant = saved.restore(discovery.metadata(), discovery.identity(), &endpoints, &selection.scopes, username)?;
            // From this point a failed or uncertain refresh must never reuse
            // the stored refresh token in this process, even if deletion fails.
            *state = PublicState::Retired;
            self.rotate(creds, &mut grant)?;
            Self::validate(&self.account, &grant, creds)?;
            *state = PublicState::Active(Box::new(SharedGrant::new(grant)));
        }
        let PublicState::Active(grant) = &*state else { return Err(missing()) };
        grant.with(rejected, |grant| self.rotate(creds, grant), use_grant)
    }

    fn rotate(&self, creds: &dyn Credentials, grant: &mut Grant) -> Result<()> {
        grant.refresh(|saved| creds.save_public_grant(&self.account, saved)).inspect_err(|_| {
            // The refresh request may have consumed the old token.
            creds.delete_public_grant(&self.account);
        })
    }

    fn retire(&self) {
        if let Ok(mut state) = self.state.lock() {
            if let PublicState::Active(grant) = &*state {
                grant.retire();
            }
            *state = PublicState::Retired;
        }
    }

    fn matches(&self, account: &AccountConfig) -> bool {
        self.account.id == account.id && self.account.same_connection(account)
    }

    pub(super) fn is_current(&self, generation: u64) -> bool {
        self.state.lock().is_ok_and(|state| matches!(&*state, PublicState::Active(grant) if grant.is_current(generation)))
    }
}

impl Pool {
    pub(super) fn cancel_public_authorizations(&self) {
        for owner in self.public_grants.values() {
            owner.cancel_authorization();
        }
    }

    /// Start a browser flow only for an explicitly approved configuration.
    /// The approval text is an exact metadata snapshot, not an arbitrary URL.
    pub(super) fn sign_in_public(&mut self, account: AccountConfig, rules: mailcraft_model::DiscoverRules, approval: String) {
        let fail = |sink: &Sink, id: String, error: String| sink.emit(Event::Status { account: id, status: SyncStatus::NeedsPassword { error } });
        if self.offline || !is_public(&account) || account.id.is_empty() || account.oauth_user.is_none() {
            return fail(&self.sink, account.id, "public-client authorization requires an approved online account".into());
        }
        self.forget_public_authorization(&account);
        self.configs.insert(account.id.clone(), account.clone());
        self.public_rules.insert(account.id.clone(), rules.clone());
        let owner = Arc::new(PublicAccount::authorizing(&account));
        self.public_grants.insert(account.id.clone(), owner.clone());
        let (sink, creds, id) = (self.sink.clone(), self.creds.clone(), account.id.clone());
        self.sink.emit(Event::Status { account: id.clone(), status: SyncStatus::Connecting });
        let attempt = owner.clone();
        let spawned = super::routing::threads::spawn("mail-public-sign-in", move || {
            let result = (|| {
                let discovery = Discovery::discover(&account.email, &rules)?;
                if discovery.approval() != approval || !attempt.still_authorizing() {
                    return Err(NetError::Refused("OAuth discovery changed; review and approve the services again".into()));
                }
                let selection = discovery.selection(&account)?;
                let registration = discovery.metadata().register(&selection.scopes)?;
                let endpoints: Vec<&str> = selection.endpoints.iter().map(String::as_str).collect();
                let mut open = |url: &str| {
                    if !attempt.still_authorizing() {
                        return Err("authorization was cancelled".into());
                    }
                    sink.emit(Event::OpenUrl { url: url.into() });
                    Ok(())
                };
                let code = public_client::authorize(
                    discovery.metadata(),
                    &registration,
                    &endpoints,
                    discovery.identity(),
                    account.oauth_user.as_deref(),
                    &account.email,
                    &mut open,
                    Duration::from_secs(5 * 60),
                )?;
                attempt.finish_authorization(code, creds.as_ref())
            })();
            match result {
                Ok(()) if attempt.is_current(1) => sink.emit(Event::SignedIn { account: account.id, user: account.oauth_user }),
                Ok(()) => {}
                Err(e) if attempt.authorization_failed() => {
                    attempt.retire();
                    fail(&sink, account.id, e.to_string());
                }
                Err(e) => {
                    // A retired attempt may have been removed or replaced.
                    // Never write a credential or emit a stale success.
                    log::debug!("public-client authorization ended: {e}");
                }
            }
        });
        if let Err(e) = spawned {
            owner.retire();
            fail(&self.sink, id, format!("the sign-in couldn't begin: {e}"));
        }
    }

    /// Install a verified, already persisted grant for an explicitly approved
    /// native mail account. The caller must complete authorization or freshly
    /// revalidate and resume a saved grant first. The ordinary Start job then
    /// attaches this same owner to both workers; no raw token is passed as a
    /// password. Must not be called for a background replacement of a live grant.
    pub fn install_public_grant(&mut self, account: &AccountConfig, mut grant: Grant) -> Result<()> {
        if self.public_grants.contains_key(&account.id) {
            return Err(NetError::Refused("retire the previous public-client OAuth authorization before replacing it".into()));
        }
        PublicAccount::validate(account, &grant, self.creds.as_ref())?;
        grant.bind_account(account)?;
        self.creds.save_public_grant(account, &grant.saved()?)?;
        let approved = PublicAccount::active(account, grant);
        self.stop(&account.id);
        self.public_grants.insert(account.id.clone(), Arc::new(approved));
        Ok(())
    }

    /// Retire the existing authorization before starting a new authorization
    /// flow for this account. This may wait for an in-flight rotation to settle.
    pub fn forget_public_authorization(&mut self, account: &AccountConfig) {
        self.stop(&account.id);
        self.retire_public(&account.id);
        self.creds.delete_public_grant(account);
    }

    pub(super) fn public_for(&mut self, account: &AccountConfig) -> Option<Arc<PublicAccount>> {
        if let Some(approved) = self.public_grants.get(&account.id) {
            if approved.matches(account) {
                if let Some(rules) = self.public_rules.get(&account.id) {
                    approved.update_rules(rules);
                }
                return Some(approved.clone());
            }
            // A changed connection configuration cannot inherit the old approval.
            self.retire_public(&account.id);
            return None;
        }
        if !is_public(account) {
            return None;
        }
        let rules = self.public_rules.get(&account.id)?.clone();
        let approved = Arc::new(PublicAccount::pending(account, rules));
        self.public_grants.insert(account.id.clone(), approved.clone());
        Some(approved)
    }

    pub(super) fn retire_public(&mut self, id: &str) {
        if let Some(approved) = self.public_grants.remove(id) {
            approved.retire();
            self.creds.delete_public_grant(&approved.account);
        }
    }
}

impl Worker {
    fn approved_public(&self) -> Result<(&PublicAccount, &dyn Credentials)> {
        let approved = self.public_grant.as_deref().filter(|a| a.matches(&self.acc)).ok_or_else(missing)?;
        let creds = self.creds.as_deref().ok_or_else(missing)?;
        Ok((approved, creds))
    }

    pub(super) fn public_use<T>(&self, use_grant: impl FnOnce(&Grant) -> Result<T>) -> Result<(u64, T)> {
        let (approved, creds) = self.approved_public()?;
        approved.with(creds, None, use_grant)
    }

    /// One client per explicitly selected DAV service, from the same
    /// generation. No DNS, well-known guesses or password-based fallback.
    pub(super) fn public_dav_client(&self, kind: Kind, grant: &Grant) -> Result<Option<Dav>> {
        let Some(settings) = &self.acc.dav else { return Ok(None) };
        if settings.username.is_some() {
            return Err(missing());
        }
        let address = match kind {
            Kind::Calendars => &settings.caldav,
            Kind::Contacts => &settings.carddav,
        };
        if address.is_empty() {
            return Ok(None);
        }
        if self.acc.pacc_dav_tls13.as_ref() != Some(settings) {
            return Err(missing());
        }
        Dav::oauthbearer(kind, address, grant).map(Some)
    }

    pub(super) fn open_public(&mut self) -> Result<()> {
        self.public_generation = None;
        // Keep the generation even if the server refuses its access token.
        if self.acc.pop.is_some() {
            self.open_public_pop()?.quit()?;
            self.conn = Some(Conn::Pop);
            return Ok(());
        }
        let (generation, client) = self.public_use(|grant| {
            Ok(if let Some(url) = &self.acc.jmap {
                jmap::Client::connect_oauthbearer_pim(url, grant, self.acc.public_jmap_pim.unwrap_or_default()).map(Conn::Jmap)
            } else {
                Client::connect_oauthbearer(&self.acc.imap, grant).map(Conn::Imap)
            })
        })?;
        self.public_generation = Some(generation);
        self.conn = Some(client?);
        Ok(())
    }

    pub(super) fn open_public_pop(&mut self) -> Result<crate::pop::Client<Stream>> {
        let server = self.acc.pop.as_ref().ok_or_else(missing)?;
        let (generation, client) = self.public_use(|grant| Ok(crate::pop::Client::connect_oauthbearer(server, grant)))?;
        self.public_generation = Some(generation);
        client
    }

    pub(super) fn send_public_smtp(&mut self, from: &str, recipients: &[String], raw: &[u8]) -> Result<()> {
        let (generation, submission) = self.public_use(|grant| Ok(smtp::authorized_submission(&self.acc.smtp, grant, from, recipients)))?;
        if self.public_generation != Some(generation) {
            // The incoming connection may still use the previous generation.
            self.conn = None;
        }
        self.public_generation = Some(generation);
        // SMTP AUTH was serialized, but the message transfer itself need not
        // hold the refresh lock or prevent the other worker from connecting.
        submission?.send(raw, recipients)
    }

    pub(super) fn renew_public(&self, generation: u64) -> Result<()> {
        let (approved, creds) = self.approved_public()?;
        approved.with(creds, Some(generation), |_| Ok(()))?;
        Ok(())
    }

    pub(super) fn public_connection_current(&self) -> bool {
        !is_public(&self.acc)
            || self.public_generation.is_some_and(|generation| self.approved_public().is_ok_and(|(approved, _)| approved.is_current(generation)))
    }

    pub(super) fn fresh_public(&mut self) {
        if self.conn.is_none() {
            return;
        }
        match self.public_use(|_| Ok(())) {
            Ok((generation, ())) if Some(generation) == self.public_generation => {}
            Ok(_) => {
                // Reopen the scoped transport with the verified current grant
                // on the next job; never replace the raw token of a live client.
                self.conn = None;
                self.public_generation = None;
            }
            Err(_) => self.public_needs_authorization(),
        }
    }

    pub(super) fn public_needs_authorization(&mut self) {
        self.conn = None;
        self.public_generation = None;
        self.auth_failed = true;
        self.status(SyncStatus::NeedsPassword { error: "the public-client OAuth account needs authorization again".into() });
    }

    pub(super) fn public_refused(&mut self) {
        self.conn = None;
        if !self.token_retried
            && let Some(generation) = self.public_generation.take()
            && self.renew_public(generation).is_ok()
        {
            self.token_retried = true;
            let now = Instant::now();
            self.next_attempt = self.renewals.connect_at(now);
            if self.next_attempt > now {
                self.status(NetError::Refused("the OAuth resource keeps refusing renewed access tokens; trying again later".into()).status());
            } else {
                self.status(SyncStatus::Connecting);
            }
        } else {
            self.public_needs_authorization();
        }
    }
}

#[cfg(test)]
mod stalwart_live;

#[cfg(test)]
mod tests {
    use super::*;

    fn account() -> AccountConfig {
        AccountConfig {
            id: "a1".into(),
            email: "alice@example.org".into(),
            oauth: Some(PROVIDER.into()),
            oauth_user: Some("alice".into()),
            jmap: Some("https://mail.example.org/jmap".into()),
            jmap_tls13: true,
            ..Default::default()
        }
    }

    #[test]
    fn public_worker_grant_requires_persistence_identity_and_approved_endpoint() {
        let account = account();
        let creds = MemoryCredentials::default();
        assert!(PublicAccount::validate(&account, &Grant::test_mail_grant(), &creds).is_err());
        creds.save_public_grant(&account, &Grant::test_mail_grant().saved().unwrap()).unwrap();
        assert!(PublicAccount::validate(&account, &Grant::test_mail_grant(), &creds).is_ok());
        let mut changed = account.clone();
        changed.oauth_user = Some("other".into());
        assert!(PublicAccount::validate(&changed, &Grant::test_mail_grant(), &creds).is_err());
        changed = account.clone();
        changed.jmap = Some("https://other.example.org/jmap".into());
        assert!(PublicAccount::validate(&changed, &Grant::test_mail_grant(), &creds).is_err());
        changed = account;
        changed.jmap_tls13 = false;
        assert!(PublicAccount::validate(&changed, &Grant::test_mail_grant(), &creds).is_err());
    }

    #[test]
    fn public_worker_traditional_endpoints_require_exact_implicit_tls_approval() {
        use mailcraft_model::{Security, ServerConfig};

        let mut account = account();
        account.jmap = None;
        account.jmap_tls13 = false;
        account.imap = ServerConfig { host: "mail.example.org".into(), port: 993, security: Security::Tls };
        account.smtp = ServerConfig { host: "smtp.example.org".into(), port: 465, security: Security::Tls };
        let creds = MemoryCredentials::default();
        creds.save_public_grant(&account, &Grant::test_mail_grant().saved().unwrap()).unwrap();
        assert!(PublicAccount::validate(&account, &Grant::test_mail_grant(), &creds).is_err());
        account.pacc_mail_tls13 = vec![account.imap.clone(), account.smtp.clone()];
        assert!(PublicAccount::validate(&account, &Grant::test_mail_grant(), &creds).is_ok());

        let mut changed = account.clone();
        changed.smtp.port = 587;
        changed.pacc_mail_tls13.push(changed.smtp.clone());
        assert!(PublicAccount::validate(&changed, &Grant::test_mail_grant(), &creds).is_err());

        let mut changed = account.clone();
        changed.smtp_username = Some("other".into());
        assert!(PublicAccount::validate(&changed, &Grant::test_mail_grant(), &creds).is_err());
        changed.smtp_username = None;
        changed.smtp_sign_in = SignInMethod::None;
        assert!(PublicAccount::validate(&changed, &Grant::test_mail_grant(), &creds).is_err());

        let pop = ServerConfig { port: 995, ..account.imap.clone() };
        account.pop = Some(pop.clone());
        assert!(PublicAccount::validate(&account, &Grant::test_mail_grant(), &creds).is_err());
        account.pacc_mail_tls13.push(pop);
        assert!(PublicAccount::validate(&account, &Grant::test_mail_grant(), &creds).is_ok());
    }

    #[test]
    fn public_worker_dav_services_require_separate_scope_and_exact_approval() {
        let mut account = account();
        let creds = MemoryCredentials::default();
        let mut settings = mailcraft_model::DavSettings {
            caldav: "https://mail.example.org/cal/".into(),
            carddav: "https://mail.example.org/card/".into(),
            username: None,
        };
        let grant = Grant::test_dav_grant(true);
        creds.save_public_grant(&account, &grant.saved().unwrap()).unwrap();
        account.dav = Some(settings.clone());
        assert!(PublicAccount::validate(&account, &Grant::test_dav_grant(true), &creds).is_err());
        account.pacc_dav_tls13 = Some(settings.clone());
        assert!(PublicAccount::validate(&account, &grant, &creds).is_ok());

        let grant = Grant::test_dav_grant(false);
        creds.save_public_grant(&account, &grant.saved().unwrap()).unwrap();
        assert!(PublicAccount::validate(&account, &grant, &creds).is_err());
        settings.carddav.clear();
        account.dav = Some(settings.clone());
        account.pacc_dav_tls13 = Some(settings);
        assert!(PublicAccount::validate(&account, &Grant::test_dav_grant(false), &creds).is_ok());

        // The same calendar-only grant can be used without a mail server.
        account.jmap = None;
        account.jmap_tls13 = false;
        assert!(account.is_calendar_only());
        assert!(PublicAccount::validate(&account, &Grant::test_dav_grant(false), &creds).is_ok());
    }

    #[test]
    fn public_worker_missing_grant_does_not_read_or_store_password() {
        let account = account();
        let creds = Arc::new(MemoryCredentials::default());
        let pool = Pool::new(Store::memory(), creds.clone());
        creds.set(&account, "legacy-password").unwrap();
        let mut w = Worker::main_connection(account.clone(), pool.shared(), Some("given-password".into()));
        assert!(!w.settle_password());
        assert!(w.secret().is_err());
        assert!(w.connect().is_err());
        assert_eq!(creds.get(&account).as_deref(), Some("legacy-password"));
    }

    #[test]
    fn public_worker_cancelled_browser_attempt_cannot_publish_grant() {
        let account = account();
        let owner = PublicAccount::authorizing(&account);
        let creds = MemoryCredentials::default();
        assert!(owner.still_authorizing());
        assert!(owner.with(&creds, None, |_| -> Result<()> { panic!("grant published before authorization") }).is_err());
        owner.cancel_authorization();
        assert!(!owner.still_authorizing());
        assert!(!owner.authorization_failed());
        assert!(owner.with(&creds, None, |_| Ok(())).is_err());
        assert!(creds.load_public_grant(&account).unwrap().is_none());
    }

    #[test]
    fn public_worker_restart_requires_durable_approval_and_current_discovery_policy() {
        let account = account();
        let creds = Arc::new(MemoryCredentials::default());
        let mut pool = Pool::new(Store::memory(), creds.clone());
        let rules = mailcraft_model::DiscoverRules { dns: false, ..Default::default() };
        pool.public_rules.insert(account.id.clone(), rules);
        let owner = pool.public_for(&account).unwrap();
        let second = pool.public_for(&account).unwrap();
        assert!(Arc::ptr_eq(&owner, &second));

        let mut grant = Grant::test_mail_grant();
        creds.save_public_grant(&account, &grant.saved().unwrap()).unwrap();
        assert!(owner.with(creds.as_ref(), None, |_| -> Result<()> { panic!("unbound grant published") }).is_err());
        grant.bind_account(&account).unwrap();
        creds.save_public_grant(&account, &grant.saved().unwrap()).unwrap();
        assert!(owner.with(creds.as_ref(), None, |_| -> Result<()> { panic!("disabled discovery bypassed") }).is_err());
        // Discovery failed before any refresh request; the stored grant is
        // still intact and can be revalidated when the policy permits it.
        assert_eq!(creds.load_public_grant(&account).unwrap().unwrap().encode().unwrap(), grant.saved().unwrap().encode().unwrap());
        pool.retire_public(&account.id);
        assert!(owner.with(creds.as_ref(), None, |_| Ok(())).is_err());
        assert!(creds.load_public_grant(&account).unwrap().is_none());
    }

    #[test]
    fn public_worker_pair_shares_owner_and_configuration_changes_retire_it() {
        let account = account();
        let creds = Arc::new(MemoryCredentials::default());
        let mut pool = Pool::new(Store::memory(), creds.clone());
        let grant = Grant::test_mail_grant();
        creds.save_public_grant(&account, &grant.saved().unwrap()).unwrap();
        pool.install_public_grant(&account, grant).unwrap();
        assert!(creds.load_public_grant(&account).unwrap().unwrap().matches_account(&account).is_ok());
        let mut main = Worker::main_connection(account.clone(), pool.shared(), None);
        main.public_grant = pool.public_for(&account);
        let (tx, _) = mpsc::channel();
        let quick = main.second_connection(tx, pool.shared());
        assert!(Arc::ptr_eq(main.public_grant.as_ref().unwrap(), quick.public_grant.as_ref().unwrap()));
        assert_eq!(main.public_use(|_| Ok(())).unwrap().0, quick.public_use(|_| Ok(())).unwrap().0);
        let mut changed = account.clone();
        changed.jmap = Some("https://mail.example.org/jmap/changed".into());
        assert!(pool.public_for(&changed).is_none());
        assert!(main.public_use(|_| Ok(())).is_err());
        assert!(creds.load_public_grant(&account).unwrap().is_none());
    }
}

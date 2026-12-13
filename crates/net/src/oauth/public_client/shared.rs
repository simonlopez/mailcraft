//! Serialize refresh-token rotation for every connection of an account.
//! Never reuse a refresh token after an uncertain rotation or failed persistence.

use std::sync::Mutex;

use super::{Grant, SavedGrant};
use crate::{NetError, Result};

/// One owner of the verified grant, shared by the main and quick connections.
/// A generation identifies the access token used by a particular connection;
/// a late refusal of a superseded generation must not rotate the new token.
pub struct SharedGrant(Mutex<State>);

struct State {
    generation: u64,
    grant: Option<Grant>,
}

fn reauthorize() -> NetError {
    NetError::Auth("OAuth authorization is no longer usable; sign in again".into())
}

impl SharedGrant {
    /// The initial exchange or resume must already have persisted the refresh token.
    pub fn new(grant: Grant) -> Self {
        Self(Mutex::new(State { generation: 1, grant: Some(grant) }))
    }

    /// Use the verified current grant, refreshing if it expired. The operation
    /// sees the new grant only after its rotated token was securely persisted.
    /// Keep the operation short; build/open a scoped protocol client rather than
    /// doing a whole sync while holding the grant.
    pub fn with_current<T>(&self, persist: impl FnOnce(&SavedGrant) -> Result<()>, use_grant: impl FnOnce(&Grant) -> Result<T>) -> Result<(u64, T)> {
        self.with(None, |grant| grant.refresh(persist), use_grant)
    }

    /// Renew only if the failed connection used the still-current generation.
    /// If another connection already renewed it, reuse that authorization.
    pub fn renew_after(&self, generation: u64, persist: impl FnOnce(&SavedGrant) -> Result<()>) -> Result<u64> {
        self.with(Some(generation), |grant| grant.refresh(persist), |_| Ok(())).map(|(generation, ())| generation)
    }

    /// Forget the in-memory grant before removing its stored credential.
    /// Wait for any in-flight refresh/persistence to finish, so it cannot
    /// recreate a credential after the caller deletes it.
    pub fn retire(&self) {
        if let Ok(mut state) = self.0.lock() {
            state.grant = None;
        }
    }

    /// Check whether an established connection still carries the active, unexpired generation.
    pub(crate) fn is_current(&self, generation: u64) -> bool {
        self.0.lock().is_ok_and(|state| state.generation == generation && state.grant.as_ref().is_some_and(|grant| !grant.tokens().expired()))
    }

    pub(crate) fn with<T>(
        &self,
        rejected: Option<u64>,
        refresh: impl FnOnce(&mut Grant) -> Result<()>,
        use_grant: impl FnOnce(&Grant) -> Result<T>,
    ) -> Result<(u64, T)> {
        // A panic while rotating a credential leaves its server-side state
        // unknown. Unlike password auth, do not recover a poisoned lock.
        let mut state = self.0.lock().map_err(|_| reauthorize())?;
        let grant = state.grant.as_ref().ok_or_else(reauthorize)?;
        if grant.tokens().expired() || rejected == Some(state.generation) {
            let generation = state.generation.checked_add(1).ok_or_else(reauthorize)?;
            // Take ownership before the network call. Any failure (including a
            // lost response or keychain failure) leaves no reusable grant.
            let mut grant = state.grant.take().ok_or_else(reauthorize)?;
            refresh(&mut grant)?;
            if grant.tokens().expired() {
                return Err(reauthorize());
            }
            state.generation = generation;
            state.grant = Some(grant);
        }
        let grant = state.grant.as_ref().ok_or_else(reauthorize)?;
        Ok((state.generation, use_grant(grant)?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::autoconfig::oauth_public::{MAIL, UsernameEndpoint};
    use crate::http::Response;
    use crate::oauth::Tokens;
    use serde_json::json;
    use std::sync::Barrier;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn grant(expired: bool) -> Grant {
        Grant {
            token_url: "https://auth.example.org/token".into(),
            client_id: "client".into(),
            scope: MAIL.into(),
            identity: UsernameEndpoint::test_endpoint(),
            resources: vec!["https://mail.example.org/jmap".into()],
            account_binding: None,
            tokens: Tokens {
                access: "old-access".into(),
                refresh: Some("old-refresh".into()),
                expires_at: if expired { 0 } else { i64::MAX },
                granted: MAIL.into(),
                user: Some("alice".into()),
            },
        }
    }

    fn rotate(grant: &mut Grant, persist: impl FnOnce(&SavedGrant) -> Result<()>) -> Result<()> {
        grant.refresh_with(
            |_| {
                Ok(Response {
                    status: 200,
                    headers: vec![("Content-Type".into(), "application/json".into())],
                    body: json!({
                        "access_token": "new-access", "refresh_token": "new-refresh",
                        "token_type": "Bearer", "expires_in": 3600, "scope": MAIL
                    })
                    .to_string()
                    .into_bytes(),
                })
            },
            |_, _| Ok("alice".into()),
            persist,
        )
    }

    #[test]
    fn public_grant_concurrent_expiry_rotates_and_persists_only_once() {
        let shared = SharedGrant::new(grant(true));
        let barrier = Barrier::new(2);
        let rotations = AtomicUsize::new(0);
        let persisted = AtomicUsize::new(0);
        std::thread::scope(|scope| {
            let run = || {
                barrier.wait();
                shared
                    .with(
                        None,
                        |grant| {
                            rotations.fetch_add(1, Ordering::SeqCst);
                            rotate(grant, |saved| {
                                assert_eq!(saved.refresh_token(), "new-refresh");
                                persisted.fetch_add(1, Ordering::SeqCst);
                                Ok(())
                            })
                        },
                        |grant| {
                            assert_eq!(persisted.load(Ordering::SeqCst), 1);
                            assert_eq!(grant.tokens().access, "new-access");
                            Ok(())
                        },
                    )
                    .unwrap()
                    .0
            };
            let first = scope.spawn(run);
            let second = scope.spawn(run);
            assert_eq!(first.join().unwrap(), 2);
            assert_eq!(second.join().unwrap(), 2);
        });
        assert_eq!(rotations.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn public_grant_late_refusal_does_not_rotate_new_generation() {
        let shared = SharedGrant::new(grant(false));
        let (old, ()) = shared.with_current(|_| panic!("fresh grant"), |_| Ok(())).unwrap();
        let (new, ()) = shared.with(Some(old), |grant| rotate(grant, |_| Ok(())), |_| Ok(())).unwrap();
        assert_ne!(old, new);
        assert_eq!(shared.renew_after(old, |_| panic!("stale refusal")).unwrap(), new);
    }

    #[test]
    fn public_grant_uncertain_rotation_never_reuses_old_refresh_token() {
        let shared = SharedGrant::new(grant(true));
        assert!(
            shared
                .with(
                    None,
                    |grant| rotate(grant, |_| Err(NetError::Refused("keychain failure".into()))),
                    |_| -> Result<()> { panic!("unpersisted token published") },
                )
                .is_err()
        );
        assert!(matches!(shared.with_current(|_| panic!("old token reused"), |_| Ok(())), Err(NetError::Auth(_))));
    }

    #[test]
    fn public_grant_retired_session_cannot_refresh_or_connect() {
        let shared = SharedGrant::new(grant(false));
        shared.retire();
        assert!(matches!(
            shared.with_current(|_| panic!("retired refresh"), |_| -> Result<()> { panic!("retired connection") }),
            Err(NetError::Auth(_))
        ));
    }
}

# Live Stalwart OAuth Public Client interoperability

The ordinary test suite uses simulated responses. The ignored
`stalwart_public_client_live` test is a separate, interactive integration
check against an administrator-provided Stalwart instance. It uses the real
native discovery and authorization worker, not a pre-generated access token.
A passing test is evidence for the selected services and server version only.

## Prepare a dedicated test instance

Use a disposable domain and non-administrator mailbox, not production
credentials or mail. Record the exact Stalwart release/build and MailCraft
commit in the test report. Use a Stalwart build that supports the open
public-client OAuth profile and PACC.

- Configure the service hostnames and public HTTPS URL in Stalwart. Enable
  the protocols to be tested, including implicit TLS on ports 993, 995 and
  465 for IMAP, POP3 and submission, respectively.
- Publish the generated PACC DNS records for the test domain. In particular,
  the SHA-256 TXT record at `_ua-auto-config.<domain>` must match the exact
  document returned from
  `https://ua-auto-config.<domain>/.well-known/user-agent-configuration.json`.
  Regenerate the DNS record after a change to the advertised configuration.
- Use DNS names resolvable by the machine running the test and valid
  certificates trusted by MailCraft's normal TLS stack. HTTPS discovery and
  every selected service must support TLS 1.3. Do not disable certificate
  verification or substitute an unverified endpoint.
- Check that the PACC document advertises OAuth public-client authentication,
  that the issuer metadata includes dynamic registration, PKCE S256,
  authorization response issuer identification, the selected scopes and
  explicit protected resources. This implementation deliberately rejects
  issuers without an explicit protected-resource list.
- For CalDAV and CardDAV, anonymous discovery follows bounded TLS 1.3
  redirects before approval. A new origin must match the issuer's explicit
  protected resources before it is probed, and the final context path must
  match a listed resource. Review the final address shown by MailCraft.
  Redirects that require an authenticated request to reveal their destination
  remain unsupported; an authenticated redirect never forwards the token.
- Arrange a graphical browser on the same machine as the test. The loopback
  callback must reach the test process. On Linux/BSD the test uses
  `xdg-open`; on macOS, `open`; on Windows, the URL handler.
  Do not use a remote CI runner or a headless browser for this test.

Server-side references:

- [Stalwart autoconfiguration](https://stalw.art/docs/server/autoconfig/)
- [Stalwart OAuth endpoints and metadata](https://stalw.art/docs/auth/oauth/endpoints/)
- [Stalwart native client registration](https://stalw.art/docs/auth/oauth/register-client/)
- [Stalwart token rotation](https://stalw.art/docs/auth/oauth/tokens/)
- [Stalwart client interoperability](https://stalw.art/docs/auth/oauth/interoperability/)

## Run the live check

From the repository root, with the workspace toolchain and dependencies
installed, set the following non-secret values in your local shell. Replace
the example addresses with your dedicated test account and its exact expected
username, which may be different from its email address.

```sh
export MAILCRAFT_STALWART_LIVE=yes
export MAILCRAFT_STALWART_EMAIL=alice@example.org
export MAILCRAFT_STALWART_USER=alice@example.org
export MAILCRAFT_STALWART_MAIL=jmap
export MAILCRAFT_STALWART_CALENDARS=none
export MAILCRAFT_STALWART_CONTACTS=none

cargo test -p mailcraft-net stalwart_public_client_live -- --ignored --nocapture --test-threads=1
```

Review the discovered issuer, service addresses, username and selected scopes
printed by the test. Only type `approve` if they match the dedicated instance.
Complete authentication and consent in the system browser. The test times out
if authorization does not complete. Do not put a password, token, client ID,
client secret or authorization code in an environment variable or in the
issue report. Do not enable HTTP wire logging.

The test checks:

1. Digest-checked PACC discovery and validated OAuth metadata.
2. Exact selected resources/scopes and explicit approval before dynamic
   registration, loopback PKCE and exchange in the real pool.
3. Verified identity and a bound refresh-only record in the secret store.
4. Authenticated read operations for the selected protocols and services.
5. Refresh token rotation and a new connection using the new generation.
6. Rejection by a stale worker without another rotation.
7. Rejection of changed account binding without consuming the stored token.
8. Simulated restart with fresh discovery, restoration, rotation and a new
   authenticated connection.
9. Removal of the test credential from the in-memory secret store.

The test does not send mail, delete objects or write calendar/contact content.
It may create OAuth grants on the test server, update login/audit records and
read mailbox/collection metadata. Revoke test grants or remove the disposable
account on the server when finished. Local removal is not server-side
revocation.

The restart step reconstructs the real pending grant owner using a retained
`MemoryCredentials` store. It tests the refresh-only serialization and
resume path, not survival across actual OS process termination or the system
keychain. Those need the desktop smoke test below.

## Repeat with the service matrix

Each invocation obtains its own grant. Do not run these in parallel.

| Mail | Calendars | Contacts | Expected authenticated operations |
| --- | --- | --- | --- |
| jmap | none | none | JMAP mailbox listing |
| jmap | jmap | none | Mail and calendar collections |
| jmap | none | jmap | Mail and address books |
| jmap | jmap | jmap | Mail and both JMAP collections |
| jmap | jmap | dav | Mail, JMAP calendar and CardDAV |
| jmap | dav | jmap | Mail, CalDAV and JMAP address books |
| imap | none | none | IMAP NOOP, SMTP AUTH/QUIT |
| pop | none | none | POP LIST, SMTP AUTH/QUIT |
| imap | dav | dav | IMAP/SMTP and both DAV collections |
| none | dav | none | CalDAV only |
| none | none | dav | CardDAV only |
| none | dav | dav | Both DAV collections without mail |

Use `MAILCRAFT_STALWART_MAIL` for the first column and
`MAILCRAFT_STALWART_CALENDARS` / `MAILCRAFT_STALWART_CONTACTS` for
the others. A server without a required capability is a failed or unsupported
matrix case, not a passing test; record the reason.

For an unselected JMAP service the test attempts a read only if the
authenticated Session exposes that service's primary capability. The local
transport must reject it. If the Session hides it, the deterministic
transport tests still cover refusal; this is not evidence of a server-side
403 for that case.

## Desktop smoke test and negative cases

Use a fresh disposable MailCraft profile for the following checks, separately
from the live harness:

- Add the test mailbox via the wizard, review the addresses, choose a mail
  protocol and optional services, then approve. Verify that only chosen
  services sync. Repeat with a different supported protocol in a new profile.
- Restart the desktop application completely with the original profile;
  verify that the persisted grant resumes without another browser prompt.
- Force token expiry or revoke the grant on the test server. Confirm that
  failed renewal stops use of the credential and offers explicit browser
  reauthorization rather than a password fallback.
- Deny consent, use a different username in the browser, cancel by removing
  the account before callback, or change the advertised service and its DNS
  digest between review and approval. No unapproved grant may be installed.
- Test invalid DNS digest, untrusted certificate, missing scope and a
  redirected resource outside the authorized boundary. Restore valid
  configuration between cases. No credential may be sent to a different
  resource.

Record each case as passed, failed, unsupported or not run. Include the
server version, MailCraft SHA, chosen services and the failed stage if any.
Never attach raw OAuth responses, authorization URLs, SASL exchanges,
credentials or keychain dumps.

## Password-based PACC DAV redirects

For a traditional IMAP/POP account, a digest-verified DAV front door can
resolve anonymously to another HTTPS origin on port 443. The final
destination must advertise compatible password authentication, and all
selected DAV addresses must share that final origin. The wizard asks
approval of the exact addresses before connecting; the engine requires
the matching approvals and original verified incoming mail endpoint.
The saved account retains that binding and TLS 1.3. Changing the mail
identity or endpoint requires removing the redirected configuration first.
No additional DAV service is discovered at the new origin automatically.
Authenticated requests and their destinations stay within the approved
origin; a later cross-origin redirect is refused.

Separate CalDAV and CardDAV password origins, cross-origin JMAP password
fallbacks and redirects revealed only after authentication still need
independent explicit configuration. They are not silently approved.

## Deterministic quality gates

```sh
cargo fmt --all -- --check
cargo test -p mailcraft-net
cargo test -p mailcraft-jmap
cargo test -p mailcraft-engine
cargo xtask ci
```

The ignored live test is not a replacement for the ordinary offline tests,
workspace CI, or the real desktop smoke test.

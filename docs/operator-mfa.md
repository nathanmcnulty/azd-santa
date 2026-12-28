# Local operator MFA qualification

The optional private core image installs the original `operator_mfa.py` policy
automatically. Customers must not assemble middleware or edit Django settings.
This is work toward #51, not a production or native-Mac acceptance claim.

For local onboarding and recovery, sign in with a password, scan the supplied authenticator QR code,
confirm the code, then sign in with password plus authenticator. First-time
password authority lasts ten minutes and permits only TOTP setup and logout.
The setup seed is bound to the server-side session. Existing password-only or
legacy boolean-MFA sessions must sign in again.

A successful core TOTP/security-key assertion creates a versioned proof bound
to the user, password/session-auth hash and stable verification-method material.
Names, WebAuthn counters and update timestamps are excluded. Proof lasts at most
eight hours from actual MFA; factor changes do not renew that clock.
Password/factor changes invalidate other sessions. All local human
operators are covered, including superusers and users without staff status.
The local path accepts local human accounts. The optional Entra path is described below.
Existing PBAC authorization still runs after the MFA gate.

Human API tokens are rejected centrally, including existing tokens. Dedicated
service-account tokens retain upstream active/expiry and PBAC restrictions;
no role or token is granted by installing this policy. Device sync continues
to use the independent per-device credential boundary. No broad `/accounts/`
exemption exists, including for the nginx authorization endpoint.

Setup and factor deletion serialize on the user row; removing the last factor
is refused. A password-only setup session is cleared after successful enrollment
and must perform normal MFA login. Password-reset/invitation routes retain their
standard password workflow; changing a password cannot clear factors or mint
MFA authority. Pending challenges bind the password auth hash and expire after
five minutes.

The existing shared Redis supplies atomic budgets: ten password attempts per
identifier and five MFA submissions per user in five minutes. A dedicated
security cache alias has strict errors and two-second socket/connect timeouts;
new sign-in fails closed when it is unavailable. Signed random verification
challenges and accepted TOTP timesteps are claimed once in that shared cache,
including for counterless security keys. The first lab used Redis without a
durable volume. The later [durable store](security-store-durability.md) requires
explicit privileged admission and passed actual restart/recreation checks;
[held cryptographic requests](mfa-restart-qualification.md) also passed Redis
SIGKILL/start. This does not prove host-power-loss or old-backup restoration:
#54's current-authority restoration gate remains open before ingress.

Six pinned Apache/core files integrate the policy. Their exact original/result
hashes are checked before image construction and again inside the build;
modified files carry notices. The policy itself is original Unlicense code.
Source acquisition, patch preparation and package tests execute no upstream app
code. Actual Django request/session/form/PostgreSQL/Redis acceptance is recorded
separately below.

The private request suite covers enrollment, malformed/changed seeds, factor
login, stale/password-reset/deactivated sessions, challenge expiry/budgets/replay,
simultaneous last-factor removal, human-token rejection, constrained service-token
access and password-age bootstrap. Device sync is qualified separately.
Lost-all-factor recovery uses a separate privileged management command which
invalidates prior sessions/tokens and requires secure password setup; email
password reset alone never resets MFA. Its later private acceptance is recorded
in [operator recovery](operator-recovery.md). The customer `azd` bootstrap and
private setup-link delivery flow remain separate implementation work.

## Entra operator onboarding

Local MFA remains the default. [Fresh VM installation through azd](../experiments/vm/README.md#optional-entra-sign-in-on-a-fresh-vm)
supports opt-in Entra sign-in only on a **fresh, separate private deployment**
with a selected HTTPS origin and an existing single-tenant Microsoft Entra
web application. The installer creates no app or assignments. In-place
conversion or rebinding of a populated runtime is unsupported.

Use a disposable user only in a separately approved lab rehearsal.
The Entra app requires a **Web** redirect URI of
`https://<selected-host>/accounts/entra/callback/`, a confidential client secret,
and a user app role with value `Santa.Operator`. Require enterprise application
assignment and assign that role to the selected user's object ID. The portal
requests `openid profile`. Enforce the intended sign-in policy in Entra.

For azd, use the private workstation file described above. For manual staging
only, build the updated community core image and supply `--https-origin` and
`--entra-env` with an absolute root-owned mode-0600 file on the staging host.
Both paths use these four literal keys.
The three IDs are lowercase UUIDs. Supply the client secret through the private
file and keep it out of command lines, logs and source control.

```dotenv
AZD_SANTA_ENTRA_TENANT_ID=<tenant UUID>
AZD_SANTA_ENTRA_CLIENT_ID=<application client UUID>
AZD_SANTA_ENTRA_OPERATOR_OBJECT_ID=<assigned user object UUID>
AZD_SANTA_ENTRA_CLIENT_SECRET=<client secret value>
```

Staging writes the credential to a protected file inside the read-only
application configuration mount. Only the web container receives the group
that can read the credential. The web-only `entra.env` contains the IDs
and credential hash. Entra staging initializes the fresh security store and
creates the stopped app containers. Its management jobs receive only the
non-credential configuration. The azd installer binds the fresh manifest and
starts the Entra supervisor automatically. For manual staging only, follow the
fresh admission procedure and use its exact manifest path and SHA-256.

```sh
sudo python3 -I /var/lib/azd-santa-qualification/<bundle>/entra_runtime.py install \
  --manifest <absolute-manifest-path> --sha256 <manifest-sha256>
```

Include `entra_runtime.py` alongside the reviewed runtime controller and its
helpers in the root-owned qualification bundle. Use this entry point for
Entra runtime installation. On startup and restart, it verifies the root-owned
mode-0440 credential and bound hash, and checks the declared and actual
supplemental groups of the exact container generation before starting the
application. Use the existing bounded HTTPS setup for the selected runtime.

**Decide on local recovery before the first Entra sign-in.**

- If local recovery is required, [bootstrap the local operator](operator-recovery.md)
  **before the first Entra login**. Complete MFA enrollment and verify local
  sign-in at `/accounts/login/?recovery=1`, then sign out. Bootstrap requires
  zero human accounts, including inactive and remote accounts. The first
  successful Entra login creates a remote human account and closes bootstrap.
- For a disposable Entra-only lab, skip local setup. Loss of Entra access
  means discarding the lab. The recovery URL cannot create a local operator.

The VM bootstrap and recovery preflight checks `/accounts/login/?recovery=1`
for HTTP 200 in both modes without following redirects. The regular login
route redirects anonymous users to Entra when enabled.

Open `/accounts/login/` on the selected origin. Successful Entra sign-in creates an
operator record named `entra-<tenant UUID>-<user object UUID>` with an unusable
password and a record address of that name followed by `@example.invalid`.
[Guided registration](zentral-quickstart.md#give-teammates-access) defines two
Entra app roles. The named operator needs `Santa.Operator`. Other administrators
need that role and the Administrators group ID saved in
`AZD_SANTA_ENTRA_ADMIN_GROUP_ID`. Members of both groups get administrator
access. Manual setups without the group setting still allow only the named operator.

The optional Read Only group receives `Santa.ReadOnly`. A reader must present
that role alone and one assigned group claim distinct from Administrators.
Entra controls the reader assignment. The server does not pin a second group
ID, so adding the group later leaves the deployed settings unchanged.
Keep the app assignments managed by the setup command.

On first reader sign-in, Zentral creates a managed role with a Cedar policy for
Santa navigation, configurations, scoped client modes, scoped path rules,
rules, rule sets and targets. When this code runs against an existing reader
policy, the next reader sign-in adds the two scoped view permissions only
if the original managed policy is still active and unchanged. A different
policy stops sign-in for inspection. Readers have
non-superuser accounts. The browser permits only selected Santa views via
GET or HEAD and allows sign-out. Target events are available. Enrollment
details, configuration-wide events, API access and edits are excluded.
Membership changes take effect on a new sign-in after Entra updates.
Existing sessions can continue for up to an hour.

Only the named operator’s sign-in authorizes the pilot enrollment command.
Existing local operators retain their own identities.
For the named operator, the callback commits the account and session after the
security store acknowledges enrollment evidence. A failed session or evidence
write rolls back the new account, leaving first-operator bootstrap available.
Enrollment evidence is keyed to the operator’s persisted UTC `last_login`.
If the database commit fails after Redis accepts a write, that entry cannot
authorize enrollment against the previous login and expires automatically.
The browser session expires at the earlier of token expiry and one hour.
The portal's normal POST sign-out discards the Santa session. The next Entra
sign-in requires a fresh sign-in prompt.

Use that record name and address as `-OperatorUsername` and `-OperatorEmail`
for one-device enrollment and Status. The remote operator must sign in to the
selected runtime before enrollment. The worker checks a short-lived record in
the same guarded security store before it can create the Monitor enrollment.
The existing deployment binding and encrypted recipient checks still apply.

For rollback, close access to the Entra deployment. Return only to a separate,
previously qualified local-MFA runtime, or discard the disposable lab. Verify
local MFA and device sync on the prior runtime before reopening access. The
pinned physical backup and restore procedure covers only the qualified local
generation and its exact control files. Entra restore remains unqualified.

Limit cleanup to resources created exclusively for the approved rehearsal.
Revoke the disposable credential and assignment, remove lab-only application
objects and private rehearsal files, and verify cleanup. Preserve existing
operators and shared directory objects. Never delete an operator to reopen
bootstrap.

Recovery ciphertext custody is separate from this browser flow. For a
synthetic rehearsal, use a disposable recovery recipient and deliver its
passphrase through separate operator-controlled local storage. Keep the
ciphertext, recipient material and passphrase out of test logs and source
control.

## Evidence for an optional Entra browser rehearsal

See the [Entra operator sign-in roadmap](entra-operator-auth-roadmap.md) for the
separate VM and Container Apps designs and their approval gates.

For an authorized rehearsal of an Entra candidate, record the exact source SHA,
runtime binding, selected HTTPS origin, UTC window and redacted case outcomes.
Use the [fresh selected origin](fresh-https-origin.md) and the separate certificate
and application windows described in the
[Azure hostname qualification](azure-hostname-tls-qualification.md). Confirm
ordinary browser trust, an exclusive tester route, independent expiry and
cleanup access before opening the application window.

- **Callback and session:** Observe the browser return to the exact registered
  Web callback and record the app's acceptance and a correlated app-scoped
  Entra sign-in event. In the same browser, load a protected Santa page and
  confirm the expected operator identity and access. Verify that sign-out and
  session expiry each require a new sign-in on the protected route.
- **Tenant and role denial:** Use separate fresh browser sessions for a wrong
  tenant and a tenant user without `Santa.Operator`. Record where each denial
  occurs (Entra assignment or tenant policy, or Santa callback validation)
  and verify that neither case can load the protected page. Record an upstream
  denial as such when the request never reaches Santa.
- **Cleanup:** Read back revocation of the disposable credential and assignment
  and absence of owned directory objects, including deleted items where
  applicable. Verify listener shutdown, restored deny-all ingress, absence of
  owned disposable Azure resources, and removal of private browser fixtures
  and rehearsal files. Keep expiry in force through terminal readback.

Keep credential values, callback query strings, tokens, cookies and raw
identity claims out of shared evidence. A held HTTPS response or a redirect to
Entra proves only that stage. Record any case that did not complete as open.

## Actual private request acceptance, 2026-11-06

The 137-test offline suite passed. The real image
`sha256:0f606eabc9a1a4103b6b8b97aced72d0ea160fa6ac5ee98b5e7ae854452fed60`
built, its non-root application user read the exact policy bytes, and its image
upgrade preserved the existing healthy synthetic Santa fixture. Policy SHA-256:
`e17fb7b380dab96bb593faf89ee9d33a4318c16d1f98a216c086640f409ece4a`.

All **14 actual Django/PostgreSQL/Redis request cases passed**, with zero skipped,
zero errors and zero failures. These cover the behaviors listed above except
lost-factor recovery, which remains separate. Both
ordinary and superuser operators were tested without staff status. Real forms,
CSRF checks, password hashing, TOTP verification, session persistence and user-row
locks ran against the actual core image. Human tokens were rejected while a
dedicated service token retained constrained access and PBAC denial elsewhere.

The security-key replay case used genuine ES256/COSE signatures with a zero
signature counter. Two requests loaded the same pre-authentication session before
continuing; exactly one authenticated. The factor-change case added a method at
hour seven without renewing the original proof and required sign-in after hour
eight. Neither case mocked a successful cryptographic verifier.

The accepted harness SHA-256 is
`54fe5999fd674865ff6979e4226ed903a69368ca71f42fa4d22efdb73ba25787`;
Compose SHA-256 is
`6883424b17ac84658261db0139b8328b9f42b60501989f4d009e27def0f28293`.
The guest receipt is in
`runtime-fixed/operator-mfa-requests-run3/receipt.json` under the private
qualification root. Detailed process output, passwords and seeds stay private.
The outer runner validates exact source hashes, fourteen tests, zero skipped and
a strict export schema before accepting or printing a receipt.

Earlier failed runs remain retained. The disposable request container initially
skipped the normal entrypoint's static-file collection; the harness now performs
the real collection instead of replacing the static renderer. A later assertion
was corrected to permit Django's safe local login URL with a `next` query after
password-session invalidation, while still requiring an empty scheme/host and
the exact login path. The policy was not weakened for either harness fix.

An actual loopback HTTP login page also rendered successfully. The request
acceptance uses Django's request client and a virtual authenticator, not a real
browser, TLS transport or physical security key. No native-Mac behavior or
restoration durability follows from this result. Recovery/customer bootstrap,
Redis recreation/restoration state and the final deployment flow remain open;
#51 is not closed and public ingress remains disabled.

The same original two-device synthetic fixture then passed full real HTTP Santa
sync under the MFA-enabled image, including cross-device rejection, Monitor
preflight, six exact rules paged 5+1, event upload and committed postflight without
re-enrollment. A separate Elasticsearch query found exactly six Santa events for
that fixture (four retained plus two new). A subsequent seven-service memory
sample totaled approximately 1.5 GiB; this is not a fleet-load or peak guarantee.

Successful-login audit ordering in this first image was tracked separately in
#57: the upstream login signal preceded the added replay-policy check. Access
was denied on a reused assertion, but the success audit could misrepresent it.
The following regression qualifies the correction in a later image.

## Successful-login audit regression, 2026-11-06

The original image above reproduced both signal-count failures: a reused TOTP
step and two concurrent, genuinely signed counterless WebAuthn assertions each
emitted two successful-login signals while only one session obtained operator
access. The baseline ran all fourteen cases with exactly these two failures,
zero errors and zero skipped. Its private receipt is
`runtime-fixed/operator-audit-baseline-2/receipt.json`.

The integration now validates the fresh local user, password hash, factor and
signed challenge and atomically claims challenge/TOTP authority **before**
Django login. Login uses the accepted fresh user and explicit local backend;
the proof is attached after session rotation. A rejected assertion records the
existing failed-verification event, without adding credentials to its payload.
Restricted password-only enrollment retains its existing login event; that event
must not be interpreted as completed operator MFA.

The corrected image
`sha256:11d237a75da25179c5e4b6241a47abced0990c086f923b6bf34de3c3d3dfa3ad`
passed all **14 real request cases**, zero failures/errors/skipped. Both replay
cases now require exactly one actual `user_logged_in` signal, with the MFA marker
set, across the accepted/rejected pair. Exact bindings:

- Policy SHA-256: `df1a0b3b62919414fba6715e9e924f344d40ff17052da7c1b493a19b4cc2ad84`.
- Harness SHA-256: `ac2774bdef29f92c4bdbbb83a985f4dd9b815258b3c1f264121a5190aee67db8`.
- Compose SHA-256: `3930e33a57eaa071fa3fb6fac0db999174a40bfabd0c1229a947ca9dc7514219`.
- Private receipt: `runtime-fixed/operator-audit-events-requests/receipt.json`.

The image-only transition preserved the original healthy fixture. Both devices
then passed full loopback HTTP sync, including Monitor preflight, exact paged
rules, event upload, credential isolation and committed postflight without
re-enrollment. Its receipt is
`runtime-fixed/synthetic-fixture-operator-audit-events.receipt-192a852050354ac4a3fda62b2f948e31.json`.
The 137-test offline suite passed on PowerShell 7.6.9/Pester 6.2.0; independent
review verified all six transformed core-file hashes. This signal regression
does not additionally prove indexed audit delivery, real-browser/TLS behavior,
native Mac sync, Redis restoration or lost-factor recovery.

An earlier qualification attempt could not read the source-only bind-mounted
harness as the non-root app user. That failure remains retained in
`runtime-fixed/operator-audit-baseline/private-process-output.json`; only that
source file's read permission was corrected. Private credentials and logs
remained restricted, and the accepted run used new evidence paths.

The later combined image recorded in [operator recovery](operator-recovery.md)
also passed all fourteen MFA cases with the same policy-module hash. Its form
integration now locks the user before factor verification (forms output SHA-256
`ef4adc2ea64d7f92bb9b1683082baa4f946ab1d21867c5e0ac10496db192bc6a`),
matching recovery/factor-management ordering. The separate real recovery suite
confirmed both login/recovery ordering cases through PostgreSQL's actual wait
graph. This does not add Redis durability, customer transport or native-browser
acceptance to the original MFA result.

The latest fresh core image now uses the admitted persistent store and defaults
to the [qualified Santa-only app profile](santa-profile-qualification.md). Its
fifteen-case MFA suite includes missing/wrong/held/malformed store negatives for
new and existing operator requests. Exact image, policy, harness and receipt
bindings are in the durability pages. Customer transport, real browser/TLS,
host-crash and matched-backup authority remain separate gates.

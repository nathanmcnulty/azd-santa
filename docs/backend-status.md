# Self-hosted Azure backend status

The intended administrator experience is one optional azd deployment, guided
MFA setup and Intune-delivered Mac configuration, with automated maintenance and
recovery. That complete experience is still being built. The default Intune-only
deployment remains independent of this backend and Azure compute.

For a temporary check-in, use the [one-Mac quickstart](zentral-quickstart.md).
The current candidate uses pinned community Zentral core on a private Azure VM.
No public sync endpoint or customer browser setup is ready for use. The nested
[VM template](../experiments/vm/README.md) is the private qualification path.
Administrators should not assemble containers, receipt JSON or remote scripts.

For a rebuild that preserves only settings and rules, see the experimental
[portable policy backup](portable-policy.md). The recovery trials below cover
both the one-Mac policy rebuild and the older full-state approach.

## One-Mac recovery trial, December 28, 2026

The Mac stayed in Monitor mode. After the first VM rebooted, Santa synced
automatically and received one temporary binary rule. The operator removed
the rule and confirmed zero binary rules and disabled sync on the Mac before
retiring that VM. The device listener had its own persistent route limited
to one source address. The browser route remained closed between sign-ins.

A fresh VM restored the selected **383-byte encrypted policy archive** from
private Blob storage. That size covers this small policy alone. The operator
signed in again, enrolled the same Mac and updated its Intune configuration.
Santa synced and received the rule again without a second publication.
The replacement deployment itself took about 26 minutes.

Both servers used a dedicated managed identity for sign-in. The operator
app was registered separately and its trust moved to the replacement.
The trial used the nested azd deployment, separate storage provisioning
and the guided enrollment and sync actions. It did not exercise automatic
app registration or single-user preconsent. Browser consent produced a
tenant-wide sign-in grant even though only the pilot operator was assigned.
Use [guided registration](zentral-quickstart.md) to request consent for
the assigned user only.

The scheduled service passed on both VMs. It also raised a local alert
while the source application was starting after reboot and passed after
startup finished. Live certificate renewal, mail delivery and long-term
credential rollover still need verification.

### Single-user setup follow-up

A separate lab registration using Graph PowerShell verified that only the
assigned operator had an `openid profile` grant. Guided setup created an empty Administrators
group. Adding Read Only later assigned the second role on the same application.
Directory readback confirmed both assignments, empty membership, and removal
of the application, service principal and groups after cleanup.
A local PostgreSQL check with Zentral’s policy engine allowed the reader to
view Santa configurations, targets, rules and rule sets. It denied enrollment
details, rule creation and deletion, and configuration changes.
A separate local check used synthetic sign-ins and rendered Zentral’s HTML
in Chromium. The original reader policy showed empty scoped client mode
and path rule tabs. The updated policy showed both entries without edit links.
Readers received HTTP 403 on the create page. The administrator retained
edit links and could open that page.

### Live Entra group sign-ins

On December 29, 2026, the same user signed in twice on a disposable VM
with a manually registered app. In Read Only, the server confirmed access
to view configurations and rules and denied permission to add configurations
or change rules. After switching to Administrators and signing in again,
the server confirmed administrator access and both write permissions.
The test made no policy changes.

Personal consent left a default user assignment on the enterprise app.
The lab used separate cleanup commands and verified removal of the VM,
app, enterprise app, groups and grants. Guided cleanup after personal
consent still needs a live run.

## Evidence and remaining work

The evidence below includes the native pilot follow-up and the isolated Zentral image recovery trial.

| Gate | Current evidence | Still required |
| --- | --- | --- |
| Automated installation | Fresh six-volume private candidate passed cold deployment/finalization and unchanged-source rerun; a fresh hostname-enabled candidate also passed cold azd installation/finalization with seven containers | Recovery faults and supported upgrade lifecycle |
| Reboot persistence | New six-volume admission/worker image preserved all seven container IDs and selected synthetic database state across reboot;24 post-reboot HTTP requests passed | Held requests, database tails, failed dependencies, delayed jobs and retry exhaustion |
| Credential rotation | Earlier selected private server passed all76 observations | Repeat on the new candidate; supported admin lifecycle and Intune/native delivery |
| Admission and proxy | Hosted Redis passed37 fenced Lua families; host cap accepted16/rejected4 connections; fresh private TLS passed24 synthetic sync requests, capacity429, Redis503/recovery200 and body413/header431 cases | Sustained-load containment, held-work/dependency fault matrix, native retries and broader application ingress qualification |
| Worker shutdown | Actual standalone Linux TERM/forkserver idle, held and forced-deadline cases passed | Real Kombu/broker callback and acknowledgement behavior in the selected image |
| Backup | A private stack completed a native encrypted capture and resumed its original runtime. A separate VM downloaded and authenticated all 80,159,434 bytes against the pinned digest. The workstation independently verified the Azure Blob copy and exported the matching RSA recipient as encrypted PKCS#8, including passphrase decryption and public fingerprint readback. [Workstation archive check](https://github.com/nathanmcnulty/azd-santa/issues/246#issuecomment-7243769791) | Off-workstation custody and a recovery drill using the portable export on a different host |
| Retained images | A separate Azure VM verified 1.34 GB of encrypted Azure Blob copies and imported the exact pinned Linux amd64 images for Zentral, PostgreSQL, Redis, RabbitMQ and Elasticsearch. Each passed a network-isolated execution check. [Complete image-set evidence](https://github.com/nathanmcnulty/azd-santa/issues/97#issuecomment-7189943210) | Independently retained tooling distribution |
| Restore | The independently retained PostgreSQL 18.6 image booted the archived database over a Unix socket. Page checksums passed and the expected 236 migrations and 121 public tables were present. The signed recovery drill matched the separately reviewed source census across 227 relations and 838 rows. An earlier drill restored 26 Elasticsearch documents. [Database recovery evidence](https://github.com/nathanmcnulty/azd-santa/issues/97#issuecomment-7188335571) | Durable recovery orchestration, integrated activation, current-authority reissue and fault testing |
| Isolated restore before lab retirement | A fresh drill authenticated the same archive using the original Windows key via a boot-bound handoff. The drill verified the retained images, ran Zentral against restored read-only PostgreSQL and 26 restored Elasticsearch documents, and tested fresh Redis and RabbitMQ. The application listener stayed stopped and the volatile restore data was removed. | Recovery using the encrypted portable export in place of the original Windows key |
| Recovery state | The retained Redis AOF and RabbitMQ files stayed intact in quarantine. Fresh Redis rejected the archived identity. Fresh RabbitMQ authenticated its new user and reported zero queues. | Current-authority reissue |
| Integrated dependency check | The recovered HTTPS service, event workers and Celery ran together on the 4 GiB Azure VM after the original lab stack stopped. The drill verified administrator MFA over loopback HTTPS, indexed one event alongside 26 restored documents, and read the result of one Celery task from restored PostgreSQL. The lowest sampled available memory was about 1.35 GiB. The retained snapshot stayed intact and the VM was deallocated. [Concurrent recovery drill](https://github.com/nathanmcnulty/azd-santa/issues/53#issuecomment-7202850496) | Sustained load, failure qualification, durable azd activation, and native-device recovery |
| Archived authority | The Azure receiver committed separate signed rewrap and quarantine plans on one isolated restore clone. Rewrap preserved the baseline. Quarantine neutralized two authority rows in one relation and preserved all 838 rows, the catalog, applied migrations and the other 226 relations. Activation remained closed and the receiver was deallocated. [Signed recovery evidence](https://github.com/nathanmcnulty/azd-santa/issues/53#issuecomment-7195096868) | Durable recovery orchestration and fault testing |
| Restored administrator | Azure Run Command delivered the signed approval and returned the original encrypted setup link. The recovered Gunicorn service served the login and stylesheet over certificate-verified loopback HTTPS. It accepted the reset through the original link, rejected replay, and blocked profile access until TOTP verification. Missing CSRF tokens and foreign origins were rejected. [Live reissue evidence](https://github.com/nathanmcnulty/azd-santa/issues/53#issuecomment-7196648755) [Recovered HTTPS sign-in](https://github.com/nathanmcnulty/azd-santa/issues/53#issuecomment-7201591941) | Browser rendering and sign-in, public certificate lifecycle, and device credentials |
| Secret coverage | The retained pilot had zero secret fields across the three covered models. A separate synthetic Fernet rewrap passed in the pinned image. | Apply and verify rewrap on a restored database with populated secret fields |
| Operator access | Private application-level MFA/recovery tests; selected HTTPS pilot completed human password/TOTP enrollment and administrator login through a source-IP-restricted window, then restored deny-all ingress | Automated customer setup and controlled recovery on the current candidate; deferred Entra Easy Auth roadmap #108 |
| Hostname TLS | Cold `azd up` staged the held service. The maintained readiness and certificate commands passed on a fresh Azure VM with trusted HTTP503, stopped listener, and deny-all rollback. The pinned Caddy process renewed a short-lived certificate in the separate loopback Pebble test. [Azure trial](https://github.com/nathanmcnulty/azd-santa/issues/64#issuecomment-7236399029) [Loopback renewal](https://github.com/nathanmcnulty/azd-santa/pull/242) | Azure renewal, DNS retirement and rate limits, and general application ingress |
| Native Mac | Intune reported the app installed and all five Santa profiles succeeded for the pilot. The Monitor-mode Mac enrolled, synced and received a synthetic rule. A separate signed test executable ran before the fixture rule, was denied after sync, and ran after removal. The backend verified the committed rule, one matching blocked-event counter and an empty fixture ledger after rollback. The listener was stopped, deny-all was restored and the VM was deallocated. | Full installed payload evidence, longer-term event retention, credential rotation and recovery on the selected Mac |
| Container Apps | Tracked comparison requirements | Equivalent full backend deployment, persistence/failure tests and measured cost comparison |

On December 28, 2026, a separate disposable Entra pilot verified sign-in
as the assigned operator, Monitor sync and a temporary binary rule. The event
index contained one BLOCK_BINARY decision matching the Mac, executable hash
and execution window. After removal the server and Mac reported zero binary
rules and the original seven signing-ID rules remained on the Mac. Intune
restored the original profile bytes. The Mac showed sync disabled before lab
retirement. This run used the underlying commands and private test helpers.
The guided commands were added afterward.

Use the [offline backend cost worksheet](backend-cost-worksheet.md) to record
monthly cost and operator effort under one shared scenario for #46.

Detailed evidence: [private installation](private-vm-installation.md),
[fresh hostname/TLS policy loop](fresh-https-qualification.md),
[Azure-hostname certificate trials](azure-hostname-tls-qualification.md),
[selected native-pilot delivery](native-pilot-delivery-qualification.md),
[rotation](credential-rotation-qualification.md), [Redis Lua](admission-redis-qualification.md),
[worker signals](worker-posix-qualification.md), [backup](cold-backup.md) and
[restore design](restore-quarantine-design.md). Historical receipts remain bound
to their exact source, image and layout; passing source tests does not qualify
a rebuilt image or a physical Mac.

The [synthetic signed transaction fixture](../tests/run_restore_secret_transaction.py)
exercises a missing worker reply after the local database command commits
rewrap and records its receipt. It checks the journal, reads the rewrapped
values through an independent PostgreSQL connection, and rejects replay of
the same signed request. Activation stays closed. This adds a fault case to
the fixture alongside the historical signed authority drill above.
[Independent tooling distribution qualification](offhost-ciphertext-retention.md)
remains a separate gate.

The retired HTTPS pilot passed ARM ownership, DNS resolution, TLS and one native
sync in a restricted window. Its OS disk was preserved in a separate private
Azure snapshot. Azure recreated an equivalent managed disk from that snapshot
and the temporary disk was removed without booting a VM. The Mac confirmed
Monitor mode and the removal of its old sync settings. Future native tests will
need a backend and an explicit Intune sync profile update.

The application archive described in [the capture report](private-native-capture-qualification.md)
came from an earlier lab. The HTTPS pilot snapshot preserves the separate native
pilot state. The
[off-host retention report](offhost-ciphertext-retention.md#azure-pilot-upload-and-independent-readback-2026-11-25)
records the application archive's independent byte verification and authentication.

## Development order

The one-Mac Monitor-mode pilot passed its controlled policy and event-counter
loop. Continue with native credential rotation and off-host recovery
qualification. Keep general public ingress disabled
until the admission requirements in #58 are qualified. Bounded source-IP pilot
windows require fresh target/runtime checks, retained application safeguards,
a listener deadline and explicit network restoration.
Administrators must not assemble JSON or copy local scripts to remote machines.

Retain full backup/restore, current-authority recovery, supported upgrades and
Container Apps parity as open requirements. Complete recovery before production
or wider rollout, while deferring additional generic recovery machinery until
the bounded native pilot demonstrates the core experience. Keep qualification
on one VM where possible, retire unused labs, and include storage and recovery
costs in the comparison.

Administrator sign-in should move toward Entra Easy Auth rather than separate
application password/OTP enrollment. [Roadmap #108](https://github.com/nathanmcnulty/azd-santa/issues/108)
records the deferred evaluation for the VM and Container Apps options; no Easy
Auth integration or tenant authentication changes have been investigated yet.

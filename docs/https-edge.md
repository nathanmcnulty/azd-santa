# Guarded HTTPS pilot edge

`https_edge.py` reuses the pinned stock Caddy configuration. Its default private
profile binds IPv4 loopback port 8443, loads an explicit development certificate
and disables automatic issuance. Rendering starts nothing and changes no Azure
resource. The historical held candidate remains unchanged.

Staging and production profiles render only IPv4 TCP443, exact host/SNI,
HTTP/1.1, fixed ACME issuers and no HTTP challenge/redirect or admin API.
Production never falls back to staging. Public profiles require the separately
qualified hostname, operator MFA, admission and selected-network activation;
rendering a file does not satisfy those gates.

The pilot retains direct application admission. Requests conservatively share
the backend transport-peer source budget; this is not per-client attribution or
fleet fairness. Caller forwarding/identity headers are removed, the upstream
host/protocol are fixed, ambient upstream proxies are disabled and upstream
connections are capped at four. Existing body/header/time limits remain.

The Caddy unit runs as the dedicated unprivileged `azd-santa-https` account, with
192 MiB memory, no swap, 50% of one CPU, 64 tasks and 256 file descriptors. Its
only capability is low-port binding; its filesystem is read-only except its
dedicated private state directory. Provisioning must validate the account and
root-owned executable/configuration, and assign only new proxy state to it.
This component does not create/adopt accounts or install services automatically.

The required root firewall unit establishes a dedicated INPUT chain before
Caddy starts, including after reboot. A global IPv4 SYN connection limit of 16
rejects excess TCP connections with reset. It does not modify unrelated rules,
flush tables, open NSGs or allow new traffic. Existing/partial/unexpected chain
state rejects instead of being reset. A missing/moved INPUT jump also rejects.
Provisioning installs `lock_tmpfiles_text()` as
`/etc/tmpfiles.d/azd-santa-https-lock.conf` and applies that exact file with
`systemd-tmpfiles --create` before first service startup. The non-truncating entry
creates the standard root-owned0600 xtables lock after each boot; the firewall
unit orders after tmpfiles setup. Its sandbox requires that file to exist before
systemd starts the process. Connlimit must also be available on the selected host.
Concurrent unrelated firewall writers and arbitrary later root changes are not
contained by this helper. Failures preserve the restrictive partial state.

Seven offline cases cover configuration, header trust, service bounds and firewall
preservation/rejection. An opt-in pinned-binary loopback regression also checks
the actual headers received by an echo backend. Set `SANTA_CADDY_EXE` to the pinned
binary when running `tests/test_https_edge_live.py`; no ACME request is made.

On 2026-11-15, the selected Ubuntu pilot started the dedicated unprivileged
private service, preserved its original backend generation and returned HTTP302
through synthetic-certificate TLS. Kernel connection qualification accepted16
simultaneous connections and rejected the next4; systemd resource limits matched
the rendered unit. This observes configured limits, not stress/CPU containment.

Actual Linux header inspection found that proxy wildcard deletion also erased
the fixed HTTPS metadata. The correction removes incoming wildcard headers in
an earlier handler, retains fixed Host/X-Forwarded-Host/X-Forwarded-Proto and
deletes the proxy-generated X-Forwarded-For. Both the pinned Windows regression
and a separate Linux loopback echo fixture passed the corrected behavior.
The running private service remains the original staged version; its old
configuration and the failed header observation are retained as evidence.

These component proofs do not qualify the full overload/dependency fault matrix,
renewal, automated customer enrollment or actual Mac sync. Selected reboot and
[held certificate trials](azure-hostname-tls-qualification.md) have separate
evidence below; the trial report also records a separate restricted human
administrator enrollment/login. These do not establish general public
application readiness or a native Mac result.

## Held certificate qualification

`experiments/server/prepare_held_https.py` builds the held-service package from
the verified ARM endpoint facts and the pinned Caddy Linux AMD64 release archive.
It verifies the release SHA-256 before reading archive members and includes the
upstream license and readme. The package contains the selected endpoint identity,
held production config, five-minute service unit, firewall unit and boot lock
configuration. It has no
application service, proxy handler, enablement link or ACME state. Building it
does not write to Azure or start a listener. The opted-in fresh VM installer
uses the same file renderer after verifying the selected VM and endpoint. It
stages the files and creates the private service state while leaving the service
stopped. A certificate trial still requires an explicit activation step.

Before a certificate trial, use the same checkout and nested `azd` environment
that staged the service. With the selected VM running, run this from
`experiments/vm`.

```powershell
./Get-SantaHeldHttpsReadiness.ps1 -EnvironmentName $environment
```

The check confirms the ARM endpoint still has closed ingress. On the guest it
matches the VM identity, pinned binary, held configuration, and effective
systemd unit definitions. It requires private state, a disabled held unit, and
an unbound TCP443. It reports whether ACME storage is empty without reading the
contents. Use this check before activation. Kernel firewall enforcement, trusted
TLS, and certificate renewal require their own evidence.

`held_configuration()` supports only staging/production issuers and removes the
application proxy entirely. The selected hostname receives503 with Retry-After60;
the wrong-host route retains421. Certificate challenges do not admit application
requests. The pinned-binary loopback test verifies503 and no additional backend
call, using an explicit synthetic certificate without contacting ACME.

During a certificate trial, an external workstation can check the held HTTPS
response using the endpoint facts and digest captured before the trial. Reuse
the `.arm-facts.json` and its `facts_sha256` from the corresponding
`.arm-readback.json` produced by `New-SantaHttpsCandidate.ps1`.

```powershell
python -I ./experiments/server/probe_held_https.py `
  --facts <arm-facts-file> --expected-facts-sha256 <captured-sha256>
```

The probe checks the IPv4 DNS mapping and connects directly to the selected
address with the exact TLS server name and HTTP host. It uses the workstation's
default trust and accepts only the held response. Its JSON receipt includes the
certificate fingerprint and expiry. Compare fresh observations with the previous
certificate when qualifying renewal. This client check depends on current DNS
and workstation trust. Guest configuration and NSG state require separate proof.

`certificate_ingress_candidate()` is a pure proposed NSG body, not a writer or
deployment authorization. It requires the owned closed NSG, its single selected
subnet and exactly the selected NIC IP configuration; unknown/extra assignments
or rules reject. It preserves tags, proposes only TCP443 allow100 plus all-inbound
deny110 and returns the observed ETag for a mandatory conditional write. Fresh
cached ARM graph verification and a positively held guest configuration remain
caller prerequisites. No Azure call, grant, ingress change or certificate order
occurs by rendering. A live trial must retain its original policy and reconcile
an unknown write by reading that same target, without resubmitting it.

`certificate_ingress.py` pairs that proposal with the selected NIC's private
address. Its transaction saves the original and temporary policy before a
single conditional opening, requires exact readback before running the TLS
probe, and conditionally restores the original policy after the probe. An
unrelated rule, attachment, or tag change stops restoration. If the opening
outcome is unknown, observing the original policy alone cannot establish that
the opening will never take effect. Keep the attempt and reconcile that outcome.
The transaction requires a caller that checks the live held listener and
firewall and supplies bounded Azure transport and durable attempt storage.

Run the initial laboratory trial from `experiments/vm` with an existing,
running VM without an ACME certificates directory. Caddy can reuse account
files from a failed order. Partial certificate storage requires inspection.
After an initial probe timeout, the controller requires confirmed network and
listener closure before checking the saved certificate, its matching private
key and the metadata on the VM. A local result reports a fingerprint and
expiry. Only an external observation reports HTTP 503. A timeout during
renewal still requires reconciliation. The command reuses the selected
nested `azd` environment and asks before any guest activation or Azure network write.

```powershell
./Invoke-SantaHeldCertificateTrial.ps1 -EnvironmentName $environment
```

`-WhatIf` checks the Azure selection without activating the guest service.
The trial records receipts in the environment's `certificate-*` directory.
It verifies the kernel TCP cap, starts only the five-minute held unit, checks
the trusted HTTPS response, restores the original rules, and stops the unit.
If the workstation exits during the window, the unit's five-minute limit still
applies. Use the saved ingress intent to reconcile the same NSG before retrying.
The command leaves VM power and the root Intune project under their existing
lifecycle controls. Fixture tests cover the new command path. A detached West US
2 NSG test against API `2024-05-01` verified that the current ETag allowed an
update and a stale ETag returned HTTP 412 with the new tag retained. The test
used no VM and the resource group was removed. The maintained command passed
the complete initial certificate trial on a fresh Azure VM. The trial verified
trusted HTTP503, restored deny-all and stopped the listener. The retirement
command removed the disposable group and its resources. Scheduled Azure renewal
remains open. [Live command and retirement evidence](https://github.com/nathanmcnulty/azd-santa/issues/64#issuecomment-7236399029)

For a lab staged with the renewal-capable configuration, use `-Mode Renew`
after initial issuance. The same held unit reads the stored leaf fingerprint
and expiry before starting. Caddy checks its normal renewal eligibility every
30 seconds within the five-minute service limit. This mode preserves ACME
state and lets Caddy decide when to renew.

```powershell
./Invoke-SantaHeldCertificateTrial.ps1 -EnvironmentName $environment -Mode Renew
```

A `renewal_observed` value of `true` requires a different trusted fingerprint
with a later expiry. An unchanged trusted leaf is recorded with
`renewal_observed: false`. The command restores ingress and stops the service
in either case. This is an explicit lab window. Azure scheduling, renewal
validation, and upgrades of previously staged service files remain open.

### Certificate maintenance

For a running Entra lab with an issued certificate, use the same checkout
and nested environment as the [quickstart](zentral-quickstart.md). This
checks the stored leaf, hostname, trust chain and expiry through Azure Run
Command. It requires the listener to be stopped and opens no inbound port.

```powershell
$cert = & $server @lab -Action CertificateStatus
$cert
```

After verifying the instance, run this command once or use an existing
scheduler on that workstation. For scheduled runs, save the reviewed VM
instance ID as a literal. Never look it up dynamically in the job. Use
absolute paths, a signed-in Azure CLI and azd, and add `-Confirm:$false`
only with approval for automatic certificate windows on that instance.
Check once daily while the lab is in use and surface failures to the operator.

```powershell
& $server @lab -Action Maintain -ExpectedVmInstanceId $cert.VmInstanceId
```

Before `RenewAfterUtc`, Maintain returns the same status without opening
ingress. In the final third of the certificate lifetime it runs one
certificate-only renewal window. This temporarily allows public TCP443 to
the held HTTP503 service. Caddy controls eligibility. After closure the
command compares the stored certificate with the trusted network response.
`RenewalObserved` is true only for a new fingerprint and later expiry.
If unchanged, monitor the expiry and investigate before it expires. For
missing or expired state inspect the stored certificate and original attempt
before any manual intervention. Do not clear ACME storage to force issuance.

No scheduler is installed. Maintenance cannot start a stopped VM, extend
Entra credentials, keep the application online or establish Mac health.
Automated Azure renewal remains unverified.

### Loopback renewal test

The optional renewal fixture uses the pinned Caddy binary and Pebble v2.10.3
on loopback. It verifies two TLS-ALPN validations, a Caddy renewal event, a new
trusted leaf certificate with a later expiration, and the held HTTP503 from
the same Caddy process. The fixture uses 90-second certificates and a two-second
renewal scan. Test roots are confined to the test connections, and the processes
and temporary state are cleaned up. Azure, public ACME, and VM resources are
outside this test.

The fixture's options come from the pinned [Caddy automation source](https://github.com/caddyserver/caddy/blob/v2.11.9/modules/caddytls/automation.go)
and [Pebble test documentation](https://github.com/letsencrypt/pebble/tree/v2.10.3).

Set `SANTA_CADDY_EXE` to the pinned platform binary. Set `SANTA_PEBBLE_BIN` to
the directory containing `pebble` and `pebble-challtestsrv` built with
`go install github.com/letsencrypt/pebble/v2/cmd/pebble@v2.10.3 github.com/letsencrypt/pebble/v2/cmd/pebble-challtestsrv@v2.10.3`.
Set `SANTA_PEBBLE_ROOT` to the corresponding released Go module directory.

```powershell
python -m unittest discover -s tests -p test_https_renewal_live.py
```

On 2026-11-15, cold startup exposed a missing `/run/xtables.lock`: systemd rejected
the firewall namespace before its helper executed. Installing the fixed tmpfiles
entry restored the private service. Another Azure restart then verified the
proxy/firewall active, all seven original containers preserved, and the saved
synthetic database projection unchanged at SHA256
`83fdb03336b3c791b41eaf5d68a6ea0ea59c2628a6d08c5a3c031054def49c81`.
No public ingress was opened by this repair or reboot test.

When upgrading a running persistent portal, stop it with the checkout used
to start it before switching versions. The guest verifies the exact proxy
configuration, including the startup page.

## Restricted one-Mac application window

Use only with separate authorization for one Monitor-mode Mac, after a successful
held production certificate trial and verified NSG restoration. Use the original
nested azd environment with the running VM, HTTPS backend, installation receipt
and operator binding intact. Resolve any previous uncertain attempt first.
Run one window at a time. Both the operator and Mac must leave through the same
trusted, stable public IPv4. A shared NAT admits every client behind that address
to the normal Zentral application routes. The address does not identify a Mac.

From `experiments/vm` in PowerShell 7.6+, supply the existing environment name
and the authorized egress IPv4 with a literal `/32` suffix. No discovery service
is used. Even `-WhatIf` reads the Azure selection.

```powershell
./Invoke-SantaRestrictedHttpsWindow.ps1 -EnvironmentName $environment -SourceCidr $approvedIPv4Cidr
```

Wait for the restricted URL and remaining seconds. Keep this terminal running.
In a second terminal use the existing `Invoke-PrivateBackendOperatorSetup.ps1`
workflow for that environment if setup is pending. Finish browser MFA over
the exact HTTPS hostname. Never skip trust checks or repeat a reserved bootstrap.
Use the same origin for the separately authorized pilot Mac's Santa sync. Check
actual login and sync results separately. This command changes no assignments,
rules, authentication settings or device configuration.

The controller allows up to four minutes including preparation. A temporary
systemd override under `/run/systemd/system/azd-santa-pilot-https-held.service.d`
runs the pinned Caddy application renderer on the selected private IPv4 with
the verified existing leaf and key. Automatic issuance is disabled. The NSG
and Caddy transport peer must both match the one source. The disabled unit
retains its independent five-minute runtime limit and no restart policy.

Let the command finish. In the reported `restricted-*` directory require
`ingress-outcome.json` with `verified_closed: true` and `guest-stop.json` for the
selected instance. Cleanup restores only the matching temporary policy using
the observed ETag, verifies the original policy, stops Caddy, removes the
attempt's runtime files and rechecks held readiness.

Cleanup intentionally retains the restrictive 16-connection TCP443 firewall
cap. It grants no access and starts no listener. Held readiness accepts the
static firewall unit as active or inactive and requires the held unit to be
inactive, disabled and free of overrides, with TCP443 unbound. The next start
verifies the kernel cap before starting Caddy.

If the opening PUT is interrupted, a read may show the original policy before
Azure applies the change. Even with `original_observed: true` and a successful
guest stop, `verified_closed: false` means the NSG outcome is uncertain. Treat
missing evidence as unresolved too. The guest timeout cannot restore the NSG.

Do not restart the unit or replay the opening. Preserve the attempt directory.
Use `endpoint.json` and `ingress-intent.json` to reconcile the same instance,
runtime override and NSG. Establish the opening's final disposition and re-read
the NSG. If the exact temporary policy remains, restore the saved original
conditionally against the current ETag. Stop for review on unrelated changes.
Confirm the original deny-all policy and run `Get-SantaHeldHttpsReadiness.ps1`
for the same environment before another trial.

All PowerShell certificate and restricted application windows share
`experiments/vm/.azure/<environment>/https-window.pending`. This file
identifies the attempt directory and prevents overlapping or repeated
windows from that checkout. Resume also stops if the file remains.
After an interruption pause any scheduled job, reconcile the attempt as
above and confirm no controller is still running. Only then archive the
pending file outside the environment. Never operate the same lab from two
checkouts.

## Persistent device HTTPS for the one-Mac pilot

Experimental. The [one-Mac trial](backend-status.md#one-mac-recovery-trial-december-28-2026) verified sync after an Azure reboot. Use the
[guided server](zentral-quickstart.md) to register the operator, sign in and
enroll the Mac. Let the administrative window close. With separate approval
for ongoing device access, use the same lab and device inputs as Status.

```powershell
$access = @{SourceCidr = Read-Host 'One approved public IPv4 address with /32'}
& $server @lab @device @access -Action StartSync
& $server @lab @device @access -Action CheckSync
```

Start verifies the enrollment using the current operator sign-in. The device
service starts at boot, uses the issued certificate and admits only the four
Santa sync POST paths for that hardware UUID. The NSG and Caddy check the
source address. Zentral still authenticates each request. Browser access is off by default. To serve the [Santa dashboard](zentral-portal.md)
on that same /32, set `$access.Portal = $true` **before** StartSync.
Stop the previous mode
before changing it. A mismatch can close the network while leaving the
guest service installed. Inspect the selected VM and stop with the original
settings before restarting. Check verifies the guest and network. Use enrollment Status
and the Mac to confirm an actual sync.

When finished, run `& $server @lab @device @access -Action StopSync`.
This restores the original deny rule before removing the service. Stop before
using temporary Open or standalone certificate maintenance. The service does
not change VM shutdown schedules or renew certificates. It cannot serve a
deallocated VM. Keep the enrollment directory and original source address.
After an uncertain operation, inspect the selected NSG and guest unit before
any retry. A controller interruption may leave the listener and access active.

### Renew during persistent sync

To check now and renew only if due, reuse the same access settings and
the VM identity returned by a successful check. Renewal briefly pauses
both routes and opens public TLS for certificate validation.

```powershell
$health = & $server @lab @device @access -Action CheckSync
& $server @lab @device @access -Action MaintainSync -ExpectedVmInstanceId $health.vm_instance_id
```

## Schedule maintenance

For continuous operation, add `-KeepRunning` when first running the guided
`Up` command. This skips the two-hour shutdown schedule and leaves the VM
billable. Ordinary labs still schedule shutdown. Use the same switch when
resuming a continuous deployment. It never clears an existing shutdown rule.

After starting device sync, schedule the check on an always-on Linux
controller with a persistent systemd user manager, local mail or monitored system logs,
and the same checked-out version and Azure access used for setup. Test alert
delivery and make sure the user manager continues running after logout.
Keep azd, az and Python available on its PATH. The controller needs the
enrollment directory and the selected Azure account. An expired CLI login
requires interactive attention. The scheduler stores no Azure credentials.

Reuse `$access` from StartSync above or the [combined setup](zentral-quickstart.md#3-enroll-the-mac).
Keep the same source and portal selection. Only schedule after CheckSync succeeds.

```powershell
$schedule = './experiments/vm/Set-SantaMaintenance.ps1'
$health = & $server @lab @device @access -Action CheckSync
& $schedule @lab @device @access -ExpectedVmInstanceId $health.vm_instance_id -Notify 'admin@example.org'
```

Every hour the job checks the exact network rule, listener, local application
port, certificate and backup timer when present. In the final third of the
certificate lifetime it pauses device sync, runs the existing public TLS
challenge with the application held closed and checks closure before bringing
the same routes back. An existing device-only schedule cannot enable the portal. An ambiguous renewal can leave sync stopped.
Use an email address for local sendmail delivery. If you already monitor
the system journal, use `-Notify journal` instead. Route errors tagged
`azd-santa` to your alerting system and check them with
`journalctl -t azd-santa -p err`. Journal mode sends no email.
A stopped controller cannot alert on its own failure. This check does not establish Mac health.

Remove the schedule before retiring the lab or changing the source address.

```powershell
& $schedule @lab -Action Remove
```

The live trial verified the service check and journal alert. Live Azure
renewal and delivery to an actual mailbox remain unverified.

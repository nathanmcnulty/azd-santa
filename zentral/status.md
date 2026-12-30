# Check a Zentral pilot

From the checkout root, use PowerShell 7.6+ and your existing Azure CLI sign-in.
Start with the name you chose during setup.

```powershell
$lab = @{ EnvironmentName = 'school' }
./zentral/Status.ps1 @lab
```

This checks Azure power and allocation. A stopped VM may still be allocated.
The monthly example assumes the same allocation for all 730 hours, using the
[December 2026 West US 2 pilot rates and exclusions](../experiments/vm/README.md#cost-and-stop-controls).
It excludes backups and usage charges. Check Azure Cost Management for actual spend.

## Check the running service

On Linux or macOS, choose **one** command for the service you started.
Use the original public IPv4 with /32. After enrollment, reuse the
[device and access settings](../docs/zentral-quickstart.md#3-enroll-the-mac).

```powershell
# Dashboard only, before connecting a Mac
$source = Read-Host 'Original public IPv4 followed by /32'
./zentral/Status.ps1 @lab -SourceCidr $source

# One Mac, with or without dashboard access
./zentral/Status.ps1 @lab @device @access
```

These checks use the existing Azure VM Run Command permission and keep local
diagnostics. They inspect the selected listener, network rule, backend port,
certificate and hourly backup job. The Mac check uses the original operator's
recent sign-in. A completed sync is historical. Check its UTC time. A ready
backup job cannot prove the recovery file works or an archive is current.

## What to do next

- **VM stopped or deallocated** — [resume or deallocate](../docs/zentral-quickstart.md#pause-and-resume)
  according to your billing plan. Leave an idle VM deallocated to save compute costs.
- **HTTPS unconfirmed** — check the original network and portal selection,
  then [inspect the previous attempt](../docs/zentral-quickstart.md#if-a-step-stops).
  Avoid starting another deployment.
- **Renewal due** — follow [certificate maintenance](../docs/https-edge.md#schedule-maintenance).
- **Backup off or failed** — before retirement, [check policy backup](../docs/portable-policy.md).
  A fresh server has no hourly job until backup is configured and enrollment finishes.
- **Mac unconfirmed or overdue** — sign in again as the enrollment operator,
  check Intune delivery and [verify on the Mac](../docs/zentral-quickstart.md#4-review-and-connect).

## Architecture and acceptance

The existing VM status, persistent HTTPS and enrollment commands own their
respective checks. The guide combines their results on demand. Keep Azure
identity checks, guest transport and saved enrollment validation in those
commands. No new service, storage, schedule, permissions or Intune dependency.

- A name alone reads management state. Never invoke guest checks for an
  unverified or nonrunning VM. Unknown allocation gets no estimate.
- An explicit network selects the existing HTTPS check. Dashboard-only mode
  requires no enrollment. Only the full one-device inputs request Mac status.
- Keep failures independent. A failed Mac lookup must preserve the HTTPS
  result and vice versa. Keep private identifiers and raw errors out of the report.
- Offer recovery guidance only. Never start, renew, back up or change access.

# One-source application HTTPS window

Run PowerShell 7.6+ on the separately approved pilot workstation. Select the
existing nested azd environment and its staged Caddy service. Complete the
[held certificate trial](https-edge.md#held-certificate-qualification) first.
The application window uses that stored production certificate and requires
normal trust and hostname verification. Use one public IPv4 shared by the
operator and selected Mac for this window. A shared address is an access
restriction. The application still verifies administrator MFA and Mac
credentials independently.

```powershell
./experiments/vm/Invoke-SantaApplicationWindow.ps1 -EnvironmentName $environment `
  -SourceIPv4 $approvedPublicIPv4 -Seconds 600 -WhatIf
./experiments/vm/Invoke-SantaApplicationWindow.ps1 -EnvironmentName $environment `
  -SourceIPv4 $approvedPublicIPv4 -Seconds 600
```

Keep the first terminal open. Wait for its trusted-login message before
operating from a second terminal. The application guest verifies the existing
Caddy files, certificate trust and expiry, private runtime readiness and
connection cap. The same exact source /32 is required at the selected NSG and
the application route. The guest mounts a runtime-only unit and imposes both
an absolute cutoff and a systemd runtime maximum. It starts no ACME renewal.
The running controller uses the existing conditional NSG transaction and
checks that the trusted application endpoint presents the same leaf.

The controller restores the original deny-all NSG and stops the guest as the
window ends. Ctrl+C requests early closure. If the workstation or transport
fails, the guest listener expires independently. ARM rule restoration requires
a successful operator readback. Preserve the printed attempt directory and
run the following before considering another opening.

```powershell
./experiments/vm/Invoke-SantaApplicationWindow.ps1 -EnvironmentName $environment `
  -CloseAttempt $attemptDirectory
```

Wait for the opening command to terminate before invoking Close. The environment
lock excludes parallel local attempts and an unresolved journal blocks another
opening. The close path prevents a delayed guest start for the same attempt and
requires the same tagged VM instance, exact unit contents and
saved one-source ingress change. If the temporary policy was observed, the
controller saves that observation before restoration so Close can verify the
original policy even if the first restore reply was lost. Observe TCP443 unbound and the original
deny-all policy. An apparently unchanged NSG after an unknown opening can
precede a delayed Azure write. Resolve that operation before opening again.
Keep the attempts private. After native readback, close the window and
deallocate the selected VM if no other approved operation needs it.

Offline fixtures exercise the same source restriction at both layers,
an expired start, deadline rendering, TLS evidence selection, early stop,
and idempotent reconciliation after workstation interruption. Linux systemd enforcement, the actual trusted certificate and
selected Azure ARM readback require live acceptance.

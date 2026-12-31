# Everyday Zentral administration

From the repository root on the setup workstation, use PowerShell 7.6+
and the same Azure CLI sign-in. Replace `school` with the environment name.

```powershell
./zentral/Manage.ps1 school
```

The default check reports power and an estimated monthly cost. For other
actions, use the Linux or macOS workstation that ran [guided setup](README.md).
Pick the action you need. The commands below use the same environment.

| Command | What happens |
| --- | --- |
| `./zentral/Manage.ps1 school Check` | Check the running service, certificate and backup job. Include Mac sync history after enrollment. |
| `./zentral/Manage.ps1 school Stop` | Deallocate compute. Disk, IP and backup storage can still incur charges. |
| `./zentral/Manage.ps1 school Resume` | Restart the same VM. Scheduled labs reset shutdown to two hours ahead. Continuous labs resume without scheduling shutdown. |
| `./zentral/Manage.ps1 school Maintain` | Check the active listener and renew the certificate only when due. |
| `./zentral/Manage.ps1 school Backup` | Save policy changes now and verify the encrypted copy. Requires backup and enrollment. |

Use `-WhatIf` to preview. It can still read Azure and ask for input.
Check the target before confirming changes. Stop and Resume preserve the
installed listener. Resume cannot reopen a listener you disabled.

Check and Maintain use the public /32 selected during setup. Older installations
prompt for it. The default mode is Dashboard until the enrollment file exists,
then Combined. Use `-Mode Dashboard` if you have enrolled but still run only the
portal, or `-Mode Device` for Mac-only access. The server verifies the exact
running configuration. A mismatch stops the check before any renewal.
Use `-PrivateDirectory` if the enrollment folder differs from `$HOME/school`.

Renewal can interrupt access briefly and temporarily allow public certificate
validation. If it stops unexpectedly, inspect the network and listener before
retrying. See [status and troubleshooting](status.md) for what each result proves.
These interactive commands do not replace a [pinned maintenance schedule](../docs/https-edge.md#schedule-maintenance).

## Replace a server

1. Run Backup on the original server. Keep the verified archive name and
   secure recovery file. If backup fails, keep the VM and resolve the failure.
2. Follow [planned retirement](../docs/portable-policy.md#choose-backup-or-restore-during-setup).
   Verify standalone Monitor mode and retire the old VM. Keep its local azd
   environment, private enrollment folder and separate policy store.
3. Run `./zentral/Manage.ps1 school Recover`. Choose a fresh name such as
   `school2` and verify the administrator and network. Confirm a new billable
   VM only after reviewing the plan. This uses the original subscription and
   recovery file and selects the **latest** policy at enrollment. For a
   particular archive use the [manual snapshot option](../docs/portable-policy.md).
4. Sign in to the replacement dashboard as the original enrollment operator.
   Recovery checks the original operator and Zentral revision before setup.
   Use `-PrivateDirectory` with Recover if the old folder is outside the default location.
   Run `./zentral/Manage.ps1 school2 Enroll` once. Enter the serial and
   hardware UUID of the same approved Mac. This applies the policy and starts
   hourly backups. Check that it completed before connecting Intune. If the
   outcome is uncertain, preserve the private folder and investigate. Do not
   repeat Enroll.

Enroll also works for a fresh guided server after sign-in. It creates a
private folder if needed. To connect the Mac separately, [continue after
enrollment](../docs/zentral-quickstart.md#3-enroll-the-mac) with the existing
folder. Skip creating the folder and running Enroll again.

If the original workstation or azd environment is gone, use [guided setup](README.md)
with **Restore latest** and the separately saved recovery file.

## Design and acceptance

The name selects the existing nested azd environment. Reuse its validated
operator binding for subscription, VM identity, billing mode and policy
settings. Save the chosen /32 with new guided installations. Keep keys and
enrollment data out of azd. Reuse the private registration and the original
enrollment folder. Avoid a second state file, discovery service or scheduler.

- Default to management status. Check HTTPS and the enrolled Mac only on
  request. Use the same checks as the [status guide](status.md).
- Stop and resume the exact VM with the existing shutdown preference visible
  at confirmation. Never turn a scheduled deployment into a continuous one.
- Maintain only the selected active routes. Check before any renewal.
  Pause and restore the same listener only if due. Refuse an identity,
  network or mode mismatch. Never guess another mode after a failure.
- Back up through the existing encrypted policy workflow. Do not read the
  recovery key in the guide. Reuse the recovery file path during replacement.
- Recovery requires a retired source, fresh name and explicit guided setup.
  Finish restoration at one Monitor enrollment after browser sign-in. No
  automatic retirement, Intune changes, sync enablement or rule publication.
- Preserve confirmation and preview behavior. Keep the existing manual
  commands available. Verify with isolated commands, including partial
  failures and refusal to repeat an uncertain operation.

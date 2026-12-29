# Everyday Santa access

## Decision

An administrator should be able to bookmark the Santa dashboard, sign in
through Entra and use it while the Mac syncs. First sign-in should also work
without coordinating a short window. This is an opt-in feature for the
one-Mac Monitor pilot on a network with one stable public IPv4 address.

Use one Caddy listener, VM, certificate, private interface and source /32.
The current device service already owns boot startup, conditional network
changes, health checks and renewal. Give it a second route for the portal.
A second proxy or another public port would duplicate those controls.
Keep the short-lived Open command and the device-only default unchanged.

## Lifecycle

| Need | Start | Stop |
| --- | --- | --- |
| Sign in before enrollment | StartPortal | StopPortal |
| Sync only | StartSync | StopSync |
| Sync and a bookmarkable dashboard | StartSync -Portal | StopSync -Portal |

Only one mode runs at once. Stop before changing modes. Portal alone is
for setup. After enrollment, use the combined mode for everyday operation.
CheckSync and scheduled maintenance verify the selected mode. Renewal
must restore that same mode only after the certificate trial closes.
Starting the portal grants nobody a role. Stopping it closes network
access without changing group membership, sessions, Intune or rules.

## Acceptance

- A successful start prints a usable HTTPS sign-in URL. Leaving the
  terminal or rebooting the running service does not impose a login window.
  Entra authentication, role checks and session expiry still apply.
- Only the approved source and hostname can reach either route. Serve
  sign-in, callback, logout, assets and Santa pages. Exclude local password
  submission, recovery, account management, public APIs and other devices.
- Browser cookies stay off the four sync POSTs. Device credentials stay
  off browser requests. The browser route cannot act as a sync fallback.
- Verify the generated routes with pinned Caddy over loopback TLS, including
  rejected paths and sources. Exercise mode selection, maintenance and
  shutdown offline. A live VM reboot and Entra callback through this new
  route remain separate pilot checks.

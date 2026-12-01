# Hosted native ciphertext restore preflight

The linked hosted runs cover specific stages of native ciphertext recovery
using disposable synthetic inputs. Each result applies to the fixture and
ciphertext used in its own run.

## Mount preflight

The public base is
[`61e271058ad04a3bc263e76bd2091f0c819801e5`](https://github.com/nathanmcnulty/azd-santa/commit/61e271058ad04a3bc263e76bd2091f0c819801e5).
The opt-in [mount run 46269382898](https://github.com/nathanmcnulty/azd-santa/actions/runs/46269382898/job/141366617872)
passed the loop-backed ext4 control probe, separate private volatile output,
both systemd views and scoped cleanup. That run used a manifest-shaped marker
and fixture volumes. Its evidence covers mount behavior and cleanup.

## Exact producer and guest identity

The selected producer is
[`e19ee84e40a86689a852658df0c1ca8607c2bc49`](https://github.com/nathanmcnulty/azd-santa/commit/e19ee84e40a86689a852658df0c1ca8607c2bc49).
The Git blob for `cold_backup.py` hashes to
`e40c1d00f3f0e3320bf70aed2d88bee7c217ac2a23c7f19bcf2783c910b555e0`.
The controller pins Zentral source `88e67b3ce49033aab028029937a6e14f7c489073`.

- [`request_backup`](https://github.com/nathanmcnulty/azd-santa/blob/e19ee84e40a86689a852658df0c1ca8607c2bc49/experiments/server/cold_backup.py#L655-L720)
  calls `host_identity` at `guest-identity`, ahead of inspecting the original
  containers, reserving the request and stopping the unit.
- [`host_identity`](https://github.com/nathanmcnulty/azd-santa/blob/e19ee84e40a86689a852658df0c1ca8607c2bc49/experiments/server/cold_backup.py#L99-L111)
  requires a response from the fixed Azure guest metadata endpoint with both
  the selected resource ID and the VM instance ID. The producer disables
  proxies and redirects and offers no synthetic identity input. The stop,
  capture, final capture readback and resume authorization paths also call
  the guard.

An offline test with unavailable transport confirmed that the exact producer
propagates metadata failure. In the [hosted rehearsal, run 46255264292](https://github.com/nathanmcnulty/azd-santa/actions/runs/46255264292),
the actual producer used the pinned `SyntheticMetadata` handler with fixed
fixture resource and instance IDs.

The mount workflow also defines a separate opt-in `synthetic_identity` probe
that calls the pinned producer's identity function from both systemd views.
The probe uses the handler at the fixed metadata address inside a run-owned
loopback-only network namespace, with empty environments and no external
metadata route.

## Follow-up synthetic recovery evidence

- The [physical PostgreSQL run](https://github.com/nathanmcnulty/azd-santa/actions/runs/46274222931)
  used the exact producer to capture native ciphertext and verified resume of
  the original seven containers. After authenticating that ciphertext, the
  unmodified historical reader rejected it at the
  [producer digest pin](https://github.com/nathanmcnulty/azd-santa/blob/61e271058ad04a3bc263e76bd2091f0c819801e5/experiments/server/restore_quarantine.py#L84-L95),
  which requires `c61618d81dc53c1d9bbfad31526757be47bd88760ff12b7683cbdb4e51c86e78`.
  The rejection produced no quarantine completion receipt.
  A separate read used an in-memory fixture-only digest substitution to
  authenticate and quarantine the same ciphertext. From that quarantine, a
  fresh socket-only PostgreSQL copy matched the restricted-role census and
  source seed. A target-only mutation changed the restored census and
  preserved the source seed.
- The [Elasticsearch run](https://github.com/nathanmcnulty/azd-santa/actions/runs/46275461401)
  restored the selected snapshot from the same ciphertext used for PostgreSQL
  in that run. It checked alias and document equality and verified target-local
  deletion.
- The [fresh-store run](https://github.com/nathanmcnulty/azd-santa/actions/runs/46277655629)
  bound the stopped Redis and RabbitMQ files from its own capture to the
  quarantine, provisioned fresh stores from the exact images, rejected old
  synthetic identities and credentials, and verified source checks after
  resume.
- The [portable recipient run](https://github.com/nathanmcnulty/azd-santa/actions/runs/46278919119)
  unlocked the encrypted PKCS#8 export on Linux after removing the original
  plaintext key paths. It authenticated the native ciphertext produced in
  that run and exercised isolated multi-service recovery. Wrong
  passphrase, wrong recipient and substitute bundle yielded generic failure
  without quarantine output.
- The [Windows recipient fixture](https://github.com/nathanmcnulty/azd-santa/actions/runs/46280535150/job/141401455399)
  authenticated its own synthetic ciphertext using a recipient exported from
  DPAPI-protected storage and rejected a wrong passphrase.
  [A separate cross-host qualification](https://github.com/nathanmcnulty/azd-santa/pull/277)
  authenticated its own synthetic ciphertext through the maintained Linux
  root CLI using a Windows DPAPI recipient export. That qualification used
  a new fixture and verified the received bytes against Windows source pins.
  Recovery of the hosted Windows run's ciphertext on Linux was outside that
  run's scope.

## Remaining live evidence

An authorized live rehearsal still needs the exact producer to complete an
isolated capture against real guest identity and provide final capture
readback. Independent retention and readback of those exact ciphertext bytes
under separately held recipient custody remain open. Restore still needs a
maintained reader that admits the exact producer through the approved policy,
plus application-level restore and verification from that retained ciphertext.
Current authority, service activation and native device recovery remain
separate gates.

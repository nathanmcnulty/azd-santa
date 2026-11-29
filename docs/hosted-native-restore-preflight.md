# Hosted native ciphertext restore preflight

The hosted synthetic fixture qualifies the producer guest identity,
volatile storage, and recovery of the resulting native ciphertext.
The approval boundary for a live rehearsal remains separate.

The public base is
[`61e271058ad04a3bc263e76bd2091f0c819801e5`](https://github.com/nathanmcnulty/azd-santa/commit/61e271058ad04a3bc263e76bd2091f0c819801e5).
The opt-in [mount run 46269382898](https://github.com/nathanmcnulty/azd-santa/actions/runs/46269382898/job/141366617872)
passed the loop-backed ext4 control probe, separate private volatile output,
both systemd views and scoped cleanup. That run used a manifest-shaped marker
and fixture volumes.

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
- The separate reader gate at
  [`compatibility`](https://github.com/nathanmcnulty/azd-santa/blob/61e271058ad04a3bc263e76bd2091f0c819801e5/experiments/server/restore_quarantine.py#L84-L95)
  still requires historical producer digest
  `c61618d81dc53c1d9bbfad31526757be47bd88760ff12b7683cbdb4e51c86e78`.
  A fixture-only reader digest substitution would occur after capture and
  applies independently of the producer prerequisite.

An offline test with unavailable transport confirmed that the exact producer
propagates metadata failure. A previous
[hosted rehearsal, run 46255264292](https://github.com/nathanmcnulty/azd-santa/actions/runs/46255264292)
used the pinned `SyntheticMetadata` handler with two fixed fixture IDs and
exercised the actual producer. This makes the offline result a negative test
for the guard.

The opt-in `synthetic_identity` input reuses that handler and invokes the
unchanged producer's identity function from both systemd views. The fixed
address is assigned inside a run-owned loopback-only network namespace. The
listener and probes receive empty environments. No external metadata route
is present in that namespace. The workflow then executes the existing
volatile ext4 and output preflights.

## Follow-up synthetic recovery evidence

- The [physical PostgreSQL run](https://github.com/nathanmcnulty/azd-santa/actions/runs/46274222931)
  used the selected native capture producer and verified resume of the original
  seven containers. The historical reader rejected the producer digest.
  A fixture-only binding authenticated and quarantined the capture. A fresh
  socket-only PostgreSQL copy matched the restricted-role census and source
  seed. A target-only mutation changed the restored census and preserved the
  source seed.
- The [Elasticsearch run](https://github.com/nathanmcnulty/azd-santa/actions/runs/46275461401)
  restored the selected snapshot from the same ciphertext used for PostgreSQL
  in that run. It checked alias and document equality and verified target-local
  deletion.
- The [fresh-store run](https://github.com/nathanmcnulty/azd-santa/actions/runs/46277655629)
  again validated capture and restore in one run. It bound the stopped
  Redis and RabbitMQ files to the quarantine, provisioned fresh stores from
  the exact images, rejected old synthetic identities and credentials and
  verified source checks after resume.
- The [portable recipient run](https://github.com/nathanmcnulty/azd-santa/actions/runs/46278919119)
  unlocked the encrypted PKCS#8 export on Linux after removing the original
  plaintext key paths. It authenticated the same native ciphertext within
  the run and exercised the isolated multi-service recovery. Wrong
  passphrase, wrong recipient and substitute bundle yielded generic failure
  without quarantine output.
- The [Windows recipient fixture](https://github.com/nathanmcnulty/azd-santa/actions/runs/46280535150/job/141401455399)
  authenticated its own synthetic ciphertext using a DPAPI-backed encrypted
  export and rejected a wrong passphrase. Windows-export recovery with the
  maintained Linux reader and independent recipient custody remain open.

Each hosted run used disposable synthetic inputs. These results qualify
the listed operations under fixture authorization and preserve the
historical producer admission gate. Live isolated capture, independent
retention and readback, application restore, and activation require their
own authorized scope and exact evidence.

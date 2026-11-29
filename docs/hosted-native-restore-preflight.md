# Hosted native ciphertext restore preflight

**Disposition: stopped at the producer guest identity prerequisite.** The
requested exact capture and physical PostgreSQL restore were unexecuted.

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
  the guard. The authorized hosted scope supplies no Azure workload identity.
- The separate reader gate at
  [`compatibility`](https://github.com/nathanmcnulty/azd-santa/blob/61e271058ad04a3bc263e76bd2091f0c819801e5/experiments/server/restore_quarantine.py#L84-L95)
  still requires historical producer digest
  `c61618d81dc53c1d9bbfad31526757be47bd88760ff12b7683cbdb4e51c86e78`.
  A fixture-only reader digest substitution would occur after capture and
  cannot satisfy the earlier producer prerequisite.

The producer source and pins were checked offline. An offline unavailable
transport fixture confirmed that the exact host identity function propagates
the metadata failure. No metadata request left the process, and the fixture
provided no identity response. There is no hosted identity result for this
attempt.

No recipient keys, runtime services, or ciphertext were created. The
same-ciphertext rejection and authenticated quarantine, original-generation
resume, physical PostgreSQL copy, fresh census, and target-only mutation check
remain open. Production code, reader policy and the opt-in workflow received
no changes. This preflight grants no restore admission or current authority.

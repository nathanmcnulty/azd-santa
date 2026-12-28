# Disposable Redis Lua qualification

`experiments/server/test_admission_redis_live.py` is a standalone stdlib Linux
qualification tool. Source preparation and offline guards do not prove that its
Lua cases pass on Redis. The coordinator creates and controls a disposable Redis
container using the exact installed dependency image; this tool never creates,
restarts, stops or removes containers and never discovers application Redis.

## Historical unfenced actual result

On 2026-11-07, harness SHA-256
`33a2fd00f8e2c7bee5fb7989325605499e3d181c198ed216c7571d73f55a233b`
passed all 27 observations with exit0 in26.25s on the selected private Ubuntu
host. The disposable Redis image was
`sha256:5b816bb37d9707a70f10ef5002ecf8ee431750d397010fc4314c93dca887962f`;
the exact container was
`61a2f00e649579a0bc138f9fb2f372da7b3156b7726d9c3e6d3749dad08d1ade`.
It had no network, published ports or persistent volumes, and used only a
bounded tmpfs for data. The source was transferred byte-for-byte and verified
before execution. Private evidence is retained at
`/var/lib/azd-santa-qualification/admission-lua-6063052/evidence-9482511`.
Application Redis and the original seven application containers were not targets
of this qualification. This is actual Lua/Redis acceptance for these cases;
the integration and failure boundaries below remain open. This receipt binds
the older admission source SHA-256
`937ef10433eeb3bf901aaf5b87aaddf37b73b9c4c135a927cb6f9f5e1a0c5235`;
it is not acceptance of the newer fenced protocol.

## Fenced qualification

### Historical hosted result, 2026-12-02

[GitHub Actions run 46840811857](https://github.com/nathanmcnulty/azd-santa/actions/runs/46840811857)
on a push to `main` checked out `35cc4d4d5c31a58cf2d36460e78541229c79348f`.
[Job 143320655923](https://github.com/nathanmcnulty/azd-santa/actions/runs/46840811857/job/143320655923)
passed the disposable Redis Lua suite and the driver's success receipt validation.
The log confirms upload of `santa-disposable-redis-lua-46840811857-1`
(artifact ID `15584466483`, 1,273 bytes). Retention was three days.
The receipt contents were not independently re-read.

These six files match byte for byte between that checkout and the reviewed
`main` commit `2fa7f77c7e54d01ea33534c3ee44d96eda47d358`.

- `.github/workflows/qualify-redis-lua.yml`
- `scripts/ci/qualify_redis.py`
- `experiments/server/test_admission_redis_live.py`
- `experiments/server/santa_admission.py`
- `experiments/server/operator_mfa.py`
- `experiments/server/dependency-images.lock.json`

### Current candidate pins

The Entra callback change updates the operator and harness hashes. The hosted
result above covers the earlier revision. The current harness SHA-256 is
`8ef1a1386c125d54eae4aef75e2fd0c3eaf2a1a2fa36b26afed79db47b4add45`.
It pins admission SHA-256
`20b0a79508fbbca37b8c59e85f0e08033288835387eba03eb6d410bcb7986613`
and operator SHA-256
`1e8f21e77de7ee4f97e4946b0b189d2bd2f49b47f971844986ffb0f092054200`.

The harness emits `disposable-redis-admission-fenced-lua-v2`. For that scope,
the driver requires exactly 37 unique observation names and checks the source
hashes, container ID and image ID. The count follows from the successful gate.
The 2026-11-07 receipt with 27 observations covers only the unfenced cases.

### Fenced cases

The fenced suite adapts the original 27 observation families.
Ten additional observations cover readonly generation/occupancy, expected to
target CAS, same-target replay with a new live permit, stale transitions,
discarded-reply observation/idempotent retry, exact budget preservation, invalid
or equal fences, advancing an empty state, explicit missing initialization and
rejecting corrupt global budgets while admission state is missing.
Every rejected corrupt-state/counter/read/CAS attempt compares atomic snapshots
of all case-local keys, sorted field/value bytes and absolute `PEXPIRETIME`
timestamps. Successful CAS and retry must preserve counter values and exact
expiration timestamps. A simulated lost reply means the actual first Lua
response is deliberately not interpreted; no fake success is substituted.

Source/offline checks alone do not establish actual Lua execution. They also do
not prove host PID/container/PostgreSQL quiescence, supervisor locking, timeout
handling or safe production recovery.

### Selected hosted Redis result, 2026-11-14

[Run 43637751447](https://github.com/nathanmcnulty/azd-santa/actions/runs/43637751447)
passed all 37 observation families on an isolated hosted Linux runner. The
downloaded success receipt was independently checked at the time against
these November sources.

- Harness SHA-256 `9e727cb39593e36e529c76e2f722ddf4e1971c3acd8368966274656ce493b00c`
- Admission SHA-256 `ebe2abef0cb9786f677a08dacf96b27acd944fcdd4e1465afa5c74701249629b`
  from frozen product commit `f4324804c5aad6d58e70bc186850d78f3f1f6982`
- Operator SHA-256 `0d5eb3b850b58c4f6092206734114fdbf931e965cb6b448feb60a4068aee4b8d`

The checked-out merge commit was
`30830ad4dbcd91ad9ba251e1d405757a21217550` for PR head
`4641b052d7ca0799c8f274c493a4f363649794db`.

The immutable Redis reference remained
`redis@sha256:5b816bb37d9707a70f10ef5002ecf8ee431750d397010fc4314c93dca887962f`;
the runner's actual image ID was
`sha256:a0d24678e92d89456dd5e332aae0b4b63d4b7556b166e6893e35de24cc1deaf6`.
The sanitized artifact `santa-disposable-redis-lua-43637751447-1` contains the
receipt; its JSON SHA-256 is
`cf126af0d5adace257c54969b934a14ffd2b04003693acfc1918488eed17b0bb`.
No container limits or protocol assertions were relaxed for that pass.

### Earlier failures and the CI PID limit

Runs 42358605804 and 42359057260 failed after 26 families, before completing
the next concurrency block. Their cause remains unconfirmed.

The later run 43638257966 at head `3f63079` captured a concurrency-block failure
with Docker exec exit 128, `pids.events max=6`, memory peak 21,475,328 bytes and
zero OOM/oom-kill events. Those counters suggest a test container PID limit
problem. They do not measure application overload.

The CI-only PID ceiling rose from 32 to 64 to accommodate transient OCI exec
tasks for all eight clients. That change preserved memory and CPU limits,
eight-client concurrency, production Lua, all 37 assertions and backend resource
settings. The December run passed with the 64-PID limit. One pass cannot
explain the earlier failures or establish sustained reliability.

Failure receipts additionally carry one fixed `diagnostic` object with only
`kind`, `operation` and `exit_code`. Kinds distinguish an unconsumed Redis error,
process exit, malformed JSON, output bound, invariant, timeout or internal error.
Operations are from a static Redis-command/INSPECT whitelist or null; exit codes
are integers from -64 through255 or null. No messages, arguments, output, keys,
tokens or script text are exported. Expected Redis errors in negative cases
remain consumable before process-exit classification. Success receipt fields,
CLI, stdout marker, Lua cases and resource limits are unchanged. Diagnostics do
not themselves establish a resource-exhaustion cause or justify changing bounds.

## Coordinator invocation

The selected container must have `--network none`, no published ports, label
`io.azd-santa.qualification=santa-admission-lua-v1` and no persistent or bind
mounts. Use `--tmpfs /data` if the image declares a `/data` volume. Only that
optional tmpfs mount is accepted. Supply its full container ID and actual
immutable image ID, not its mutable image tag. The caller owns any overall
timeout (suggested five minutes); each exact-ID Docker call is bounded to fifteen
seconds. Keep the container on failure for inspection; no automatic replay.

Copy the harness and the exact pinned `santa_admission.py` and `operator_mfa.py`
beside it in a root-owned source directory. Run as root using isolated Python:

```text
python3 -I /var/lib/azd-santa-qualification/<source>/test_admission_redis_live.py \
  --container-id <64-hex-disposable-container-id> \
  --expected-image sha256:<64-hex-actual-image-id> \
  --destination /var/lib/azd-santa-qualification/<absent-private-evidence>
```

Require exit0, `SANTA_ADMISSION_REDIS_LUA_OK` and the exclusive private
`receipt.json` with `passed:true`, matching harness/product/image/container
hashes. Every case uses an independently random namespace and calls the actual
production Lua, including the literal `STORE_GUARD` and actual fresh initializer.
No source edits, fake Lua interpreter, successful-outcome mock, `FLUSH` or shared
namespace cleanup is used. Receipt observations contain case names only, without
keys, tokens, credentials or script output. Keys remain until the coordinator
deliberately disposes of this container.

Cases cover missing/corrupt/held authority markers, admission hash shape/config,
global budget type/value/TTL, valid exhausted budgets, source/credential/global
rate caps, global-first bounded identity allocation, eight concurrent acquire
attempts sharing one nonexpiring slot, exact-token release and nonreclamation
after rate-window expiry. Explicit fenced reconciliation changes the generation
and invalidates the old release token. A repeated same-target transition must
leave any new live permit untouched. These cases exercise the Lua primitive only;
it does not prove the host controller's process-quiescence prerequisite.

This tool does not exercise Django's persistence/configuration client checks,
request parsing/HTTP dispatch, held work after a request timeout, server load,
Redis restart durability, native Santa or a real Mac. Those remain separate
acceptance gates for [issue #58](https://github.com/nathanmcnulty/azd-santa/issues/58). No cloud or tenant permission is added.

## Optional hosted Linux gate

`.github/workflows/qualify-redis-lua.yml` adds a non-required Ubuntu 24.04 job
for relevant pull requests, main pushes and explicit workflow dispatch. It does
not change a ruleset, catalog enforcement or required status checks. Workflow,
CI driver, harness, admission policy, operator policy and dependency-lock changes
trigger the gate. Checkout/upload actions reuse the repository's immutable pins;
the GitHub token has only `contents: read`, checkout does not persist credentials,
and no cloud login, tenant secret, deployment environment or role grant is used.

The CI-only stdlib driver `scripts/ci/qualify_redis.py` runs as root with isolated
Python and a scrubbed environment on the disposable hosted runner. It reads the
Redis digest reference from `dependency-images.lock.json`, pulls that digest for
Linux amd64, verifies the returned RepoDigest, and binds the actual image ID. It
creates exactly one labeled container with a separate random owner label. The
container runs as UID/GID999, has a read-only root filesystem, no network or
published ports, only a64MiB tmpfs at `/data`,64MiB memory with no extra swap,
half a CPU,64PIDs, all capabilities dropped, no-new-privileges, no restart policy
and no Docker log storage. Actual container metadata must match these bounds.

Exactly the harness and its two product sources are copied into an absent
root-owned0700 directory with0600 files. The original harness CLI receives only
the selected64-hex CID, actual image ID and absent private evidence destination.
Read-only PING startup checks are bounded to20seconds; the harness is invoked
once with an external240-second subprocess timeout, inside a10-minute job. No
test dependency installation, FLUSH, key cleanup or application Redis lookup
occurs. Normal exits and handled signals check the original CID/image/owner
labels and stop only that container. Unknown creation or cleanup cannot trigger
global name/label cleanup or replay; runner disposal is the final safety bound.
The container and private diagnostic files are never reused or copied elsewhere.

Only after successful harness completion, strict receipt/source validation and
confirmed owned-container stop does the driver emit one nonsecret JSON receipt.
The artifact step uploads that one exact file, only on success, with three-day
retention. Its whitelist includes the source commit, dependency digest, actual
image/CID, source hashes and validated case names. Private attempts, stdout/stderr,
Redis keys, tokens, arbitrary error/limitation text and source files are excluded.
Failure diagnostics remain private only until the ephemeral runner is discarded;
there is no failed-run private artifact. This differs intentionally from the
coordinator's retained private VM qualification above.

Failed jobs emit one fixed-schema `SANTA_REDIS_CI_FAILED_JSON` line to stderr:
an allowlisted phase, bounded exit code/timeout classification and optionally a
0..37 completed-observation count from an exact-source/CID/image-bound private
failure receipt. No case names, command, stdout/stderr or exception text cross
that boundary. Successful cleanup preserves the original failure phase; failed
cleanup reports its own phase. This changes diagnostics only, not acceptance,
container tolerance, retries or private-artifact policy.
Failure-only resource metrics add the owned container's `OOMKilled` boolean,
cgroup-v2 `memory.events` oom/oom_kill and `pids.events` max counters, and optional
`memory.peak` bytes. The path comes only from that exact container's current PID,
must be canonical beneath `/sys/fs/cgroup` with its full CID as a path component,
and is rechecked against the same current CID/PID. Reads are bounded; unsupported,
unreadable or changed data is null. Only bounded counters/booleans are exported,
never PID, cgroup path, file contents or argv. These cumulative observations do
not identify a failing subcase or establish causation; limits remain unchanged.

The exporter accepts `disposable-redis-admission-lua-v1` with 27 observations
or `disposable-redis-admission-fenced-lua-v2` with 37. It preserves the scope
and checks the count, uniqueness and format of the names. It does not compare
them against a fixed list. It rejects unknown scopes and unexpected fields.

The existing optional GitHub Actions job can repeat this test on a disposable
Linux runner without provisioning Azure resources or incurring new Azure costs.
Offline tests cover orchestration, isolation, cleanup and receipt filtering.
The December hosted pass covers the disposable Redis Lua cases for the sources
above, including generation CAS and replay preservation. Issue #58 remains open.
Application overload, Django and public HTTPS behavior, Redis persistence and
restart recovery, host and PostgreSQL quiescence, native Santa sync on a real
Mac and Azure cold installation still need separate evidence.

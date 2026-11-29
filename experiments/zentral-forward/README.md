# Zentral forward revision rehearsal

The selected pair is `88e67b3ce49033aab028029937a6e14f7c489073` to
`c6339b39dad38f4948c74f86c6174e0c330e2958`. The target is the second
first-parent descendant and the first with a Django migration. It is a signed
upstream commit, included in signed tag `v2026.5.21`. This rehearsal deliberately
stops before the tag tip, whose later password-reset and recovery route changes
need a separate review against Santa's recovery overlay.
[Baseline](https://github.com/zentralopensource/zentral/commit/88e67b3ce49033aab028029937a6e14f7c489073) ·
[Target](https://github.com/zentralopensource/zentral/commit/c6339b39dad38f4948c74f86c6174e0c330e2958) ·
[First containing tag](https://github.com/zentralopensource/zentral/tree/v2026.5.21)

The exact plan is one forward migration,
`realms.0016_realmuser_scim_updated_at`. It adds a nullable timestamp and
backfills it from `updated_at` for realm users with a SCIM external ID. It
leaves other rows null. The runner creates one row of each kind and checks
both results. It also uses the baseline fixture's committed Santa ledger to
check persistence before target requests and replays the existing synthetic
Monitor protocol checks. [Migration source](https://github.com/zentralopensource/zentral/blob/c6339b39dad38f4948c74f86c6174e0c330e2958/server/realms/migrations/0016_realmuser_scim_updated_at.py)

The pair keeps the upstream Santa subtree, existing migrations, build inputs
and license byte-for-byte. The target renderer uses the normal repository
hash-checked overlays, including role separation, worker lifecycle, admission
and operator MFA/recovery. The root license distinguishes Apache-2.0 core
from ZPEL-1.0 enterprise material. The normal core renderer excludes the
enterprise tree and retains the upstream license. Neither source archive is
uploaded. [Upstream license](https://github.com/zentralopensource/zentral/blob/c6339b39dad38f4948c74f86c6174e0c330e2958/LICENSE)

## Run on a disposable Linux AMD64 Docker host

Use the SHA-pinned archives in [pair.lock.json](pair.lock.json), local Docker
and Compose with `run --env-from-file`, an available loopback port 8000 and
`vm.max_map_count=1048576`. The rehearsal needs enough disk for two builds and
the image tar. Use root-controlled scratch storage for the runtime and a
fresh output path.

```bash
python3 experiments/zentral-forward/prepare.py --baseline-archive "$baseline" \
  --target-archive "$target" --output "$prepared"
sudo python3 experiments/zentral-forward/rehearse.py --prepared "$prepared" \
  --runtime "$private_runtime" --output "$artifact"
```

The fixture removes only its Compose project and volumes. On a hard
interruption, use the same generated Compose file to run
`docker compose -f "$private_runtime/compose.json" down --volumes` on the
disposable host. The image uses pinned upstream archive and AMD64 base digests.
The existing build still resolves Debian packages from upstream apt, so use
the archived image and its recorded ID for exact runtime replay.

## Recovery-builder inputs

Use the successful job's seven-day `santa-zentral-forward-core` artifact.
Verify the compressed tar against `qualification.json`, load it into the
closed candidate's local Docker engine, and verify the exact recorded ID.
Use the extracted `target-server` for `--target-source`, the target image ID
for `--target-image` and `migrations.json` for `--migration-review` in the
[VM operator invocation](../../docs/vm-revision-maintenance.md#one-operator-entry-point).
Keep the original commit and archive pins from the pair lock. The generated
target tools are for this recovery-builder run. The default deployment pins
remain the existing baseline.

The disposable Docker rehearsal uses generated state. The historical HTTPS
snapshot, Trusted Launch VM swap, original boot, browser MFA and native one-Mac
Monitor path each require separate closed-ingress qualification. Apply the
runbook's rollback and exact disk cleanup in that live run.

# Real-server qualification and low-resource delivery

Updated 2026-11-06. The intended end state is a low-cost self-hosted Santa backend
that a small organization's administrator can deploy and maintain without becoming
a distributed-systems specialist. Both VM and Container Apps paths remain in scope,
VM first. Synthetic host tests are prerequisites, not delivery of that end state.

## Current decision: evaluate maintained software, do not adopt blindly

| Candidate | Actual operating footprint | Current finding |
| --- | --- | --- |
| Zentral | PostgreSQL, Redis, broker, event store, web, event worker, Celery | Active protocol work; evaluate real runtime and UI before committing. Standard image includes evaluation-licensed enterprise files. |
| Moroz | Go executable, TOML rules, event files | Small, but inspected source lacks device authentication, has legacy sync handling and old image/dependencies. Exposing it is not a secure low-maintenance deployment. |
| Rudolph | AWS Lambda/API Gateway/DynamoDB/Kinesis/S3 | An Azure port is a rewrite, not a VM deployment. Inspected authorizer leaves authentication unfinished. |

Exact source pins inspected:

- [Zentral 88e67b3ce49033aab028029937a6e14f7c489073](https://github.com/zentralopensource/zentral/tree/88e67b3ce49033aab028029937a6e14f7c489073),
  substantive upstream update 2026-11-02.
- [Moroz e82dacb3329ce0144bc74f5366785455067fe4b3](https://github.com/groob/moroz/tree/e82dacb3329ce0144bc74f5366785455067fe4b3),
  latest inspected master commit 2025-05-19.
- [Rudolph 34f5ebbd9950520c5c84024d9fca23faafba13ba](https://github.com/airbnb/rudolph/tree/34f5ebbd9950520c5c84024d9fca23faafba13ba),
  latest inspected master commit 2026-07-27.

Zentral's database-backed Celery **result storage is not an event queue**.
The inspected server has no built-in PostgreSQL event store/queue replacing its
broker and search store. Redis also supplies notification pub/sub. Omitting those
services without supported substitutes would hide functionality and maintenance
work, not demonstrate equivalent low-cost operation. Omit nginx and Prometheus
only for private loopback evaluation; they are not required to test the app itself.

The pinned [Docker workflow](https://github.com/zentralopensource/zentral/blob/88e67b3ce49033aab028029937a6e14f7c489073/.github/workflows/docker.yml)
sets `push: false`; declared image names do not prove published images exist.
Build exact source privately, record the resulting local image ID, and pin
dependency images by registry digest. Do not invent an official image digest.

## Evaluation packet, not a production template

`experiments/server/` provides original qualification tooling:

- `zentral-source.lock.json` pins the full archive URL, commit and SHA-256.
- `prepare_source.py` verifies downloaded bytes before safe extraction and
  refuses existing destinations. It executes no upstream code.
- `bootstrap-host.sh` installs distribution Docker tooling on the isolated VM.
- `Start-ZentralQualification.ps1` validates the tagged host, stages verified
  source, sets a two-hour lab shutdown guard, derives a core-experiment
  Dockerfile without proprietary `ee/` or dev/AWS/GCP runtime stages, and
  submits a named systemd build. Inspect that same unit after a
  timeout; never treat a missing observation as permission to start over.
- `prepare_zentral_eval.py` accepts the built local image ID and four
  digest-pinned dependency references. It derives non-debug configuration from
  inspected upstream bytes, generates private secrets and seven-service Compose,
  binds web to localhost and reserves a new destination exclusively. It does
  not start services, enroll devices or publish images. Memory limits are test
  constraints, not capacity evidence.
- `dependency-images.lock.json` records actual registry digests acquired on the
  Linux evaluation host on 2026-11-06 from PostgreSQL 18, Redis 7.2, RabbitMQ 3
  and Elasticsearch 9.2.1. The pull unit completed successfully. These are
  compatibility-reference inputs, **not approved production versions**: lifecycle,
  vulnerability and license review remain required, especially replacing the old
  RabbitMQ line before a production recommendation. Do not silently substitute
  newer tags while interpreting a test receipt against this lock.

The new lab uses `sub-patriot-lab`, freshly Enabled on 2026-11-06, group
`rg-azd-santa-vm-qualify-20261106`. All inbound NSG traffic is denied. The earlier
`sub-mvp` synthetic host remained deallocated at readback. No real Mac settings,
credentials, profiles, assignments or rules were changed by this evaluation.

The standard upstream build copies `ee/`. Our first intended artifact instead
uses `prepare_core_build.py` to derive a separate `Dockerfile.core` from verified
canonical archive bytes, omit those copies, retain upstream license/build
notices, and assert core app presence/EE tree absence. Reviewed core registry
files omit unavailable enterprise OIDC/SAML and store imports, registrations,
and serializer fields. Their input/output hashes and in-file modification
notices travel with the image; Elasticsearch and other core stores remain.
No proprietary functionality is reimplemented or license check bypassed. That
exclusion is not a complete dependency-license inventory or production clearance.
The upstream
[license](https://github.com/zentralopensource/zentral/blob/88e67b3ce49033aab028029937a6e14f7c489073/LICENSE)
permits development/testing of those components without a commercial agreement,
not production use or publication of that resulting image. Keep evaluation
artifacts private and retain upstream notices. A validated community-only image,
its dependency inventory and allowed production feature set remain separate
gates. Our own code's Unlicense does not replace third-party terms.

### Dependency metadata for the pinned evaluation

The Zentral source archive at `88e67b3ce49033aab028029937a6e14f7c489073`
matches the SHA-256 in [the source lock](../experiments/server/zentral-source.lock.json).
For each digest in the [dependency image lock](../experiments/server/dependency-images.lock.json),
the registry index, Linux amd64 manifest and image config matched their
expected SHA-256 digests. The version readbacks cover the evaluation images
in that lock.

| Dependency | Linux amd64 config version | Upstream license evidence |
|---|---|---|
| PostgreSQL | `18.6-1.pgdg13+2` | [PostgreSQL License](https://www.postgresql.org/about/licence/) |
| Redis | `7.2.17` | [BSD 3-Clause for Redis 7.2](https://redis.io/legal/licenses/) |
| RabbitMQ | `3.13.7` | [MPL 2.0 for server and core plug-in source, Apache 2.0 for some OCF files](https://github.com/rabbitmq/rabbitmq-server/blob/v3.13.7/LICENSE) |
| Elasticsearch | `9.2.1` | Config label `Elastic-License-2.0` and [Elastic distribution licensing](https://www.elastic.co/licensing/elastic-license/faq) |

The source lists 47 direct Python requirements and 159 constraint entries.
PyPI returned version metadata for all 47 direct constraints. The readback
found a license expression, legacy license name or license classifier for
44. It found none of those fields for `cedarpy`, `cel-python` or
`msgraph-sdk`. To verify installed Python licenses, match the wheel hashes
and license files from the image to the build evidence.

The npm lock contains 159 entries. Registry metadata matched each locked
package name, version and integrity value and supplied a license declaration
for each, including the 99 without a declaration in the lock. The final
browser bundle still needs its own component and notice inventory.

The builder produces `mkbom`, `xar` and `libxar.so.1` from two source
revisions and copies them into the runtime image. The
[bomutils pin](https://github.com/hogliux/bomutils/blob/c247002e2f49878bab32dd0fcf805810ae0992cb/LICENSE)
contains the GPL version 2 text. The
[XAR pin](https://github.com/zentralopensource/xar/blob/f1578944c4539960053b5902951dbe5643478fbc/xar/LICENSE)
contains a three-clause BSD-style notice. Verify the installed binaries and
retain their applicable notices with the image inventory.

### Installed packages in the pinned dependency images

Offline inspection verified all 39 Linux amd64 layers against the pinned
manifest blob digests and the corresponding uncompressed layer digests in the
image configs. The inventory applies layer deletions and replacements before
reading the final package databases. No containers were started.

| Dependency | Verified layers | Installed OS package records | Records with a matched packaged notice path |
|---|---:|---:|---:|
| PostgreSQL | 13 | 145 | 145 |
| Redis | 7 | 89 | 89 |
| RabbitMQ | 9 | 97 | 96 |
| Elasticsearch | 10 | 114 | 85 |

The first three counts come from installed records in `dpkg` status. Notice
matching checks the standard package copyright path. The Elasticsearch count
comes from RPM headers and excludes two signing-key records. Each of the
114 package headers has a license declaration. The Elasticsearch notice count
covers package-named directories under `/usr/share/licenses` and `/usr/share/doc`.
A missing match means the search did not resolve a notice path. The readback
also records hashes for the package databases and selected files, including
application notices shipped with RabbitMQ and Elasticsearch.

### Application files shipped in the pinned images

A second inspection of the pinned RabbitMQ and Elasticsearch layers extended
the installed inventory to application files. It read ZIP metadata and Erlang
application descriptors directly from the final layer contents.

| Scope | Readback |
|---|---|
| Elasticsearch JARs under `lib`, `modules` and `plugins` | 571 paths and 399 distinct SHA-256 digests |
| Embedded Elasticsearch JAR metadata | 342 paths contain Maven version metadata, including prefixed resources, yielding 338 distinct group, artifact and version combinations |
| Embedded Elasticsearch JAR notices | 349 paths contain one or more license- or notice-named entries, with 714 such entries after excluding compiled classes |
| RabbitMQ plug-in and library directories | 75 distinct application names and their declared versions read from 75 Erlang `.app` descriptors |

The Elasticsearch counts use file paths so that duplicate copies remain
visible. The image includes the shipped `x-pack-core` archive. Embedded Maven
records can include bundled dependencies and do not
map one-to-one to JARs. Notice entry names and hashes do not establish license
coverage. The RabbitMQ inventory describes shipped applications without
identifying which plug-ins were enabled. Java class contents, compiled Erlang
modules remain outside this readback. The management web assets are
inventoried separately below.

### Bundled JDK in the pinned Elasticsearch image

A separate readback of the same ten verified layers found that
`usr/share/elasticsearch/jdk/release` declares Oracle Corporation, Java
25.0.1, runtime build `25.0.1+8-27` and 69 Java modules. The final image
contains 462 regular-file or link paths under the JDK directory. Its
`legal` tree contains 251 paths resolving to 46 distinct SHA-256 digests
across the same 69 module directories. Some modules ship identical notice bytes
at separate paths.

The readback hashes the Java launcher, the `lib/modules` archive and the
resolved notice files. It also confirms a later image layer replaces the
bundled `lib/security/cacerts` file with a link to the image's
`/etc/pki/ca-trust/extracted/java/cacerts`. No JDK executable was run.
The inventory records shipped files and notices. Attribution of individual
components inside the runtime archive and redistribution clearance remain
open.

### PostgreSQL, Redis and RabbitMQ runtime files

A further readback verified all 29 layers in these three pinned Linux amd64
images and hashed the files in the following scopes.

| Scope | Final image findings |
|---|---|
| PostgreSQL `18.6-1.pgdg13+2` | 1,366 regular files under `/usr/lib/postgresql/18` and `/usr/share/postgresql/18/extension`. These include 81 shared objects, 1,014 LLVM bitcode files and 46 extension control files. Each file matches exactly one installed file list for `postgresql-18`, `postgresql-18-jit` or `postgresql-client-18`. |
| Redis `7.2.17` | Six `redis-*` paths under `/usr/local/bin`. The server, CLI and benchmark are regular files. The AOF checker, RDB checker and Sentinel resolve to the same server binary. |
| RabbitMQ `3.13.7` | 86 files under the management plug-in's `priv/www`, including 22 JavaScript files and 45 EJS templates. The shipped jQuery 3.5.1 and Flot 0.8.1 source files carry MIT license banners. The `oidc-client-ts` source map lists 49 source entries. |

The PostgreSQL file lists establish package ownership for these paths.
The Redis links describe the shipped filesystem. The RabbitMQ banners and
source map identify selected browser assets. These findings leave individual
bundled component attribution, loaded PostgreSQL extensions and active
RabbitMQ plug-ins open. No service or image was started.

The core Dockerfile still starts from the movable `python:3.14-trixie` and
`python:3.14-slim-trixie` tags and resolves OS packages during the build. The
source archive hash alone cannot reproduce the historical image. Use the
retained Zentral evaluation image to verify its actual base-image digests,
installed OS and Python packages, browser assets, copied native tools and
applicable notices. Complete the component and notice inventory for the
dependency images as well. Production and redistribution clearance remain open.

The current canonical backlog validator caught an older in-progress item with
no owner claim; a new truthful coordinator claim is now recorded, without
rewriting its historical evidence. Markdown was rendered with the canonical
renderer under a call-local `ConvertFrom-Json -DateKind String` wrapper so that
existing ISO timestamps retain their offsets/fractional precision. The current
renderer otherwise localizes timestamps; no canonical files were modified.

## Acceptance before selecting the backend

1. Build, migrate and provision the real app; record local image identity,
   complete build logs, dependency digests, runtime versions and upstream notices.
2. Measure idle/startup/load RAM, CPU, disk and OOM state on the actual VM.
   If 4 GiB is insufficient, report it; do not silently resize or drop telemetry.
3. Exercise authenticated real HTTP sync with synthetic identities and an
   explicit Monitor configuration: missing/wrong credentials, current sync type,
   exact rule bytes, paging, retries and persisted postflight receipt. Do not run
   upstream example clients with old external URLs or disabled TLS verification.
4. Restart and verify the same app/database/event state. Test backup restoration,
   including protection against reviving revoked credentials or old policy.
5. Qualify a production-usable community package and security model: operator
   MFA, least privilege, explicit rule approval, uniquely authenticated device
   enrollment, rotation/revocation and trusted TLS ingress. A DN HTTP header is
   not certificate validation or binding to a claimed device ID.

## Full delivery still required

After qualification, integrate the selected backend into optional azd modes with
automated setup, health checks, patch/upgrade and backup/restore tooling. Admins
should choose subscription/region, initialize their admin account/MFA, and enroll
approved devices—not manually assemble containers, certificate files or JSON.
No Sentinel, Kubernetes, commercial PKI or paid SSO dependency is assumed.

Then close the separate one-Mac Monitor gates in #33 using MDM-delivered
configuration and credentials. A completed HTTP request is not proof of local
rule application. Do not promote to Lockdown. Finally implement #46 against the
same backend and acceptance tests, comparing full running/idle/storage/network/
backup costs rather than unequal bare-compute figures.

No production readiness, core-only license clearance, native Mac interoperability
or Container Apps parity is claimed by this document. The active goal remains
open until these end-to-end delivery gates are actually verified.

## Actual test findings, 2026-11-06

- Docker/Compose installation initially failed to complete package downloads
  from the Azure Ubuntu mirror. State was checked before each retry. A scoped
  installer source list using Canonical's HTTPS archive fixed the demonstrated
  issue without changing the VM's global repository configuration.
- Verified installed Docker 29.1.3 and Compose 2.40.3. The independent image-pull
  job completed and recorded the four immutable dependency references above.
- First core image build completed successfully as local image
  `sha256:7144154a1a27c5c27d85064df5b52a9eb05a31ca11e0111ae09ddd4d50ca34b9`.
  This image was **not** accepted as a working backend: actual Django checks
  failed with `ModuleNotFoundError: server.settings`.
- Runtime inspection proved source directories were root-only: Python's safe
  tar filter ignores directory modes, and the transport's umask 077 became
  image directory permissions after Docker COPY. The source acquirer now
  preserves a private parent but normalizes verified source directories to 0755;
  a POSIX regression test and non-root image read guard cover this boundary.
- Source review additionally found unconditional core-registry imports of the
  omitted enterprise modules. The derived build removes only those registrations,
  retains core LDAP support and marks the modified file. The fixed image rebuild
  is a separate named job; its build/startup results are not inferred from the
  original image's successful compilation.
- The permission-fixed image
  `sha256:c8e4299f9fd46416ffbc2541a73f6bdcc97ee513c33484e9f08f00d2c6bce43b`
  passed actual Django checks and ran all seven services. One idle container
  memory sample totaled approximately 1.4 GiB on the 4-GiB VM. This is not a
  startup/load/fleet capacity guarantee.
- Real loopback HTTP passed with two synthetic devices and separate restricted
  credentials: missing/wrong credentials and cross-device requests rejected,
  explicit Monitor preflight, six exact rules paged 5+1, empty and positive
  event uploads, and committed postflight/database counters. No native Mac was
  contacted. These counters alone did not prove event storage.
- Elasticsearch initially had no index because no Store record was provisioned.
  A direct import exposed an unavailable enterprise store serializer. Upstream
  module discovery suppressed the ImportError, and provisioning success status
  did not prove that a Store had been saved. The build now narrows the two exact
  Apache/core store files; staging explicitly imports the required provisioner.
- The resulting image
  `sha256:9e3a64912091812d7f2eede5a34b96c83d53839e7cd48b96b511e22a00bf90bf`
  built successfully. `upgrade_core_runtime.py` verified the existing fixture
  before changing anything, retained original files and volumes, and recorded an
  explicit image-only Compose/fixture hash transition. Actual serial migration,
  provisioning, one expected Elasticsearch Store and active store/enrich/process
  queue consumers passed before the listener restarted. Existing credentials,
  six-rule ledger and committed postflight state then passed database readback.
- The two earlier acknowledged samples are not claimed as indexed. A fresh
  reopened-fixture HTTP probe after consumer readiness passed, and a separate
  Elasticsearch query found exactly two `santa_event` records for the fixture's
  two synthetic serials. The upgraded Compose SHA-256 is
  `50e6be64ec5fa78122fabc334ef4f47065aba54758ffed8fa24e4df3bdeee846`.
  A post-probe sample used approximately 1.6 GiB of container memory in total;
  no fleet-scale or peak-load capacity claim follows from that sample.
- Actual Azure restart completed successfully. Boot ID changed from
  `7730f5ff-f8de-4032-9091-ac703d1b3239` to
  `be42f48c-6769-49b0-ab7a-7d928fc87d32`. After explicit manual resume with
  store/consumer readiness checks, database state (including credentials/rule
  ledger/postflight/counters) matched the pre-reboot readback exactly, and the
  same two indexed events remained. `record_persistence.py` compares these gates
  before sending any additional sync traffic; it cannot initialize the fixture.
  This proves private restart persistence, not automatic service recovery.
- A fresh HTTP sync after reboot also passed. The original fixture's indexed
  Santa-event count then increased from two to exactly four. All seven running
  containers reported `OOMKilled=false` and restart count zero at that readback;
  this observation covers that run, not historical/fleet-load stability.
- `qualify_credentials.py` created a separate, fully synthetic Monitor fixture
  and completed normal enrollment/sync first. It then verified one secret's
  revoked flag and the other secret's expired flag in the actual database.
  Empty `eventupload` requests with both credentials returned HTTP 200. The
  qualification unit correctly exited 2 with `SANTA_CREDENTIAL_GATE_FAILED`.
  No credential is printed by its public receipt. The isolated fixture is left
  revoked/expired; the original reboot fixture is unchanged. This demonstrates
  a real existing-enrollment revocation/expiry defect for that stage. Other
  stages, rotation and restoration remain unproven; #52 owns those gates and
  the fix. Public ingress must remain disabled.
  This is a demonstrated gap against our required device-credential lifecycle;
  it does not establish whether upstream intentionally limits these enrollment
  flags to initial enrollment. The product must define and enforce continuing
  device authority explicitly rather than infer it from those flags.

Backup/restore, mandatory MFA (#51), credential lifecycle (#52), native Mac
behavior (#33) and equivalent Container Apps operation (#46) remain open gates.
Repeatable VM deployment and automatic recovery are tracked in #53; isolated
backup/restore with current authority preserved is tracked in #54.

## Retained checkpoint

At 2026-11-06 21:13 UTC, all seven services had stopped cleanly and Azure instance
view confirmed the qualification VM was **deallocated**. Disks, named volumes,
private fixtures, successful receipts and failed-gate evidence remain retained.
Compute billing is stopped; retained storage/network resources are not deleted.
Resume requires starting this exact VM and explicitly inspecting/resuming the
private runtime. Do not rerun bootstrap/acquisition/fixture initialization over
these existing paths or treat the failed credential fixture as a healthy one.

## Continuing device authority implementation

The next derived image adds an original guard in the shared Santa sync request
handler. Missing, revoked and expired secret records are rejected before body
processing or stage-specific writes. Enrollment quota remains an initial
enrollment limit; it is not charged or rechecked as an ongoing sync quota.
The exact upstream sync-view SHA-256 is
`95e0a59e6f37b5a3f43cb0db4c457981163734d954e1cc5b68df82826d412d97`;
the guarded result is
`f6041b2e83350dad583bb3a26265a182dab0d674f8a096f5c522783d8093e33d`.
Input, shape and output checks fail closed, and the modified file and image carry
notices. No enterprise source or licensing check is replaced.

`test_credential_lifecycle.py` explicitly creates a fresh synthetic Monitor
fixture. It checks revocation/expiry and an old rotated credential at all four
stages, verifies database state is unchanged on rejection, and checks positive
access for the new credential and the unaffected device. Rotation retains the
old private fixture and writes a separate rotated fixture; it never prints
credentials. The harness stops after unexpected acceptance instead of continuing
potentially mutating stages. A named image transition retains the prior Compose,
fixture and receipts. These are qualification tools, not the final admin flow.

The offline suite now passes 135 Pester tests. Linux CI additionally executes the
real Bash namespace-boundary test with external mutations replaced by functions;
Windows intentionally skips that underlying Bash execution. Independent reviews
found and repaired old-image selection and inherited Compose-namespace risks.
The final code follow-up had no remaining concrete review blocker.

## Actual guarded-image acceptance, 2026-11-06

- Built image
  `sha256:392eec0c62a329f2f06fc54e688c56f13a667bcadf6aa1a04576b5ae4f8a7c49`
  completed successfully. A network-disabled container running as the actual
  application user read the guarded sync view and verified its exact output hash.
- The explicit image-only upgrade preserved the original healthy synthetic
  fixture and volumes. The guarded Compose SHA-256 is
  `4047744e951b41b33ae43e25c3ad6ddbdc4660e9226cb49b2e20e01133cf2571`.
- The real lifecycle harness passed revocation, expiry and old-rotated-token
  rejection at **all four stages**, each returning HTTP 403. Before/after hashes
  matched for the selected secret/machine/rule/counter projection. This does not
  assert that every audit table, queue or index is unchanged.
- The other device remained usable when its peer was revoked/rotated. Both the
  new credential and unaffected device then completed full preflight, exact rule
  paging, event upload and committed postflight without reinitialization; each
  enrollment's request count remained one. After the second device expired, the
  rotated first device remained usable.
- A separate Elasticsearch count found exactly four lifecycle-fixture Santa
  events (initial sync plus renewed sync). The live harness SHA-256 was
  `6eff33286a3ab1f3cd064089bb7993b90078bfaaf052154f49e4f7434abdd4e0`,
  matching the checked-in canonical source bytes. Credentials remain private.
- An attempted resume of the old Compose/image with the guarded expected image
  failed for the explicit image-mismatch reason **before any Docker call**.
  A deliberate application stop/resume with conflicting inherited Compose
  project/file and Docker context/host variables then resumed the expected
  project and guarded image. Original healthy fixture state matched its upgrade
  receipt; the expired credential still failed all stages, the rotated credential
  still worked, and all seven container project labels matched the expected one.

For this retained experiment, qualification-only resume now requires an explicit
Compose, matching fixture and verified immutable image. The actual guest helper
is `/var/lib/azd-santa-qualification/resume-bound-tools/resume-runtime.sh`; pass
a **new** evidence label followed by `runtime-fixed/compose-sync-guard.json`,
`runtime-fixed/synthetic-fixture-sync-guard.json` (both absolute paths under the
qualification root), and the guarded image ID above. Do not reuse an old stores
example or treat the label as runtime selection. Customer recovery must become
automatic in #53; these developer commands are not the intended admin flow.

If a readiness deadline fires, the local caller stops, but Docker Engine exec
tasks or the one-off Django container can keep running. Preserve the phase
logs and inspect the exact Compose project before retrying. Engine cleanup
requires a separate action. The successful hosted
[readiness run 46845549637](https://github.com/nathanmcnulty/azd-santa/actions/runs/46845549637)
used the same three phase bytes with healthy controls. The wedged database,
Django store and RabbitMQ probes returned status 137 after 150.004, 120.003 and
150.003 seconds, respectively. Each local process group had zero live members
while all three Engine probes survived. The fixture verified cleanup separately.

This accepts the private continuing-credential gate, not production or native
Mac readiness. #52 remains open for restoration/lifecycle integration: #54 must
ensure an old restored database cannot revive superseded credentials or policy.
Mandatory operator MFA (#51), ingress/body-size protections, trusted TLS, MDM
delivery, repeatable deployment/recovery and Container Apps parity remain open.
The earlier failed credential receipt remains retained.

The next private image also passed fourteen real operator-MFA request cases and
the original synthetic device-sync/indexing regression. See
[operator MFA qualification](operator-mfa.md) for exact image/source/receipt
bindings, the accepted audit-order regression, and remaining recovery and Redis
durability gates.
This adds no real-Mac, browser/TLS or production acceptance.

The subsequent combined image passed eleven real isolated-database
[operator recovery](operator-recovery.md) cases and 89 real loopback
[bounded request](server-request-limits.md) checks, retained all fourteen MFA
cases, and preserved full device HTTP sync with exactly ten indexed Santa
events. Those pages record exact image/source/Compose/receipt bindings and
retained failed attempts. Private recovery and decoding acceptance do not close
the `azd` setup transport, durable replay/restore, ingress/admission, automatic
startup, fresh Santa-only profile, native Mac or Container Apps gates.

The next fresh core image separately passed [persistent Redis storage](security-store-durability.md),
[genuine held MFA requests across Redis restart](mfa-restart-qualification.md),
and a [same-image nine-app Santa profile](santa-profile-qualification.md).
Fresh core preparation now selects that smaller app set. This is private
runtime acceptance, not customer `azd` deployment: automatic upgrade/reboot,
backup/current-authority reconciliation, per-service secret separation (#61),
trusted TLS/admission, native Mac and Container Apps remain open.

### Collect a phase footprint on the selected initialized guest

For the private #45 evaluation, place the reviewed
`experiments/server/collect_vm_footprint.py` beside the guest's installed
`runtime_service.py` and its existing validation helpers. Use the same
root-owned, non-writable-by-others qualification tree as the controller. From
that directory, as root, set `MANIFEST` to the absolute path of the selected
private runtime manifest, `APPROVED_SHA256` to its previously approved digest,
and `RECEIPTS` to an existing absolute root-owned mode-0700 directory with
root-owned, non-writable-by-others ancestry. Run:

```sh
python3 -I ./collect_vm_footprint.py --manifest "$MANIFEST" --sha256 "$APPROVED_SHA256" \
  --phase idle --interval-seconds 10 --intervals 6 --output-dir "$RECEIPTS"
```

Each invocation writes one `receipt.json` in a new mode-0700 directory. Only
the completed filename is evidence. The collector needs Python and the local
Docker CLI, with access to the fixed Unix socket. It uses local reads only.
It checks the approved manifest and Compose digest, boot ID, project and
config labels, immutable image IDs, expected mounts, and the same seven
container IDs at every sample. This is a footprint identity check. Continue
to use the controller's own admission and initialization evidence for the
selected containers. Record the verified VM identity independently and
associate it with the receipt's boot ID. The guest collector does not query
Azure or attest a VM resource ID, VM size, or SKU.

Use one window per phase. Choose `idle` for a quiet initialized stack,
`startup` before an independently authorized startup of the existing
containers, and `synthetic-load` for a separately run synthetic workload.
The phase is an operator label. Record actual startup and readiness times
or workload identity, timing, offered work, completed work and errors
separately, then correlate them with the receipt UTC start and elapsed
times. For startup or synthetic load, wait for `Baseline sampled. Window in
progress.` before starting the external action. Select a window long enough
to cover the observed readiness or workload completion.
Keep the existing one-device Monitor boundary. Select 1–30 intervals at
10–60 seconds each. The collector schedules host readings on a monotonic
clock including both endpoints. A host CPU interval uses aggregate kernel
CPU ticks and excludes idle and I/O wait from busy time. OOM deltas use the
host kernel's `oom_kill` counter. Missing or invalid deltas remain unknown.

Disk counters measure entire mounted filesystems holding the selected
Compose directory, its bind-mounted configuration, the Docker data directory,
and project-local volumes. Each sample and the final check verify directory
inodes and their covering Linux mounts, as well as the Docker container and
volume mount bindings. The receipt also includes the root filesystem and
groups locations sharing a
device, so a root/runtime shared filesystem is counted once and its usage
includes unrelated host data. These counters measure space, with free and
unprivileged-available bytes shown separately. They do not measure disk I/O
or attribute bytes to the runtime.

Container restart count and current OOM flag are Docker point-in-time
readbacks. Stats are separate one-shot Docker readings for already selected
running IDs at the start of each interval, with the query time range
recorded. Memory is Docker's rounded CLI usage reading and CPU is Docker's
reported percentage, which can exceed 100% across cores. The last endpoint
has state readback only. Unavailable stats, including during startup,
remain null and reduce observed coverage. Point samples can miss a brief
peak or a state transition. A receipt provides coverage for its own window.

The retained ~1.4 GiB idle and ~1.6 GiB post-probe container snapshots, prior
OOM/restart readback, and ~1.35 GiB lowest sampled available RAM during the
separate recovery drill remain separate observations. They leave sustained
phase CPU and disk behavior, scaling headroom, and capacity unknown.

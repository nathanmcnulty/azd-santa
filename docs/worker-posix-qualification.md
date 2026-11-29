# Standalone Linux worker signal qualification

This developer probe executes disposable synthetic processes only. It does not
connect to Kombu/RabbitMQ or change services, containers, images or deployments.
Its results do not establish application, broker durability or backup acceptance.

On 2026-11-07, the selected private Ubuntu host running Python3.12.3 passed all
three actual signal/forkserver cases with probe SHA-256
`35e555782379c7068c58c847e904da614aaef99413ce097c569844338025b445`.
After TERM, idle clean exit took0.119s; held work completed its acknowledgement
and requeued the late delivery in0.305s. The forced case exited1 after20.024s
without a clean marker. The private receipt and per-case outputs are retained
at `/var/lib/azd-santa-qualification/worker-posix-cb43c1e`. The helper bytes match
the pin below; the command hash in this receipt identifies this synthetic probe.
This does not qualify the derived application command or actual Kombu/broker.

Stage the exact reviewed `qualify_worker_posix.py` and frozen
`worker_lifecycle.py` in a trusted owner-controlled directory. Verify the probe
SHA against its reviewed commit before execution. The probe itself requires the
helper SHA `e86d20287324eca25ef24c4c405e7d923feafb2d2760c1f22b799f0a02d0a50f`
before importing it. Linux with stdlib Python 3.12+ and forkserver is required;
there are no package installation steps. The destination must be absent with an
existing canonical owner-controlled parent that is not group/world-writable.

```sh
python3 -I /absolute/trusted/qualify_worker_posix.py \
  --module /absolute/trusted/worker_lifecycle.py \
  --destination /absolute/private/absent-worker-posix-attempt
```

Each case runs the frozen Lifecycle/run_command in a new subprocess session with
an actual forkserver child. The outer driver sends SIGTERM to its own parent
Popen handle only after the child's readiness. Cases cover idle close/join,
held callback acknowledgement after TERM followed by late delivery requeue, and
the actual 20-second deadline forcing a nonzero exit without a clean marker.
The driver checks current nonce, hashes, parent/child identity, join evidence and
child disappearance. The marker command hash identifies this probe, not the
derived product management command. Its fallback SIGKILL targets only the newly
owned subprocess session if its parent remains live or its synthetic descendants
still retain inherited output pipes, with a bounded wait. It never selects a
process by global name.

The destination retains exclusive private attempt, per-case stdout/stderr and
final receipt files, including failure output. Public stdout is one nonsecret
success JSON receipt; failure is a fixed message. Do not replay a failed
destination. Preserve it and inspect the private output before authorizing a
fresh attempt. Each case has a 45-second outer bound and a 32-second post-TERM
bound. Expected total runtime is about 22 seconds, plus process startup.

Offline guard tests do not prove Linux signals. Actual execution of all three
cases is a separate coordinator-owned gate. Subsequent core-image qualification
must additionally exercise real synchronous callback/ack failure and swallowed
connection errors, ConsumerProducerMixin publish/ack ordering, late prefetched
delivery requeue, reconnect/dead-broker deadline, normal crash/restart behavior,
and final broker queue counts after all publishers/workers exit.

## Held delivery against real RabbitMQ

The opt-in **Qualify held RabbitMQ worker** workflow takes an explicit GitHub
Actions artifact ID. To run on a same-repository draft PR, put the ID on a
line beginning with `RabbitMQ fixture artifact: ` in the PR body, then apply the
`qualify-rabbit-held-worker` label. The reviewed provenance file pins the
successful producer run, workflow and source commit, the artifact name and
ZIP digest, the inner archive and image ID, and the expected Kombu version
and mixin hash. The workflow requires an available artifact matching those
pins, verifies that Docker loaded the image during the run, and has no
default artifact. A replacement producer or image requires review of the pins.

The probe shares only the pinned broker's isolated network namespace, uses
fresh credentials and publishes no ports. RabbitMQ reports one unacknowledged
synthetic delivery before TERM. The callback acknowledges it after observing
TERM, the worker exits cleanly, and RabbitMQ independently reports zero ready
and unacknowledged messages after disconnect. The receipt records the exact
worker image ID, Kombu version and mixin hash, lifecycle helper hash, and
RabbitMQ digest.

After that queue drains, a separate worker publishes one synthetic message
with AMQP message ID `santa-held-worker-pre-ack-disconnect`. Once RabbitMQ
reports zero ready and one unacknowledged, the probe sends SIGKILL to the
verified fixture container ID and requires exit status 137. RabbitMQ must
then report one ready and zero unacknowledged before a new receiver starts.
The receiver checks the payload, message ID, and broker redelivery flag,
acknowledges that message, and checks for an extra delivery. RabbitMQ must
report zero ready and unacknowledged after the receiver exits. The receipt
records all three queue states and the received AMQP identity.

The cases cover AMQP acknowledgment and redelivery of individual synthetic
messages. Application idempotence, parent supervision, Celery, and backup
acceptance remain separate gates.

## Successor parent and a held inventory delivery

Select the `successor-parent` case and the exact artifact ID on manual dispatch.
For a same-repository draft, use the same artifact ID line and apply the
`qualify-zentral-parent` label. The opt-in case uses the isolated pinned
dependency stack with no published ports and starts the selected image through
its normal entry point with only the genuine `preprocess worker`.

A separate runtime-role transaction takes a bounded SHARE lock on the inventory
commit table. The fixture sends one synthetic snapshot and requires PostgreSQL
to identify the worker container's INSERT waiting on the exact lock holder,
while RabbitMQ reports one unacknowledged input and zero outputs. It rechecks
both observations after TERM dispatch, then releases the lock within the
parent's grace period. Success requires exit zero, the original parent's clean
marker for the observed forkserver child, one version-1 commit, an empty input
queue and exactly the matching add-machine and heartbeat events. This qualifies
one callback through the selected parent and broker.

## Successor Celery and a held inventory export

Select `successor-celery` with the exact producer artifact ID on manual
dispatch. For a same-repository draft, use the artifact ID line and apply
`qualify-zentral-celery`. The case uses the same pinned image and private stack
with no published ports. It starts the normal Celery entry point with one
prefork process and publishes one genuine machine-snapshot export for a
synthetic source in a fresh database.

PostgreSQL must report the exact task as STARTED and the export query blocked
by the fixture's table lock. While the lock is held, RabbitMQ must report zero
ready and zero unacknowledged task messages, consistent with early
acknowledgement. The case observes the same blocked query after the Celery
main process reports warm shutdown. It then releases the lock and requires a
clean exit, the exact SUCCESS result in PostgreSQL, one valid empty ZIP in
the isolated media volume, and zero ready messages, unacknowledged messages,
and consumers. These observations cover completion of one active export
during warm TERM. They provide no evidence of crash redelivery or
exactly-once execution.

## Successor Celery crash with a held inventory export

Select `successor-celery-crash` with the exact producer artifact ID on manual
dispatch. For a same-repository draft, use the artifact ID line and apply
`qualify-zentral-celery-crash`. The fixture uses a fresh private stack and the
same genuine export. Once PostgreSQL reports the exact task as STARTED and its
query blocked by the fixture's lock, RabbitMQ must show zero ready and zero
unacknowledged task messages. The fixture sends SIGKILL to the verified
container ID and requires exit 137 while the lock transaction is still open.

After releasing the lock, independent readbacks must show the same STARTED
result row, an empty export directory, and zero queued messages or consumers.
The fixture starts a new container and samples the queue, result row, and export
directory for at least 15 seconds after its consumer appears. The replacement
must stay up with an empty queue, an unchanged result row, no export file, and
no log entry containing the original task ID. This bounded observation cannot
rule out a later delivery or establish a general crash recovery guarantee.

After a worker crash, a stale STARTED export is unresolved. Record its task ID
and check the result backend, broker state, and export storage before deciding
whether to rerun. Escalate ambiguous or partial output for operator review. If
a rerun is authorized, submit a new export and record its new task ID. Worker
replacement alone gives no basis for automatic replay.

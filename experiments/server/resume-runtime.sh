#!/bin/bash
# Explicit manual resume for this one private experiment, not product recovery.
set -euo pipefail
root=/var/lib/azd-santa-qualification/runtime-fixed
label=${1:?An explicit resume evidence label is required}
selected=${2:?An explicit current Compose path is required}
fixture=${3:?The matching fixture path is required}
image=${4:?The verified immutable image ID is required}
[[ "$label" =~ ^[a-z0-9-]{2,24}$ ]]
project=$(python3 "$(dirname "${BASH_SOURCE[0]}")/resume_runtime.py" --compose "$selected" --fixture "$fixture" --image "$image" --project-name)
echo "SANTA_EXPLICIT_RUNTIME_BINDING_OK $project"
# Do not inherit another Compose namespace, context, file or env-file selection.
for override in "${!COMPOSE_@}" "${!DOCKER_@}"; do
    if test -n "$override"; then unset "$override"; fi
done
logs="$root/resume-$label"
mkdir -m 700 "$logs"
compose=(docker --host unix:///var/run/docker.sock compose --project-name "$project" -f "$selected")
test "$(sysctl -n vm.max_map_count)" = 1048576
"${compose[@]}" config --quiet
timeout 120 "${compose[@]}" up --detach db redis rabbitmq elastic

readiness_failed() {
    printf 'Manual resume failed during %s readiness (status %s). Preserve evidence in %s and inspect the runtime before retrying.\n' \
        "$1" "$2" "$logs" >&2
    exit "$2"
}

# Bound each polling phase as a whole, including retries and their sleeps.
# The extra time above 60 * 2s allows for probe execution. Kill the local
# process group at the deadline so a TERM-resistant child cannot outlive it.
timeout --signal=KILL 150s /bin/bash -c '
    for attempt in {1..60}; do
        if "$@" exec -T db pg_isready -U zentral -d zentral >/dev/null 2>&1; then
            exit 0
        fi
        sleep 2
    done
    exit 1
' _ "${compose[@]}" || readiness_failed database "$?"
timeout --signal=KILL 120s "${compose[@]}" run --rm --no-deps --entrypoint python web server/manage.py shell --no-imports -c \
    "import importlib; importlib.import_module('zentral.core.stores.provisioning'); from zentral.core.stores.models import Store; assert Store.objects.count()==1; s=Store.objects.get(provisioning_uid='elasticsearch'); assert s.backend=='ELASTICSEARCH' and s.admin_console" \
    || readiness_failed 'Django store' "$?"
timeout 120 "${compose[@]}" up --detach --no-deps workers celery
timeout --signal=KILL 150s /bin/bash -c '
    logs=$1
    shift
    for attempt in {1..60}; do
        if "$@" exec -T rabbitmq rabbitmqctl list_queues name consumers --formatter json > "$logs/queues.json" 2> "$logs/queues.stderr" &&
            python3 -c "import json,pathlib,sys; q=json.loads(pathlib.Path(sys.argv[1]).read_text()); assert all(any(row[\"name\"]==name and row[\"consumers\"]>0 for row in q) for name in (\"store_events_Elasticsearch\",\"enrich_events\",\"process_events\"))" "$logs/queues.json"; then
            exit 0
        fi
        sleep 2
    done
    exit 1
' _ "$logs" "${compose[@]}" || readiness_failed RabbitMQ "$?"
timeout 120 "${compose[@]}" up --detach --no-deps web
echo SANTA_PRIVATE_MANUAL_RESUME_STARTED

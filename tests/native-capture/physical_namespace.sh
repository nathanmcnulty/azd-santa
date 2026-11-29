#!/usr/bin/env bash
set -euo pipefail
[[ $# -ge 3 && "$(stat -Lc %d:%i /proc/self/ns/net)" == "$1" ]]
[[ "$(ip -o link show | wc -l)" == 1 ]]
[[ -z "$(ip route show default)" && -z "$(ip -6 route show default)" ]]
for attempt in {1..10}; do
  if /usr/bin/python3 -IB "$2" verify "$3" >/dev/null 2>&1; then break; fi
  [[ "$attempt" != 10 ]]
  sleep 1
done
docker --host unix:///var/run/docker.sock info --format '{{.ServerVersion}}' >/dev/null
shift 3
if (( $# )); then exec "$@"; fi

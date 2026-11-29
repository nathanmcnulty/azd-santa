#!/usr/bin/env bash
# Disposable hosted runner only. Never add the metadata address to the host.
set -euo pipefail
umask 077
[[ $# == 2 && $(id -u) == 0 && -d /run/systemd/system ]]
repo=$1
producer=$2
owner=$(cat /proc/sys/kernel/random/uuid)
[[ "$owner" =~ ^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$ ]]
namespace=santa-metadata-$owner
work=$(mktemp -d /run/santa-metadata.XXXXXXXX)
owned=false
namespace_identity=
listener=
cleanup() {
  local result=$?
  trap - EXIT
  if [[ -n "$listener" ]]; then
    kill "$listener" 2>/dev/null || result=1
    wait "$listener" || true
  fi
  if "$owned"; then
    if [[ -n "$namespace_identity" && "$(stat -Lc %d:%i "/run/netns/$namespace")" == "$namespace_identity" ]]; then
      ip netns del "$namespace" || result=1
    else
      result=1
    fi
  fi
  rm -f -- "$work/"{listener.log,metadata_probe.py,cold_backup.py,capture_rehearsal.py} || result=1
  rmdir -- "$work" || result=1
  if (( result == 0 )); then echo 'Synthetic metadata network namespace removed'; fi
  exit "$result"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
probe="$work/metadata_probe.py"
install -m 0600 "$repo/tests/native-capture/metadata_probe.py" "$probe"
install -m 0600 "$producer/experiments/server/cold_backup.py" "$work/cold_backup.py"
install -m 0600 "$producer/experiments/zentral-forward/capture_rehearsal.py" "$work/capture_rehearsal.py"
producer=$work
/usr/bin/python3 -IB "$probe" pins "$producer"
[[ ! -e "/run/netns/$namespace" ]]
ip netns add "$namespace"
owned=true
namespace_identity=$(stat -Lc %d:%i "/run/netns/$namespace")
ip -n "$namespace" link set lo up
ip -n "$namespace" addr add 169.254.169.254/32 dev lo
[[ "$(ip -n "$namespace" -o link show | wc -l)" == 1 ]]
[[ -z "$(ip -n "$namespace" route show default)" ]]
[[ -z "$(ip -n "$namespace" -6 route show default)" ]]
ip netns exec "$namespace" env -i /usr/bin/python3 -IB "$probe" serve "$producer" >"$work/listener.log" 2>&1 &
listener=$!
for private_tmp in false true; do
  timeout 35s systemd-run --wait --collect --quiet \
    --unit="santa-metadata-$owner-$private_tmp.service" \
    --property=Type=oneshot --property=TimeoutStartSec=25 \
    --property=ProtectHome=true --property="PrivateTmp=$private_tmp" \
    --property="NetworkNamespacePath=/run/netns/$namespace" \
    /usr/bin/env -i /bin/bash -euc '
      [[ "$(stat -Lc %d:%i /proc/self/ns/net)" == "$1" ]]
      [[ "$(ip -o link show | wc -l)" == 1 ]]
      for attempt in {1..10}; do
        if /usr/bin/python3 -IB "$2" verify "$3" >/dev/null 2>&1; then exit 0; fi
        sleep 1
      done
      exit 1
    ' verify "$namespace_identity" "$probe" "$producer"
  echo "Exact producer verified fixed synthetic identity with PrivateTmp=$private_tmp"
done

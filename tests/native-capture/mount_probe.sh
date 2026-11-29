#!/usr/bin/env bash
# Run only on a disposable hosted systemd runner.
set -euo pipefail
umask 077
[[ $(id -u) == 0 && -d /run/systemd/system && $# == 2 ]]
repo=$1
producer=$2
root=/var/lib/azd-santa-qualification
[[ ! -e "$root" && ! -L "$root" && ! -e /etc/systemd/system/azd-santa-runtime.service ]]
install -d -m 0700 "$root"
volumes=()
unit=
scratch=
scratch_mounted=false
docker=(docker --host unix:///var/run/docker.sock)
cleanup() {
  local result=$?
  trap - EXIT
  if ((${#volumes[@]})); then
    timeout 30s "${docker[@]}" volume rm "${volumes[@]}" >/dev/null || result=1
  fi
  if [[ -n "$unit" ]]; then rm -f -- "$unit" || result=1; fi
  if "$scratch_mounted"; then umount -- "$scratch" || result=1; fi
  if [[ -n "$scratch" ]]; then rmdir -- "$scratch" || result=1; fi
  rm -rf -- "$root" || result=1
  if ((result == 0)); then echo 'Mount preflight scratch and six fixture volumes removed'; fi
  exit "$result"
}
trap cleanup EXIT
work=$(mktemp -d "$root/mount.XXXXXXXX")
unit=$(mktemp /etc/systemd/system/santa-mount-probe.XXXXXXXX)
scratch=$(mktemp -d /run/santa-native-mount.XXXXXXXX)
mount -t tmpfs -o size=2g,mode=0700,noswap,nosuid,nodev,noexec tmpfs "$scratch"
scratch_mounted=true
project=santa-mount-${work##*.}
install -m 0600 "$producer/experiments/server/cold_backup.py" "$work/cold_backup.py"
install -m 0600 "$repo/tests/native-capture/mount_probe.py" "$work/mount_probe.py"
touch "$work/runtime.env"
for volume in postgres_data redis_data rabbitmq_data elasticsearch_data media_data elasticsearch_snapshots; do
  name="${project}_$volume"
  timeout 15s "${docker[@]}" volume create --driver local --label "com.docker.compose.project=$project" "$name" >/dev/null
  volumes+=("$name")
done
# Check both the transient caller and the runtime unit's PrivateTmp namespace.
for private_tmp in false true; do
  timeout 60s systemd-run --wait --pipe --collect --property=Type=oneshot \
    --property=TimeoutStartSec=55 --property=UMask=0077 --property=ProtectHome=true \
    --property="PrivateTmp=$private_tmp" /usr/bin/python3 -I -B "$work/mount_probe.py" \
    "$work/cold_backup.py" "$work/runtime.env" "$unit" "$scratch" "$project"
done

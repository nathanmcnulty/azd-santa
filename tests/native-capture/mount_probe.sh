#!/usr/bin/env bash
# Run only on a disposable hosted systemd runner.
set -euo pipefail
umask 077
[[ $(id -u) == 0 && -d /run/systemd/system && ( $# == 2 || ( $# == 3 && $3 == --volatile-control ) ) ]]
repo=$1
producer=$2
source "$repo/tests/native-capture/probe_volumes.sh"
owner=$(cat /proc/sys/kernel/random/uuid)
[[ "$owner" =~ ^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$ ]]
root=/var/lib/azd-santa-qualification
[[ ! -e "$root" && ! -L "$root" && ! -e /etc/systemd/system/azd-santa-runtime.service ]]
mkdir -m 0700 "$root"
attempted_volumes=()
attempted_units=()
volatile_control=false
if [[ ${3:-} == --volatile-control ]]; then
  volatile_control=true
  source "$repo/tests/native-capture/probe_volatile.sh"
fi
work=
controls=
unit=
scratch=
scratch_mounted=false
docker=(docker --host unix:///var/run/docker.sock)
remove_probe_units() {
  local name state result=0
  for name in "${attempted_units[@]}"; do
    if ! state=$(timeout 10s systemctl show -p LoadState -p Description "$name"); then
      result=1
    elif [[ $'\n'"$state"$'\n' == *$'\n'LoadState=not-found$'\n'* ]]; then
      continue
    elif [[ $'\n'"$state"$'\n' == *$'\n'Description="Santa mount probe $owner"$'\n'* ]]; then
      timeout 15s systemctl stop "$name" || result=1
    else
      result=1
    fi
  done
  return "$result"
}

cleanup() {
  local result=$?
  trap - EXIT
  if ! remove_probe_units; then
    echo 'Mount probe unit ownership or cleanup could not be confirmed' >&2
    exit 1
  fi
  remove_probe_volumes || result=1
  if "$volatile_control"; then
    if ! cleanup_volatile_control; then
      echo 'Volatile control ownership or cleanup could not be confirmed' >&2
      result=1
    fi
    if [[ -n "$scratch" ]]; then
      remove_owned_mount "$scratch" tmpfs "$owner" "$scratch_mount_id" || result=1
    fi
  else
    if "$scratch_mounted"; then umount -- "$scratch" || result=1; fi
    if [[ -n "$controls" ]]; then rm -f -- "$controls" || result=1; fi
  fi
  if [[ -n "$scratch" ]]; then rmdir -- "$scratch" || result=1; fi
  if [[ -n "$unit" ]]; then rm -f -- "$unit" || result=1; fi
  if [[ -n "$work" ]]; then
    rm -f -- "$work/"{cold_backup.py,mount_probe.py,probe_loop.py} || result=1
    rmdir -- "$work" || result=1
  fi
  rmdir -- "$root" || result=1
  if ((result == 0)); then echo 'Mount preflight units, scratch and six fixture volumes removed'; fi
  exit "$result"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
work=$(mktemp -d "$root/mount.XXXXXXXX")
unit=$(mktemp /etc/systemd/system/santa-mount-probe.XXXXXXXX)
scratch=$(mktemp -d /run/santa-native-mount.XXXXXXXX)
mount -t tmpfs -o size=2g,mode=0700,noswap,nosuid,nodev,noexec "$owner" "$scratch"
scratch_mounted=true
project=santa-mount-${work##*.}
install -m 0600 "$producer/experiments/server/cold_backup.py" "$work/cold_backup.py"
install -m 0600 "$repo/tests/native-capture/mount_probe.py" "$work/mount_probe.py"
proof_args=()
controls="$work/runtime.env"
if "$volatile_control"; then
  scratch_mount_id=$(owned_mount "$scratch" tmpfs "$owner")
  [[ -n "$scratch_mount_id" ]]
  install -m 0600 "$repo/tests/native-capture/probe_loop.py" "$work/probe_loop.py"
  setup_volatile_control
  controls="$control_dir/runtime-manifest.json"
  host_namespace=$(readlink /proc/self/ns/mnt)
  host_tmp=$(stat -c %d:%i /tmp)
  proof_args=("$backing" "$control_mount" "$loop" "$owner" "$host_namespace" "$host_tmp")
fi
touch "$controls"
for volume in postgres_data redis_data rabbitmq_data elasticsearch_data media_data elasticsearch_snapshots; do
  name="${project}_$volume"
  create_probe_volume "$name"
done
# Check both the transient caller and the runtime unit's PrivateTmp namespace.
for private_tmp in false true; do
  name="santa-mount-$owner-$private_tmp.service"
  attempted_units+=("$name")
  timeout 60s systemd-run --unit="$name" --description="Santa mount probe $owner" \
    --wait --pipe --collect --property=Type=oneshot \
    --property=TimeoutStartSec=55 --property=UMask=0077 --property=ProtectHome=true \
    --property="PrivateTmp=$private_tmp" /usr/bin/python3 -I -B "$work/mount_probe.py" \
    "$work/cold_backup.py" "$controls" "$unit" "$scratch" "$project" "$private_tmp" "${proof_args[@]}"
done

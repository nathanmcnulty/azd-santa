#!/usr/bin/env bash
# Disposable GitHub-hosted runner. All runtime logs are transient.
set -euo pipefail
umask 077
ulimit -c 0
[[ $# == 3 && $(id -u) == 0 && -d /run/systemd/system ]]
repo=$1
producer=$2
archive=$3
[[ "$(git -C "$producer" -c "safe.directory=$producer" rev-parse HEAD)" == e19ee84e40a86689a852658df0c1ca8607c2bc49 ]]
root=/var/lib/azd-santa-qualification
dropin=/run/systemd/system/azd-santa-runtime.service.d
[[ ! -e "$root" && ! -L "$root" && ! -e "$dropin" && ! -L "$dropin" ]]
[[ "$(systemctl show -p LoadState --value azd-santa-runtime.service)" == not-found ]]
[[ -S /var/run/docker.sock && "$(readlink -f /var/run/docker.sock)" == /run/docker.sock ]]
[[ "$(awk '/MemAvailable/ {print $2}' /proc/meminfo)" -ge 6291456 ]]
owner=$(cat /proc/sys/kernel/random/uuid)
[[ "$owner" =~ ^[0-9a-f-]{36}$ ]]
namespace=santa-restore-$owner
netns=/run/netns/$namespace
scratch=
work=
listener=
namespace_identity=
dropin_identity=
source "$repo/tests/native-capture/probe_volatile.sh"

cleanup() {
  local result=$?
  trap - EXIT
  if [[ -n "$dropin_identity" ]]; then
    if [[ "$(stat -c %d:%i "$dropin")" != "$dropin_identity" ||
          "$(systemctl show -p LoadState --value azd-santa-runtime.service)" != not-found ]]; then
      echo 'Runtime unit cleanup could not be confirmed'
      exit 1
    fi
    rm -- "$dropin/fixture.conf"
    rmdir -- "$dropin"
    systemctl daemon-reload
  fi
  if [[ -n "$listener" ]]; then kill "$listener" && wait "$listener" || true; fi
  if [[ -n "$namespace_identity" ]]; then
    [[ "$(stat -Lc %d:%i "$netns")" == "$namespace_identity" ]]
    [[ -z "$(ip netns pids "$namespace")" ]]
    ip netns delete "$namespace"
  fi
  cleanup_volatile_control || result=1
  if [[ -n "$scratch" ]]; then
    remove_owned_mount "$scratch" tmpfs "$owner" "$scratch_mount_id" || result=1
    rmdir -- "$scratch" || result=1
  fi
  if [[ -n "$work" ]]; then
    rm -f -- "$work/probe_loop.py"
    rmdir -- "$work" || result=1
  fi
  rmdir -- "$root" || result=1
  exit "$result"
}

mkdir -m 0700 "$root"
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
work=$(mktemp -d "$root/setup.XXXXXXXX")
install -m 0600 "$repo/tests/native-capture/probe_loop.py" "$work/probe_loop.py"
setup_volatile_control
rmdir -- "$control_dir"
scratch=$(mktemp -d "$root/volatile.XXXXXXXX")
mount -t tmpfs -o size=2g,mode=0700,noswap,nosuid,nodev,noexec "$owner" "$scratch"
scratch_mount_id=$(owned_mount "$scratch" tmpfs "$owner")
[[ -n "$scratch_mount_id" && "$scratch_mount_id" != "$backing_mount_id" ]]
(( $(stat -f -c '%a * %S' "$scratch") >= 2013265920 ))
echo 'Verified private noswap backing, ext4 and separate volatile output'

ip netns add "$namespace"
namespace_identity=$(stat -Lc %d:%i "$netns")
ip -n "$namespace" link set lo up
ip -n "$namespace" addr add 169.254.169.254/32 dev lo
[[ "$(ip -n "$namespace" -o link show | wc -l)" == 1 ]]
[[ -z "$(ip -n "$namespace" route show default)" && -z "$(ip -n "$namespace" -6 route show default)" ]]
install -m 0600 "$producer/experiments/server/cold_backup.py" "$scratch/cold_backup.py"
install -m 0600 "$producer/experiments/zentral-forward/capture_rehearsal.py" "$scratch/capture_rehearsal.py"
probe="$scratch/metadata_probe.py"
guard="$scratch/physical_namespace.sh"
install -m 0600 "$repo/tests/native-capture/metadata_probe.py" "$probe"
install -m 0600 "$repo/tests/native-capture/physical_namespace.sh" "$guard"
/usr/bin/python3 -IB "$probe" pins "$scratch"
ip netns exec "$namespace" /usr/bin/env -i /usr/bin/python3 -IB "$probe" serve "$scratch" \
  >"$scratch/metadata.log" 2>&1 &
listener=$!

# The drop-in is runner-owned. The producer still installs and verifies the
# exact archived unit. Its ExecStartPre checks the effective namespace before
# any producer work in the service, including every restart.
mkdir -m 0755 "$dropin"
dropin_identity=$(stat -c %d:%i "$dropin")
cat > "$dropin/fixture.conf" <<UNIT
[Service]
NetworkNamespacePath=$netns
ExecStartPre=/usr/bin/env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin /bin/bash $guard $namespace_identity $probe $scratch
UNIT
for private_tmp in false true; do
  systemd-run --wait --collect --quiet --unit="santa-restore-$owner-check-$private_tmp" \
    -p "NetworkNamespacePath=$netns" -p "PrivateTmp=$private_tmp" -p ProtectHome=true \
    -p Type=oneshot -p TimeoutStartSec=30 \
    /usr/bin/env -i PATH="$PATH" /bin/bash "$guard" "$namespace_identity" "$probe" "$scratch"
done
echo 'Verified synthetic identity and explicit Unix Docker access in both caller views'
sysctl -qw vm.max_map_count=1048576
/usr/bin/python3 -B "$repo/tests/native-capture/physical_restore.py" \
  "$repo" "$producer" "$archive" "$control_dir" "$scratch" "$netns" "$namespace_identity" "$owner"

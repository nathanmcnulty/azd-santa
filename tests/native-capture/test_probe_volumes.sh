#!/usr/bin/env bash
set -euo pipefail
source "$(dirname -- "${BASH_SOURCE[0]}")/probe_volumes.sh"

scratch=$(mktemp -d)
trap 'rm -rf -- "$scratch"' EXIT
docker=(mock_docker)
project=santa-mount-fixture
owner=11111111-1111-4111-8111-111111111111
foreign=22222222-2222-4222-8222-222222222222
name="${project}_postgres_data"
state="$scratch/volume"
removed="$scratch/removed"
diagnostic="$scratch/diagnostic"

timeout() {
  shift
  "$@"
}

mock_docker() {
  [[ "$1" == volume && "${!#}" == "$name" ]] || exit 99
  case "$2" in
    create)
      [[ "$4" == local && "$6" == "com.docker.compose.project=$project" &&
         "$8" == "io.azd-santa.mount-probe-owner=$owner" ]] || exit 99
      if [[ ! -e "$state" ]]; then printf '%s\n' "$owner" > "$state"; fi
      return "$create_status"
      ;;
    inspect)
      [[ "$3" == --format && "$4" == *'io.azd-santa.mount-probe-owner'* ]] || exit 99
      if [[ "$inspect_fails" == true || ! -f "$state" ]]; then return 1; fi
      printf '%s local local %s %s\n' "$name" "$project" "$(cat "$state")"
      ;;
    rm)
      printf '%s\n' "$name" >> "$removed"
      rm -- "$state"
      ;;
    *) exit 99 ;;
  esac
}

reset_case() {
  rm -f -- "$state" "$removed" "$diagnostic"
  attempted_volumes=()
  create_status=0
  inspect_fails=false
}

expect_failure() {
  if "$@" 2>>"$diagnostic"; then
    echo "Expected failure from $1" >&2
    exit 1
  fi
}

reset_case
printf '%s\n' "$foreign" > "$state"
expect_failure create_probe_volume "$name"
expect_failure remove_probe_volumes
[[ "$(cat "$state")" == "$foreign" && ! -e "$removed" ]]
grep -q 'ownership mismatch' "$diagnostic"

reset_case
create_status=124
printf '%s\n' "$foreign" > "$state"
expect_failure create_probe_volume "$name"
expect_failure remove_probe_volumes
[[ "$(cat "$state")" == "$foreign" && ! -e "$removed" ]]

reset_case
create_status=124
expect_failure create_probe_volume "$name"
remove_probe_volumes
[[ ! -e "$state" && "$(cat "$removed")" == "$name" ]]

reset_case
create_status=124
expect_failure create_probe_volume "$name"
inspect_fails=true
expect_failure remove_probe_volumes
[[ "$(cat "$state")" == "$owner" && ! -e "$removed" ]]
grep -q 'ownership unknown: Docker inspection failed' "$diagnostic"

reset_case
create_probe_volume "$name"
printf '%s\n' "$foreign" > "$state"
expect_failure remove_probe_volumes
[[ "$(cat "$state")" == "$foreign" && ! -e "$removed" ]]

reset_case
create_probe_volume "$name"
remove_probe_volumes
[[ ! -e "$state" && "$(cat "$removed")" == "$name" ]]

echo 'Mount probe ownership mocks passed'

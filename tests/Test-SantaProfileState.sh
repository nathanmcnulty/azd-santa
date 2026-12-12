#!/bin/bash
# Offline regression; compatible with macOS Bash 3.2 and Linux Bash.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
inventory="$work/inventory"
# A start-of-stream match followed by enough data to force pipe buffering.
printf '%s\n' 'com.northpolesec.santa com.example.santa.configuration 6E70B113-0DD0-4A3D-8A8B-43BC077071ED 4D0DFE79-A7B0-4D0E-91AF-B9C7286DE299 PRIVATE-INVENTORY' > "$inventory"
awk 'BEGIN { for (i=0; i<100000; i++) print "unrelated.configuration.inventory.padding" }' >> "$inventory"
function /usr/bin/profiles() {
  cat "$inventory"
  return "$profiles_status"
}
profiles_status=0
output="$(source "$root/scripts/live-response/Get-SantaProfileState.sh")"
for key in santaRelatedText santaConfigurationPayload updatedInnerPayloadUuid santaConfigurationIdentifierXml outerPayloadUuidXml updatedInnerPayloadUuidXml; do
  grep -Fx "$key=present" <<< "$output" >/dev/null
done
if grep -F 'PRIVATE-INVENTORY' <<< "$output" >/dev/null; then echo 'Raw inventory leaked' >&2; exit 1; fi
printf '%s\n' 'unrelated.inventory' > "$inventory"
output="$(source "$root/scripts/live-response/Get-SantaProfileState.sh")"
for key in santaRelatedText santaConfigurationPayload updatedInnerPayloadUuid santaConfigurationIdentifierXml outerPayloadUuidXml updatedInnerPayloadUuidXml; do
  grep -Fx "$key=absent" <<< "$output" >/dev/null
done
profiles_status=1
output="$(source "$root/scripts/live-response/Get-SantaProfileState.sh")"
for key in santaRelatedText santaConfigurationPayload updatedInnerPayloadUuid santaConfigurationIdentifierXml outerPayloadUuidXml updatedInnerPayloadUuidXml result; do
  grep -Fx "$key=unknown" <<< "$output" >/dev/null
done
if grep -E '=absent|=passed' <<< "$output" >/dev/null; then echo 'Failure fabricated absence or success' >&2; exit 1; fi
printf '%s\n' 'com.northpolesec.santa 6E70B113-0DD0-4A3D-8A8B-43BC077071ED' > "$inventory"
profiles_status=0
function /usr/bin/plutil() { return 0; }
fixture_token="$(printf 'A%.0s' {1..64})"
function /usr/libexec/PlistBuddy() {
  case "$2:$fixture_state" in
    'Print :ClientMode:'*) printf '1\n' ;;
    'Print :SyncBaseURL:present') printf 'https://sync.example.invalid/public/santa/sync/\n' ;;
    'Print :SyncExtraHeaders:present') printf 'Dict { private }\n' ;;
    'Print :SyncExtraHeaders:Zentral-Authorization:present') printf 'Bearer %s\n' "$fixture_token" ;;
    'Print :SyncBaseURL:absent') printf 'Print: Entry, ":SyncBaseURL", Does Not Exist\n'; return 1 ;;
    'Print :SyncExtraHeaders:absent') printf 'Print: Entry, ":SyncExtraHeaders", Does Not Exist\n'; return 1 ;;
    *) return 2 ;;
  esac
}
fixture_state=present
output="$(source "$root/scripts/live-response/Get-SantaProfileState.sh")"
grep -Fx 'managedSantaMode=monitor' <<< "$output" >/dev/null
grep -Fx 'managedSyncState=present' <<< "$output" >/dev/null
grep -Fx 'managedSyncOrigin=https://sync.example.invalid' <<< "$output" >/dev/null
grep -Fx "managedCredentialFingerprint=$(printf '%s' "$fixture_token" | shasum -a 256 | cut -d' ' -f1)" <<< "$output" >/dev/null
if grep -F "$fixture_token" <<< "$output" >/dev/null; then echo 'Credential leaked' >&2; exit 1; fi
fixture_state=absent
output="$(source "$root/scripts/live-response/Get-SantaProfileState.sh")"
grep -Fx 'managedSyncState=absent' <<< "$output" >/dev/null
fixture_state=error
output="$(source "$root/scripts/live-response/Get-SantaProfileState.sh")"
grep -Fx 'managedSyncState=unknown' <<< "$output" >/dev/null
printf 'Profile state regressions passed (%s).\n' "$(uname -s)"

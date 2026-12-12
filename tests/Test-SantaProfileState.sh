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
  echo "$*" >> "$work/calls"
  cat "$inventory"
  return "$profiles_status"
}
profiles_status=0
output="$(source "$root/scripts/live-response/Get-SantaProfileState.sh")"
[[ "$output" != *configurationProfileMarker* && "$output" == *result=passed ]]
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
[[ "$output" != *configurationProfileMarker* ]]

# Linux CI exercises the same XPath with .NET. Only macOS exercises plist
# lint and the native command interfaces. No adapter ships to the endpoint.
if [[ "$(uname -s)" == Linux ]]; then
  function /usr/bin/plutil() { cat >/dev/null; }
  function /usr/bin/xmllint() {
    [[ $1 == --nonet && $2 == --xpath && $4 == - ]] || return 1
    QUERY="$3" pwsh -NoProfile -Command '
      $ErrorActionPreference = "Stop"
      $doc = [xml][Console]::In.ReadToEnd()
      $doc.CreateNavigator().Evaluate($env:QUERY)
    '
  }
fi

fixtures="$root/tests/fixtures/profile-state"
expected=com.contoso.santa.configuration
profiles_status=0
check_marker() {
  local state="$1" result="$2" output
  shift 2
  : > "$work/calls"
  output="$(source "$root/scripts/live-response/Get-SantaProfileState.sh" "$@" 2>&1)"
  [[ "$(cat "$work/calls")" == $'show -type configuration\nshow -type configuration -output stdout-xml' ]]
  [[ "$output" == *$'\n'"configurationProfileMarker=$state"$'\n'"result=$result" ]] || {
    echo "Expected marker $state and result $result for $inventory" >&2
    exit 1
  }
  [[ "$(wc -l <<< "$output")" -eq 15 ]]
  if grep -E 'PRIVATE|com\.|6E70B113|4D0DFE79|<dict>' <<< "$output" >/dev/null; then
    echo 'Private diagnostic data leaked' >&2
    exit 1
  fi
}

inventory="$fixtures/split.plist"
check_marker mismatch passed "$expected"
inventory="$fixtures/duplicate.plist"
check_marker unknown passed "$expected"
inventory="$fixtures/paired.plist"
check_marker match passed "$expected"
check_marker mismatch passed com.other.santa.configuration
check_marker unknown passed "com.x' or '1.santa.configuration"
check_marker unknown passed "$expected" extra
profiles_status=1
check_marker unknown unknown "$expected"
profiles_status=0
inventory="$work/inventory"
awk '/<key>ProfileItems/ { items=1 }
     items && /<dict>/ { copying=1 }
     copying { child=child $0 ORS }
     { print }
     copying && /<\/dict>/ { printf "%s", child; copying=items=0 }' "$fixtures/paired.plist" > "$inventory"
check_marker unknown passed "$expected"
for edit in 's/_computerlevel/user/' 's/ProfileItems/OtherItems/' \
  's|<string>com.northpolesec.santa</string>|<integer>1</integer>|' \
  's|<string>com.contoso.santa.configuration</string>|<array><string>com.contoso.santa.configuration</string></array>|' \
  '/<\/plist>/d'; do
  sed "$edit" "$fixtures/paired.plist" > "$inventory"
  check_marker unknown passed "$expected"
done
for edit in 's/com.northpolesec.santa/com.other.payload/' 's/\.settings/.other/' 's/Configuration/Other/'; do
  sed "$edit" "$fixtures/paired.plist" > "$inventory"
  check_marker mismatch passed "$expected"
done
inventory="$fixtures/paired.plist"
function /usr/bin/xmllint() { cat >/dev/null; echo PRIVATE >&2; echo true:false:1; return 1; }
check_marker unknown passed "$expected"
function /usr/bin/xmllint() { cat >/dev/null; echo PRIVATE; }
check_marker unknown passed "$expected"
printf 'Profile state regressions passed (%s).\n' "$(uname -s)"

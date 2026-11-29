#!/bin/bash
set -euo pipefail

printf 'schemaVersion=1\n'
printf 'capturedAtUtc=%s\n' "$(/bin/date -u +'%Y-%m-%dT%H:%M:%SZ')"
printf 'evidenceBoundary=Local macOS profile inventory only; this does not prove Intune delivery status.\n'

set +e
profiles_output="$(/usr/bin/profiles show -type configuration 2>&1)"
profiles_exit=$?
set -e
printf 'profilesShowExit=%s\n' "$profiles_exit"
printf 'profilesShowBytes=%s\n' "${#profiles_output}"

if [[ $profiles_exit -eq 0 ]]; then
  if printf '%s\n' "$profiles_output" | /usr/bin/grep -Ei 'santa|northpole' >/dev/null; then
    printf 'santaRelatedText=present\n'
  else
    printf 'santaRelatedText=absent\n'
  fi
  if printf '%s\n' "$profiles_output" | /usr/bin/grep -F 'com.northpolesec.santa' >/dev/null; then
    printf 'santaConfigurationPayload=present\n'
  else
    printf 'santaConfigurationPayload=absent\n'
  fi
  if printf '%s\n' "$profiles_output" | /usr/bin/grep -F '6E70B113-0DD0-4A3D-8A8B-43BC077071ED' >/dev/null; then
    printf 'updatedInnerPayloadUuid=present\n'
  else
    printf 'updatedInnerPayloadUuid=absent\n'
  fi
else
  printf 'santaRelatedText=unknown\n'
  printf 'santaConfigurationPayload=unknown\n'
  printf 'updatedInnerPayloadUuid=unknown\n'
fi

set +e
xml_output="$(/usr/bin/profiles show -type configuration -output stdout-xml 2>&1)"
xml_exit=$?
set -e
printf 'profilesXmlExit=%s\n' "$xml_exit"
printf 'profilesXmlBytes=%s\n' "${#xml_output}"
if [[ $xml_exit -eq 0 ]]; then
  if printf '%s\n' "$xml_output" | /usr/bin/grep -E 'com\.[[:alnum:].-]+\.santa\.configuration' >/dev/null; then
    printf 'santaConfigurationIdentifierXml=present\n'
  else
    printf 'santaConfigurationIdentifierXml=absent\n'
  fi
  if printf '%s\n' "$xml_output" | /usr/bin/grep -F '4D0DFE79-A7B0-4D0E-91AF-B9C7286DE299' >/dev/null; then
    printf 'outerPayloadUuidXml=present\n'
  else
    printf 'outerPayloadUuidXml=absent\n'
  fi
  if printf '%s\n' "$xml_output" | /usr/bin/grep -F '6E70B113-0DD0-4A3D-8A8B-43BC077071ED' >/dev/null; then
    printf 'updatedInnerPayloadUuidXml=present\n'
  else
    printf 'updatedInnerPayloadUuidXml=absent\n'
  fi
else
  printf 'santaConfigurationIdentifierXml=unknown\n'
  printf 'outerPayloadUuidXml=unknown\n'
  printf 'updatedInnerPayloadUuidXml=unknown\n'
fi

policy_mode=unknown
sync_state=unknown
origin=
credential=
preferences='/Library/Managed Preferences/com.northpolesec.santa.plist'
if [[ $xml_exit -eq 0 ]] &&
   printf '%s\n' "$xml_output" | /usr/bin/grep -F '6E70B113-0DD0-4A3D-8A8B-43BC077071ED' >/dev/null &&
   /usr/bin/plutil -lint "$preferences" >/dev/null 2>&1; then
  mode="$(LC_ALL=C /usr/libexec/PlistBuddy -c 'Print :ClientMode' "$preferences" 2>/dev/null)" || mode=
  if [[ "$mode" == 1 ]]; then policy_mode=monitor; fi
  url_result=0
  auth_result=0
  url="$(LC_ALL=C /usr/libexec/PlistBuddy -c 'Print :SyncBaseURL' "$preferences" 2>&1)" || url_result=$?
  auth="$(LC_ALL=C /usr/libexec/PlistBuddy -c 'Print :SyncExtraHeaders' "$preferences" 2>&1)" || auth_result=$?
  if [[ $url_result -eq 0 && $auth_result -eq 0 &&
        "$url" =~ ^https://([a-z0-9][a-z0-9.-]*)/public/santa/sync/$ ]]; then
    origin="https://${BASH_REMATCH[1]}"
    header="$(LC_ALL=C /usr/libexec/PlistBuddy -c 'Print :SyncExtraHeaders:Zentral-Authorization' "$preferences" 2>/dev/null)" || header=
    if [[ "$header" =~ ^Bearer[[:space:]]([A-Za-z0-9]{64})$ ]]; then
      fingerprint="$(printf '%s' "${BASH_REMATCH[1]}" | /usr/bin/shasum -a 256)" || fingerprint=
      fingerprint="${fingerprint%% *}"
      if [[ "$fingerprint" =~ ^[a-f0-9]{64}$ ]]; then
        credential="$fingerprint"
        sync_state=present
      fi
    fi
  elif [[ $url_result -eq 1 && $auth_result -eq 1 &&
          "$url" == 'Print: Entry, ":SyncBaseURL", Does Not Exist' &&
          "$auth" == 'Print: Entry, ":SyncExtraHeaders", Does Not Exist' ]]; then
    sync_state=absent
  fi
fi
unset auth header
printf 'managedSantaMode=%s\nmanagedSyncState=%s\n' "$policy_mode" "$sync_state"
if [[ "$sync_state" == present ]]; then
  printf 'managedSyncOrigin=%s\nmanagedCredentialFingerprint=%s\n' "$origin" "$credential"
fi

if [[ $profiles_exit -eq 0 && $xml_exit -eq 0 ]]; then
  printf 'result=passed\n'
else
  printf 'result=unknown\n'
fi

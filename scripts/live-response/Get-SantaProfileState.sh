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

# Optional local marker evidence only. Keep inventory on stdin and discard
# parser diagnostics (which can contain complete lines of private XML).
profile_marker() {
  local LC_ALL=C
  [[ $# -eq 1 && $xml_exit -eq 0 && $1 =~ ^com\.[a-z0-9][a-z0-9.-]*\.santa\.configuration$ ]] || return 1
  [[ $xml_output != *'<!ENTITY'* ]] || return 1
  printf '%s\n' "$xml_output" | /usr/bin/plutil -lint - >/dev/null || return 1

  # Each key must have exactly one direct, correctly typed value in its
  # dictionary. A descendant search could bind unrelated nested payloads.
  local device profiles items outer child query counts
  device="/plist[@version='1.0']/dict/key[.='_computerlevel']/following-sibling::*[1][self::array]"
  profiles="$device/dict"
  items="key[.='ProfileItems']/following-sibling::*[1][self::array]"
  outer="key[.='ProfileIdentifier']/following-sibling::*[1]='$1'"
  child="key[.='PayloadIdentifier']/following-sibling::*[1]='$1.settings'"
  local outer_uuid="key[.='ProfileUUID']/following-sibling::*[1]='4D0DFE79-A7B0-4D0E-91AF-B9C7286DE299'"
  local inner_uuid="key[.='PayloadUUID']/following-sibling::*[1]='6E70B113-0DD0-4A3D-8A8B-43BC077071ED'"
  local valid_profile valid_child
  valid_profile="$(typed_fields ProfileIdentifier ProfileUUID ProfileType)"
  valid_child="$(typed_fields PayloadIdentifier PayloadUUID PayloadType)"
  # Return only shape validity, ambiguity and the number of bound matches.
  query="concat(
    count(/plist/*)=1 and count($device)=1 and count(/plist/dict/key[.='_computerlevel'])=1
      and not($device/*[not(self::dict and $valid_profile and count(key[.='ProfileItems'])=1 and $items)])
      and not($profiles/$items/*[not(self::dict and $valid_child)]), ':',
    count($profiles[$outer]) > 1 or count($profiles[$outer_uuid]) > 1
      or count($profiles/$items/dict[$child]) > 1 or count($profiles/$items/dict[$inner_uuid]) > 1, ':',
    count($profiles[$outer and $outer_uuid and key[.='ProfileType']/following-sibling::*[1]='Configuration']
      /$items/dict[$child and $inner_uuid and key[.='PayloadType']/following-sibling::*[1]='com.northpolesec.santa']))"
  counts="$(printf '%s\n' "$xml_output" | /usr/bin/xmllint --nonet --xpath "$query" -)" || return 1
  case "$counts" in
    true:false:1) printf 'match' ;;
    true:false:0) printf 'mismatch' ;;
    *) return 1 ;;
  esac
}

typed_fields() {
  local field join=''
  for field in "$@"; do
    printf "%scount(key[.='%s'])=1 and key[.='%s']/following-sibling::*[1][self::string and normalize-space(.)!='']" "$join" "$field" "$field"
    join=' and '
  done
}

if [[ $# -gt 0 ]]; then
  marker="$(profile_marker "$@" 2>/dev/null)" || marker=unknown
  printf 'configurationProfileMarker=%s\n' "$marker"
fi

if [[ $profiles_exit -eq 0 && $xml_exit -eq 0 ]]; then
  printf 'result=passed\n'
else
  printf 'result=unknown\n'
fi

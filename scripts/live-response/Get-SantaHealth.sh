#!/bin/bash
set -euo pipefail

expected_version="${1:-2026.8}"
captured_at="$(/bin/date -u +'%Y-%m-%dT%H:%M:%SZ')"
computer_name="$(/usr/sbin/scutil --get ComputerName 2>/dev/null || /bin/hostname)"

fail() {
  printf 'result=failed\nreason=%s\n' "$1" >&2
  exit 1
}

# Santa 2026.8 build 244 counts a missing sync service as a process error even
# with sync disabled. Restrict the exception to those exact binaries.
# https://github.com/northpolesec/santa/blob/dbe97b0aa0f5929feece5f4cbd2c69362c271abc/Source/santactl/Commands/SNTCommandDoctor.mm#L176-L211
pinned_doctor_version() {
  /usr/bin/awk -F '|' '
    {
      component = $1
      gsub(/^[[:space:]]+|[[:space:]]+$/, "", component)
      if (component == "santad" || component == "santactl") {
        seen[component]++
        value = $2
        gsub(/^[[:space:]]+|[[:space:]]+$/, "", value)
        if (value != "2026.8 (build 244, commit dbe97b0a)") wrong = 1
      }
    }
    END { exit !(seen["santad"] == 1 && seen["santactl"] == 1 && !wrong) }
  '
}

printf 'schemaVersion=1\n'
printf 'capturedAtUtc=%s\n' "$captured_at"
printf 'computerName=%s\n' "$computer_name"
printf 'expectedSantaVersion=%s\n' "$expected_version"

printf '\n== enrollment ==\n'
/usr/bin/profiles status -type enrollment 2>&1 || fail 'Unable to read MDM enrollment status.'

printf '\n== Santa version ==\n'
version_output="$(/usr/local/bin/santactl version 2>&1)" || {
  printf '%s\n' "$version_output" >&2
  fail 'santactl version failed.'
}
printf '%s\n' "$version_output"
/usr/bin/grep -Fq -- "$expected_version" <<< "$version_output" || fail 'Installed Santa version did not match the expected release.'

printf '\n== Santa status ==\n'
status_output="$(/usr/local/bin/santactl status 2>&1)" || {
  printf '%s\n' "$status_output" >&2
  fail 'santactl status failed.'
}
printf '%s\n' "$status_output"
/usr/bin/grep -Eiq 'Mode[[:space:]]*\|[[:space:]]*Monitor' <<< "$status_output" || fail 'Santa was not in Monitor mode.'

printf '\n== Santa doctor ==\n'
set +e
doctor_output="$(/usr/local/bin/santactl doctor 2>&1)"
doctor_exit=$?
set -e
printf '%s\n' "$doctor_output"
/usr/bin/grep -Fq '[+] System Integrity Protection is enabled' <<< "$doctor_output" || fail 'Santa doctor did not confirm System Integrity Protection.'
/usr/bin/grep -Fq '[+] No configuration errors detected' <<< "$doctor_output" || fail 'Santa doctor reported a configuration error.'

sync_timed_out=false
if [[ $doctor_exit -ne 0 ]] && /usr/bin/grep -Fq '[-] Failed to retrieve preflight data: Request timed out' <<< "$doctor_output"; then
  sync_timed_out=true
  printf 'syncPreflight=timed-out\n'
fi

printf '\n== Endpoint Security extension ==\n'
extension_output="$(/usr/bin/systemextensionsctl list com.apple.system_extension.endpoint_security 2>&1)" || {
  printf '%s\n' "$extension_output" >&2
  fail 'Unable to read Endpoint Security extension state.'
}
printf '%s\n' "$extension_output"
# Keep one verdict per exact bundle row, including inactive and wrong-team rows.
santa_extension_line_states="$(/usr/bin/awk '
  {
    team = 1
    while ($team == "*") team++
    if ($(team + 1) == "com.northpolesec.santa.daemon") {
      if ($team == "ZMCG7MLDV9" && $0 ~ /\[activated enabled\][[:space:]]*$/) print "active"
      else print "invalid"
    }
  }
' <<< "$extension_output")" || fail 'Unable to parse Endpoint Security extension state.'
[[ -n "$santa_extension_line_states" ]] || fail 'Santa Endpoint Security extension was absent.'
[[ "$santa_extension_line_states" != *$'\n'* ]] || fail 'Multiple Santa Endpoint Security extension rows were found.'
[[ "$santa_extension_line_states" == active ]] || fail 'Santa Endpoint Security extension did not have the expected Team ID and active state.'
printf 'endpointSecurity=active\n'

# Preserve local extension evidence even when the separate sync probe fails.
[[ "$sync_timed_out" == false ]] || fail 'Santa sync preflight timed out.'
if /usr/bin/grep -Fq '[-]' <<< "$doctor_output"; then
  fail 'santactl doctor reported an unexpected failure.'
fi
if [[ $doctor_exit -ne 0 ]]; then
  if [[ $doctor_exit -ne 1 || $expected_version != 2026.8 ]] ||
    ! pinned_doctor_version <<< "$version_output" ||
    ! /usr/bin/grep -Fq '[+] Sync is disabled' <<< "$doctor_output" ||
    /usr/bin/grep -Fq '[?]' <<< "$doctor_output"; then
    fail 'santactl doctor reported an unexpected failure.'
  fi
  printf 'doctorExit=1\ndoctorDisposition=known-sync-disabled-exit\n'
fi

printf '\nresult=passed\n'
printf 'evidenceBoundary=Local Santa health only; this does not prove Intune delivery, sync receipt, or controlled rule behavior.\n'

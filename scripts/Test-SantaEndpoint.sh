#!/bin/zsh
set -euo pipefail

expected_version="${1:-2026.8}"
evidence_root="${2:-.azure/azd-santa/endpoint-evidence}"
captured_at="$(/bin/date -u +'%Y-%m-%dT%H:%M:%SZ')"
directory_stamp="$(/bin/date -u +'%Y%m%dT%H%M%SZ')"
evidence_dir="${evidence_root}/${directory_stamp}"

umask 077
/bin/mkdir -p "$evidence_root"
/bin/mkdir "$evidence_dir"
/bin/chmod 700 "$evidence_dir"

finalize() {
  local exit_code=$?
  trap - EXIT
  set +e

  local result="failed"
  if [[ $exit_code -eq 0 ]]; then
    result="passed"
  fi

  {
    print -r -- "schemaVersion=1"
    print -r -- "capturedAtUtc=${captured_at}"
    print -r -- "computerName=${computer_name:-unknown}"
    print -r -- "expectedSantaVersion=${expected_version}"
    print -r -- "result=${result}"
    print -r -- "exitCode=${exit_code}"
  } > "${evidence_dir}/receipt.txt"

  (
    cd "$evidence_dir" || exit 1
    /usr/bin/shasum -a 256 ./*.txt > SHA256SUMS
  )

  print -r -- "Endpoint evidence: ${evidence_dir}"
  exit $exit_code
}
trap finalize EXIT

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

computer_name="$(/usr/sbin/scutil --get ComputerName 2>/dev/null || /bin/hostname)"

echo "== host =="
{
  print -r -- "computerName=${computer_name}"
  /usr/bin/sw_vers
} | /usr/bin/tee "${evidence_dir}/host.txt"

echo "== enrollment =="
/usr/bin/profiles status -type enrollment 2>&1 | /usr/bin/tee "${evidence_dir}/enrollment.txt"

echo "== version =="
/usr/local/bin/santactl version 2>&1 | /usr/bin/tee "${evidence_dir}/santactl-version.txt"
if ! /usr/bin/awk -F '|' -v expected="$expected_version" '
  {
    component = $1
    gsub(/^[[:space:]]+|[[:space:]]+$/, "", component)
    if (component == "santad" || component == "santactl") {
      seen[component]++
      value = $2
      sub(/^[[:space:]]+/, "", value)
      split(value, fields, /[[:space:]]+/)
      if ("v" fields[1] != "v" expected) wrong = 1
    }
  }
  END { exit !(seen["santad"] == 1 && seen["santactl"] == 1 && !wrong) }
' "${evidence_dir}/santactl-version.txt"; then
  print -ru2 -- 'Expected one santad and one santactl version row for the selected Santa release.'
  exit 1
fi

echo "== status =="
/usr/local/bin/santactl status 2>&1 | /usr/bin/tee "${evidence_dir}/santactl-status.txt"
/usr/bin/grep -Eiq 'Mode[[:space:]]*\|[[:space:]]*Monitor' "${evidence_dir}/santactl-status.txt"

echo "== doctor =="
doctor_exit=0
doctor_output="$(/usr/bin/sudo /usr/local/bin/santactl doctor 2>&1)" || doctor_exit=$?
printf '%s\n' "$doctor_output" | /usr/bin/tee "${evidence_dir}/santactl-doctor.txt"
if /usr/bin/grep -Fq '[-]' <<< "$doctor_output"; then
  print -ru2 -- 'santactl doctor reported an unexpected failure.'
  exit 1
fi
if [[ $doctor_exit -ne 0 ]]; then
  if [[ $doctor_exit -ne 1 || $expected_version != 2026.8 ]] ||
    ! pinned_doctor_version < "${evidence_dir}/santactl-version.txt" ||
    ! /usr/bin/grep -Fq '[+] System Integrity Protection is enabled' <<< "$doctor_output" ||
    ! /usr/bin/grep -Fq '[+] No configuration errors detected' <<< "$doctor_output" ||
    ! /usr/bin/grep -Fq '[+] Sync is disabled' <<< "$doctor_output" ||
    /usr/bin/grep -Fq '[?]' <<< "$doctor_output"; then
    print -ru2 -- 'santactl doctor reported an unexpected failure.'
    exit 1
  fi
  printf 'doctorExit=1\ndoctorDisposition=known-sync-disabled-exit\n' | /usr/bin/tee "${evidence_dir}/santactl-doctor-disposition.txt"
fi

echo "== endpoint security extension =="
/usr/bin/systemextensionsctl list com.apple.system_extension.endpoint_security 2>&1 | /usr/bin/tee "${evidence_dir}/system-extension.txt"
if ! /usr/bin/awk '
  {
    team = 1
    while ($team == "*") team++
    if ($(team + 1) == "com.northpolesec.santa.daemon") {
      rows++
      if ($team == "ZMCG7MLDV9" && $0 ~ /\[activated enabled\][[:space:]]*$/) active++
    }
  }
  END { exit !(rows == 1 && active == 1) }
' "${evidence_dir}/system-extension.txt"; then
  print -ru2 -- 'Expected exactly one Santa Endpoint Security extension row with Team ID ZMCG7MLDV9 and state [activated enabled].'
  exit 1
fi

echo "Endpoint checks passed. This proves local health, not Intune delivery, sync receipt, or rule behavior."

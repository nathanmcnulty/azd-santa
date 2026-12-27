#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."

scratch="$(mktemp -d)"
trap 'rm -rf -- "$scratch"' EXIT
sed -e 's|/usr/sbin/scutil|fixture_scutil|g' \
    -e 's|/usr/bin/sw_vers|fixture_sw_vers|g' \
    -e 's|/usr/bin/profiles|fixture_profiles|g' \
    -e 's|/usr/bin/sudo /usr/local/bin/santactl|fixture_santactl|g' \
    -e 's|/usr/local/bin/santactl|fixture_santactl|g' \
    -e 's|/usr/bin/systemextensionsctl|fixture_extension|g' \
    scripts/Test-SantaEndpoint.sh > "$scratch/endpoint.sh"

cat > "$scratch/mocks.zsh" <<'MOCKS'
fixture_scutil() { print -r -- 'Fixture Mac'; }
fixture_sw_vers() { print -r -- 'macOS fixture'; }
fixture_profiles() {
  if [[ "$*" == 'status -type enrollment' ]]; then
    print -r -- 'MDM enrollment: Yes'
  else
    print -r -- 'unrelated-profile-fixture-sentinel'
  fi
}
fixture_santactl() {
  case "$1" in
    version)
      printf '%-20s | %s (build %s, commit dbe97b0a)\n' santad "$daemon_release" "${fixture_build:-244}"
      printf '%-20s | %s (build %s, commit dbe97b0a)\n' santactl "$cli_release" "${fixture_build:-244}"
      ;;
    status) print -r -- 'Mode | Monitor' ;;
    doctor)
      print -r -- '[+] System Integrity Protection is enabled' '[+] No configuration errors detected' '[+] Sync is disabled'
      return "$fixture_doctor_exit"
      ;;
    *) return 1 ;;
  esac
}
fixture_extension() {
  print -r -- "$fixture_rows"
}
MOCKS

active='* * ZMCG7MLDV9 com.northpolesec.santa.daemon (2026.8/2026.8) Santa [activated enabled]'
inactive='ZMCG7MLDV9 com.northpolesec.santa.daemon (2026.8/2026.8) Santa [terminated waiting to uninstall on reboot]'
unrelated='* * OTHERTEAM1 com.example.agent (1.0/1.0) Other Agent [activated enabled]'

run_fixture() {
  local name="$1" daemon="$2" cli="$3" expected_result="$4"
  local result=passed exit_code=0
  fixture_rows="${5-$active}" fixture_doctor_exit="${6:-0}" \
  daemon_release="$daemon" cli_release="$cli" zsh -fc 'source "$1"; shift; source "$@"' fixture \
    "$scratch/mocks.zsh" "$scratch/endpoint.sh" 2026.8 "$scratch/$name" \
    > "$scratch/$name.stdout" 2> "$scratch/$name.stderr" || exit_code=$?
  if [[ $exit_code -ne 0 ]]; then result=failed; fi
  [[ "$result" == "$expected_result" ]]
  local evidence=("$scratch/$name/"*/)
  grep -Fxq "exitCode=$exit_code" "${evidence[0]}receipt.txt"
  grep -Fxq "result=$expected_result" "${evidence[0]}receipt.txt"
  grep -Fxq 'MDM enrollment: Yes' "${evidence[0]}enrollment.txt"
  [[ ! -e "${evidence[0]}profiles.txt" ]]
  if grep -Frq 'unrelated-profile-fixture-sentinel' "$scratch/$name" "$scratch/$name.stdout" "$scratch/$name.stderr"; then
    echo 'Unexpected unrelated profile data in health evidence.' >&2
    return 1
  fi
  (cd "${evidence[0]}" && shasum -a 256 -c SHA256SUMS)
}

run_fixture expected_release 2026.8 2026.8 passed
run_fixture similar_daemon_release 2026.80 2026.8 failed
run_fixture similar_cli_release 12026.8 2026.8 failed
run_fixture unrelated_active 2026.8 2026.8 failed "$inactive"$'\n'"$unrelated"
run_fixture wrong_team 2026.8 2026.8 failed "${active/ZMCG7MLDV9/OTHERTEAM1}"
run_fixture duplicate 2026.8 2026.8 failed "$active"$'\n'"$inactive"
run_fixture valid_with_other 2026.8 2026.8 passed "$active"$'\n'"$unrelated"
for scenario in unrelated_active wrong_team duplicate valid_with_other; do
  evidence=("$scratch/$scenario/"*/)
  [[ -s "${evidence[0]}system-extension.txt" ]]
done
run_fixture known_doctor_exit 2026.8 2026.8 passed "$active" 1
grep -Fxq 'doctorExit=1' "$scratch/known_doctor_exit/"*/santactl-doctor-disposition.txt
grep -Fxq 'doctorDisposition=known-sync-disabled-exit' "$scratch/known_doctor_exit/"*/santactl-doctor-disposition.txt
fixture_build=245 run_fixture doctor_wrong_build 2026.8 2026.8 failed "$active" 1
run_fixture doctor_failure 2026.8 2026.8 failed "$active" 42

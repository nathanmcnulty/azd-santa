#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."

folder="$(mktemp -d)"
trap 'rm -rf -- "$folder"' EXIT
sed -e 's|/usr/sbin/scutil|fixture_scutil|g' \
    -e 's|/usr/bin/profiles|fixture_profiles|g' \
    -e 's|/usr/local/bin/santactl|fixture_santactl|g' \
    -e 's|/usr/bin/systemextensionsctl|fixture_extension|g' \
    scripts/live-response/Get-SantaHealth.sh > "$folder/health.sh"

fixture_scutil() { printf '%s\n' 'Fixture Mac'; }
fixture_profiles() { printf '%s\n' 'MDM enrollment: Yes'; }
fixture_santactl() {
  case "$1" in
    version)
      printf '%s\n' "santad | 2026.8 (build ${fixture_build:-244, commit dbe97b0a})"
      printf '%s\n' "santactl | 2026.8 (build ${fixture_build:-244, commit dbe97b0a})"
      ;;
    status) printf '%s\n' 'Mode | Monitor' ;;
    doctor)
      printf '%s\n' '=> Validating processes...[+] No issues detected'
      printf '%s\n' '[+] System Integrity Protection is enabled[+] No configuration errors detected'
      # An early grep -q match must not close a printf pipeline under pipefail.
      awk 'BEGIN {for (i=0; i<20000; i++) print "fixture output padding"}'
      case "$fixture_sync" in
        disabled) printf '%s\n' '[+] Sync is disabled' ;;
        disabled_nonzero) printf '%s\n' '[+] Sync is disabled'; return 1 ;;
        disabled_bad_exit) printf '%s\n' '[+] Sync is disabled'; return 42 ;;
        disabled_warning) printf '%s\n' '[+] Sync is disabled' '[?] Unable to determine prerequisite'; return 1 ;;
        disabled_with_error|disabled_with_error_nonzero)
          printf '%s\n' '[+] Sync is disabled' '=> Checking another prerequisite...[-] Unexpected doctor failure'
          if [[ "$fixture_sync" == disabled_with_error_nonzero ]]; then return 1; fi
          ;;
        timeout) printf '%s\n' '[-] Failed to retrieve preflight data: Request timed out'; return 1 ;;
        unknown) printf '%s\n' '[-] Unexpected doctor failure'; return 1 ;;
      esac
      ;;
  esac
}
fixture_extension() {
  local active='* * ZMCG7MLDV9 com.northpolesec.santa.daemon (2026.8/2026.8) Santa [activated enabled]'
  case "$fixture_extension_state" in
    active) printf '%s\n' "$active" ;;
    helper) printf '%s\n' "${active/daemon/daemon.helper}" ;;
    prefixed_team) printf '%s\n' "${active/ZMCG7MLDV9/XZMCG7MLDV9}" ;;
    display_team) printf '%s\n' '* * OTHERTEAM1 com.northpolesec.santa.daemon (2026.8/2026.8) Santa ZMCG7MLDV9 [activated enabled]' ;;
    duplicate) printf '%s\n' "$active" "$active" ;;
    inactive) printf '%s\n' "$active [terminated]" ;;
    absent) return 0 ;;
    *) return 1 ;;
  esac
}
export -f fixture_scutil fixture_profiles fixture_santactl fixture_extension

run_health() {
  local status=0
  fixture_sync="$1" fixture_extension_state="$2" \
    /bin/bash "$folder/health.sh" > "$folder/stdout" 2> "$folder/stderr" || status=$?
  [[ "$status" -eq "$3" ]]
}

assert_stdout_absent() {
  local grep_status=0
  grep -Fxq -- "$1" "$folder/stdout" || grep_status=$?
  if [[ "$grep_status" -ne 1 ]]; then
    printf 'Expected stdout to omit %s (grep exit %s)\n' "$1" "$grep_status" >&2
    return 1
  fi
}

run_health connected active 0
grep -Fxq 'endpointSecurity=active' "$folder/stdout"
grep -Fxq 'result=passed' "$folder/stdout"

for state in helper prefixed_team display_team duplicate inactive; do
  run_health connected "$state" 1
  grep -Fxq 'result=failed' "$folder/stderr"
  assert_stdout_absent 'endpointSecurity=active'
  assert_stdout_absent 'result=passed'
done

run_health disabled active 0
grep -Fxq 'result=passed' "$folder/stdout"

run_health disabled_nonzero active 0
grep -Fxq 'doctorDisposition=known-sync-disabled-exit' "$folder/stdout"
grep -Fxq 'result=passed' "$folder/stdout"

fixture_build='245, commit dbe97b0a' run_health disabled_nonzero active 1
grep -Fxq 'reason=santactl doctor reported an unexpected failure.' "$folder/stderr"
assert_stdout_absent 'result=passed'

for scenario in disabled_bad_exit disabled_warning; do
  run_health "$scenario" active 1
  assert_stdout_absent 'result=passed'
done

for scenario in disabled_with_error disabled_with_error_nonzero; do
  run_health "$scenario" active 1
  grep -Fxq 'endpointSecurity=active' "$folder/stdout"
  grep -Fxq 'reason=santactl doctor reported an unexpected failure.' "$folder/stderr"
  assert_stdout_absent 'result=passed'
done

run_health timeout active 1
grep -Fxq 'endpointSecurity=active' "$folder/stdout"
grep -Fxq 'syncPreflight=timed-out' "$folder/stdout"
grep -Fxq 'result=failed' "$folder/stderr"
assert_stdout_absent 'result=passed'

run_health timeout absent 1
assert_stdout_absent 'endpointSecurity=active'
grep -Fxq 'syncPreflight=timed-out' "$folder/stdout"
grep -Fxq 'reason=Santa Endpoint Security extension was absent.' "$folder/stderr"

run_health unknown active 1
grep -Fxq 'endpointSecurity=active' "$folder/stdout"
assert_stdout_absent 'syncPreflight=timed-out'
grep -Fxq 'reason=santactl doctor reported an unexpected failure.' "$folder/stderr"

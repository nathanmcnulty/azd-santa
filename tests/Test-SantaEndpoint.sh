#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."

folder="$(mktemp -d)"
trap 'rm -rf -- "$folder"' EXIT
sed -e 's|/usr/sbin/scutil|fixture_scutil|g' \
    -e 's|/usr/bin/sw_vers|fixture_sw_vers|g' \
    -e 's|/usr/bin/profiles|fixture_profiles|g' \
    -e 's|/usr/bin/sudo /usr/local/bin/santactl|fixture_santactl|g' \
    -e 's|/usr/local/bin/santactl|fixture_santactl|g' \
    -e 's|/usr/bin/systemextensionsctl|fixture_extension|g' \
    scripts/Test-SantaEndpoint.sh > "$folder/endpoint.sh"

cat > "$folder/mocks.zsh" <<'EOF'
fixture_scutil() { print -r -- 'Fixture Mac'; }
fixture_sw_vers() { print -r -- 'macOS fixture'; }
fixture_profiles() { print -r -- 'MDM enrollment: Yes'; }
fixture_santactl() {
  case "$1" in
    version)
      printf '%-20s | %s (build 244, commit fixture)\n' santad 2026.8
      printf '%-20s | %s (build 244, commit fixture)\n' santactl 2026.8
      ;;
    status) print -r -- 'Mode | Monitor' ;;
    doctor) print -r -- '[+] No configuration errors detected' ;;
    *) return 1 ;;
  esac
}
fixture_extension() { print -r -- "$fixture_rows"; }
EOF

run_endpoint() {
  local name="$1" rows="$2" expected_exit="$3" expected_result="$4"
  local actual_exit=0
  fixture_rows="$rows" zsh -fc 'source "$1"; shift; source "$@"' fixture \
    "$folder/mocks.zsh" "$folder/endpoint.sh" 2026.8 "$folder/$name" \
    > "$folder/$name.stdout" 2> "$folder/$name.stderr" || actual_exit=$?
  if [[ "$actual_exit" -ne "$expected_exit" ]]; then
    printf '%s: expected exit %s, got %s\n' "$name" "$expected_exit" "$actual_exit" >&2
    cat "$folder/$name.stderr" >&2
    return 1
  fi
  local evidence_dir=("$folder/$name/"*/)
  [[ -f "${evidence_dir[0]}system-extension.txt" ]]
  grep -Fxq "result=$expected_result" "${evidence_dir[0]}receipt.txt"
  grep -Fxq "exitCode=$expected_exit" "${evidence_dir[0]}receipt.txt"
  (cd "${evidence_dir[0]}" && shasum -a 256 -c SHA256SUMS)
}

active='* * ZMCG7MLDV9 com.northpolesec.santa.daemon (2026.8/2026.8) Santa [activated enabled]'
inactive='ZMCG7MLDV9 com.northpolesec.santa.daemon (2026.8/2026.8) Santa [terminated waiting to uninstall on reboot]'
unrelated='* * OTHERTEAM1 com.example.agent (1.0/1.0) Other Agent [activated enabled]'
wrong_team="${active/ZMCG7MLDV9/OTHERTEAM1}"

run_endpoint unrelated_active "$inactive"$'\n'"$unrelated" 1 failed
run_endpoint wrong_team "$wrong_team" 1 failed
run_endpoint duplicate "$active"$'\n'"$inactive" 1 failed
run_endpoint valid "$active"$'\n'"$unrelated" 0 passed

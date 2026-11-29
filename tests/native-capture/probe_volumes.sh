# Volume ownership helpers for the disposable mount probe. The caller supplies
# docker, project, owner, and attempted_volumes.
volume_owner_label=io.azd-santa.mount-probe-owner

verify_probe_volume() {
  local name=$1 identity format
  format='{{.Name}} {{.Driver}} {{.Scope}} {{index .Labels "com.docker.compose.project"}} {{index .Labels "io.azd-santa.mount-probe-owner"}}'
  if ! identity=$(timeout 10s "${docker[@]}" volume inspect --format "$format" "$name" 2>/dev/null); then
    echo 'Mount probe volume ownership unknown: Docker inspection failed' >&2
    return 1
  fi
  if [[ "$identity" != "$name local local $project $owner" ]]; then
    echo 'Mount probe volume ownership mismatch' >&2
    return 1
  fi
}

create_probe_volume() {
  local name=$1
  # Docker can commit the create after the client loses its reply.
  attempted_volumes+=("$name")
  if ! timeout 15s "${docker[@]}" volume create --driver local \
      --label "com.docker.compose.project=$project" \
      --label "$volume_owner_label=$owner" "$name" >/dev/null; then
    echo 'Mount probe volume create did not confirm success' >&2
    return 1
  fi
  verify_probe_volume "$name"
}

remove_probe_volumes() {
  local name result=0
  for name in "${attempted_volumes[@]}"; do
    if ! verify_probe_volume "$name"; then
      result=1
      continue
    fi
    timeout 10s "${docker[@]}" volume rm "$name" >/dev/null || result=1
  done
  return "$result"
}

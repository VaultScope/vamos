#!/bin/sh
# Moves apps and game servers from VaultScope to this server. They run here in the same containers,
# with the same settings and data. Everything is in @FOLDER@.
set -eu

# As one function: a download that breaks off runs nothing, and nothing reads the rest of this as its input.
main() {
B='@BASE@'
D='@FOLDER@'
stop() { echo "vaultscope: $*" >&2; exit 1; }
[ "$(uname -s)" = Linux ] || stop "This works on Linux only."
[ "$(id -u)" = 0 ] || stop "Run this as root, for example with sudo."
for tool in curl tar gzip; do command -v $tool >/dev/null || stop "Install $tool first."; done
[ ! -e "$D" ] || stop "$D exists already. Move or delete it first."
free=$(df -Pk /opt 2>/dev/null | awk 'NR==2 { print int($4 / 1024) }')
[ "${free:-0}" -ge @NEED@ ] || stop "This needs @NEED@ MB of free space in /opt, there are ${free:-0} MB."
curl -fsS -m 30 -o /dev/null -d "$(hostname 2>/dev/null || cat /etc/hostname)" "$B/start" || stop "This command no longer works. Get a new one from your dashboard."

umask 077
T=$(mktemp -d)
L="$T/log"
: > "$L"
beat=
over=
end() {
  how=$?
  trap - EXIT
  [ -z "$beat" ] || kill "$beat" 2>/dev/null || true
  if [ -z "$over" ]; then
    [ $how != 0 ] || how=1
    echo "vaultscope: That did not work:" >&2
    tail -n 30 "$L" >&2
    [ ! -f "$D/compose.yml" ] || docker compose -f "$D/compose.yml" down >/dev/null 2>&1 || true
    # Nothing but what this run put there: the folder did not exist before.
    rm -rf "$D"
    tail -n 30 "$L" | tail -c 3000 | curl -fsS -m 30 --retry 3 -o /dev/null --data-binary @- "$B/failed" 2>/dev/null || true
    echo "vaultscope: Nothing was left on this server. Your apps start again at VaultScope." >&2
  fi
  rm -rf "$T"
  exit $how
}
trap end EXIT
trap 'echo "Stopped on the server." > "$L"; exit 130' INT TERM HUP
step() { curl -fsS -m 30 --retry 5 -o /dev/null -d "$*" "$B/step" 2>"$L" || { echo "The move was cancelled, or VaultScope can't be reached." > "$L"; exit 1; }; }
( while sleep 60; do curl -fsS -m 30 -o /dev/null -d still "$B/step" 2>/dev/null || true; done ) &
beat=$!

if ! command -v docker >/dev/null; then
  echo "Installing Docker..."
  step prepare
  { curl -fsSL https://get.docker.com -o "$T/docker.sh" && sh "$T/docker.sh"; } > "$L" 2>&1 || exit 1
fi
docker info > "$L" 2>&1 || exit 1
docker compose version > "$L" 2>&1 || { echo "Docker Compose is missing. Install the package docker-compose-plugin." > "$L"; exit 1; }

echo "Loading the containers..."
step images
mkdir -p "$D"
curl -fsS -m 60 --retry 3 -o "$D/compose.yml" "$B/compose" 2>"$L" || exit 1
docker compose -f "$D/compose.yml" pull -q > "$L" 2>&1 || exit 1

for app in @APPS@; do
  id=${app%%:*}
  name=${app#*:}
  try=0
  while :; do
    echo "$name: copying the data..."
    step "copy $id"
    lost=0
    while :; do
      code=$(curl -sS -m 90 -o "$T/answer" -w '%{http_code}' "$B/data/$id" 2>"$L") || code=000
      case $code in
        200) break ;;
        202) lost=0 ;;
        000|429|5??) lost=$((lost + 1)); [ $lost -lt 60 ] || { echo "VaultScope can't be reached." > "$L"; exit 1; } ;;
        *) cat "$T/answer" > "$L"; exit 1 ;;
      esac
      sleep 5
    done
    step "load $id"
    # The address works once, so a second try needs a new one.
    curl -fsS --connect-timeout 30 -o "$T/data.tar.gz" "$(cat "$T/answer")" 2>"$L" && break
    try=$((try + 1))
    [ $try -lt 3 ] || exit 1
  done
  step "unpack $id"
  mkdir -p "$D/$name"
  tar -xzf "$T/data.tar.gz" -C "$D/$name" 2>"$L" || exit 1
  rm -f "$T/data.tar.gz"
  chown -R 988:988 "$D/$name"
done

echo "Starting..."
step start
docker compose -f "$D/compose.yml" up -d > "$L" 2>&1 || exit 1
# One that ends right away would be started again and again.
sleep 20
for app in @APPS@; do
  name=${app#*:}
  how=$(docker inspect -f '{{.State.Status}} {{.RestartCount}}' "$name" 2>&1) || true
  if [ "$how" != "running 0" ]; then
    { echo "$name doesn't keep running:"; docker logs --tail 12 "$name"; } > "$T/raw" 2>&1 || true
    # Without the colours of a terminal.
    sed "s/$(printf '\033')\[[0-9;]*m//g" "$T/raw" | tr -d '\r' > "$L"
    exit 1
  fi
done
curl -fsS -m 30 --retry 5 -o /dev/null -d ok "$B/done" 2>"$L" || exit 1
over=1
echo
echo "Done. Your apps run on this server now, in $D:"
docker compose -f "$D/compose.yml" ps
}
main

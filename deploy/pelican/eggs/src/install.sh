#!/bin/bash
# VaultScope Apps: installs or updates one app. Data in /home/container/data and the
# static site in /home/container/public are never removed, so this also runs for updates.
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
apt-get update -y >/dev/null
apt-get install -y --no-install-recommends curl ca-certificates git tar unzip jq busybox-static >/dev/null

SERVER=/mnt/server
mkdir -p "$SERVER/data" "$SERVER/public"
# Keep the output of the last install next to the app, for support (holds no secrets).
exec > >(tee "$SERVER/.vs-install.log") 2>&1
trap 'echo "==> Install failed at line $LINENO (exit $?)"' ERR
cd "$SERVER"
cp /bin/busybox "$SERVER/busybox" && chmod +x "$SERVER/busybox"

case "$(uname -m)" in x86_64) ARCH=amd64 ;; aarch64|arm64) ARCH=arm64 ;; *) echo "Unsupported CPU"; exit 1 ;; esac
SLUG="${OCD_APP_SLUG:-docker-container}"
VER="${APP_VERSION:-}"
VER="${VER#v}"
case "$VER" in *[!0-9A-Za-z._-]*) echo "APP_VERSION has invalid characters"; exit 1 ;; esac

gh_latest() { curl -fsSL --retry 3 "https://api.github.com/repos/$1/releases/latest" | jq -r .tag_name | sed 's/^v//'; }
fetch() { curl -fsSL --retry 3 --retry-delay 2 -o "$2" "$1"; }
sha_check() { # file, url of a sha256 file whose first field is the hash
  fetch "$2" "$TMP/sum"
  echo "$(cut -d' ' -f1 "$TMP/sum")  $1" | sha256sum -c - >/dev/null || { echo "Checksum mismatch for $1"; exit 1; }
}
# Downloads go to the server disk: the install container's /tmp is a small tmpfs (about 100 MB)
# and some apps are larger than that.
rm -rf "$SERVER"/.vs-tmp.*
TMP=$(mktemp -d -p "$SERVER" .vs-tmp.XXXXXX)
trap 'rm -rf "$TMP"' EXIT

case "$SLUG" in
  forgejo)
    [ -n "$VER" ] || VER=$(curl -fsSL --retry 3 https://codeberg.org/api/v1/repos/forgejo/forgejo/releases/latest | jq -r .tag_name | sed 's/^v//')
    U="https://codeberg.org/forgejo/forgejo/releases/download/v${VER}/forgejo-${VER}-linux-${ARCH}"
    fetch "$U" "$TMP/forgejo"; sha_check "$TMP/forgejo" "$U.sha256"
    install -m 755 "$TMP/forgejo" "$SERVER/forgejo" ;;
  gitea)
    [ -n "$VER" ] || VER=$(gh_latest go-gitea/gitea)
    U="https://dl.gitea.com/gitea/${VER}/gitea-${VER}-linux-${ARCH}"
    fetch "$U" "$TMP/gitea"; sha_check "$TMP/gitea" "$U.sha256"
    install -m 755 "$TMP/gitea" "$SERVER/gitea" ;;
  pocketbase)
    [ -n "$VER" ] || VER=$(gh_latest pocketbase/pocketbase)
    fetch "https://github.com/pocketbase/pocketbase/releases/download/v${VER}/pocketbase_${VER}_linux_${ARCH}.zip" "$TMP/pb.zip"
    unzip -o -q "$TMP/pb.zip" pocketbase -d "$TMP" && install -m 755 "$TMP/pocketbase" "$SERVER/pocketbase" ;;
  filebrowser)
    [ -n "$VER" ] || VER=$(gh_latest filebrowser/filebrowser)
    fetch "https://github.com/filebrowser/filebrowser/releases/download/v${VER}/linux-${ARCH}-filebrowser.tar.gz" "$TMP/fb.tgz"
    tar -xzf "$TMP/fb.tgz" -C "$TMP" filebrowser && install -m 755 "$TMP/filebrowser" "$SERVER/filebrowser" ;;
  ntfy)
    [ -n "$VER" ] || VER=$(gh_latest binwiederhier/ntfy)
    fetch "https://github.com/binwiederhier/ntfy/releases/download/v${VER}/ntfy_${VER}_linux_${ARCH}.tar.gz" "$TMP/ntfy.tgz"
    tar -xzf "$TMP/ntfy.tgz" -C "$TMP" && install -m 755 "$TMP/ntfy_${VER}_linux_${ARCH}/ntfy" "$SERVER/ntfy" ;;
  caddy)
    [ -n "$VER" ] || VER=$(gh_latest caddyserver/caddy)
    fetch "https://github.com/caddyserver/caddy/releases/download/v${VER}/caddy_${VER}_linux_${ARCH}.tar.gz" "$TMP/caddy.tgz"
    tar -xzf "$TMP/caddy.tgz" -C "$TMP" caddy && install -m 755 "$TMP/caddy" "$SERVER/caddy" ;;
  uptime-kuma)
    [ -n "$VER" ] || VER=$(gh_latest louislam/uptime-kuma)
    git clone -q --depth 1 --branch "$VER" https://github.com/louislam/uptime-kuma.git "$TMP/uk"
    rm -rf "$SERVER/node_modules" "$SERVER/server" "$SERVER/src" "$SERVER/dist" "$SERVER/db"
    (cd "$TMP/uk" && rm -rf .git && npm ci --omit=dev --no-audit --no-fund >/dev/null && npm run download-dist >/dev/null)
    cp -a "$TMP/uk/." "$SERVER/" ;;
  docker-container)
    VER="static" ;;
  *)
    echo "Unknown app '$SLUG'"; exit 1 ;;
esac
rm -rf "$TMP"
printf '%s\n' "$VER" > "$SERVER/.vs-app-version"

if [ ! -f "$SERVER/public/index.html" ]; then
  cat > "$SERVER/public/index.html" <<'HTML'
<!DOCTYPE html><html><head><meta charset="utf-8"><title>It works</title></head>
<body style="font-family:system-ui,sans-serif;background:#09090d;color:#f4f4f6;display:flex;align-items:center;justify-content:center;height:100vh;margin:0">
<div><h1>It works</h1><p>Upload your site to <code>public/</code> to replace this page.</p></div></body></html>
HTML
fi

cat > "$SERVER/entrypoint.sh" <<'SH'
#!/bin/sh
cd /home/container
PORT="${SERVER_PORT:-8080}"
SLUG="${OCD_APP_SLUG:-docker-container}"
VER="$(cat .vs-app-version 2>/dev/null || echo unknown)"
echo "==> ${SLUG} ${VER} on port ${PORT}"
echo "VaultScope OCD Ready"
case "$SLUG" in
  forgejo)     export FORGEJO_WORK_DIR=/home/container/data; exec ./forgejo web --port "$PORT" ;;
  gitea)       export GITEA_WORK_DIR=/home/container/data; exec ./gitea web --port "$PORT" ;;
  pocketbase)  exec ./pocketbase serve --http="0.0.0.0:${PORT}" --dir=/home/container/data ;;
  filebrowser) exec ./filebrowser -a 0.0.0.0 -p "$PORT" -r /home/container/data -d /home/container/data/filebrowser.db ;;
  ntfy)        exec ./ntfy serve --listen-http "0.0.0.0:${PORT}" --cache-file /home/container/data/cache.db ;;
  caddy)       exec ./caddy file-server --listen "0.0.0.0:${PORT}" --root /home/container/public ;;
  uptime-kuma) export DATA_DIR=/home/container/data/; exec node server/server.js --port="$PORT" ;;
  *)           exec ./busybox httpd -f -p "0.0.0.0:${PORT}" -h /home/container/public ;;
esac
SH
chmod +x "$SERVER/entrypoint.sh"
echo "==> Installed ${SLUG} ${VER}"

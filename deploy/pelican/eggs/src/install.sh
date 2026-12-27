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
  wordpress)
    [ -n "$VER" ] || VER=$(curl -fsSL --retry 3 https://api.wordpress.org/core/version-check/1.7/ | jq -r '.offers[0].current')
    case "$VER" in [0-9]*) ;; *) echo "Could not find the latest WordPress release"; exit 1 ;; esac
    # PHP runtime: FrankenPHP (PHP and Caddy in one static binary). Pinned, and checked against
    # the digest GitHub publishes for the release asset. Downloaded again only when the pin changes.
    FP_VER=1.14.1
    case "$ARCH" in amd64) FP_ASSET=frankenphp-linux-x86_64 ;; *) FP_ASSET=frankenphp-linux-aarch64 ;; esac
    if [ "$(cat "$SERVER/.vs-frankenphp-version" 2>/dev/null || true)" != "$FP_VER" ] || [ ! -x "$SERVER/frankenphp" ]; then
      FP_SHA=$(curl -fsSL --retry 3 "https://api.github.com/repos/php/frankenphp/releases/tags/v${FP_VER}" \
        | jq -r --arg n "$FP_ASSET" '.assets[] | select(.name == $n) | .digest' | sed 's/^sha256://')
      case "$FP_SHA" in [0-9a-f]*) ;; *) echo "No checksum published for $FP_ASSET"; exit 1 ;; esac
      fetch "https://github.com/php/frankenphp/releases/download/v${FP_VER}/${FP_ASSET}" "$TMP/frankenphp"
      echo "$FP_SHA  $TMP/frankenphp" | sha256sum -c - >/dev/null || { echo "Checksum mismatch for $FP_ASSET"; exit 1; }
      install -m 755 "$TMP/frankenphp" "$SERVER/frankenphp"
      printf '%s\n' "$FP_VER" > "$SERVER/.vs-frankenphp-version"
    fi
    # WordPress core (wordpress.org publishes SHA-1 sums). wp-content/ and wp-config.php are
    # never replaced, so this also updates an existing site.
    U="https://wordpress.org/wordpress-${VER}.tar.gz"
    fetch "$U" "$TMP/wp.tgz"; fetch "$U.sha1" "$TMP/wp.sha1"
    echo "$(cut -d' ' -f1 "$TMP/wp.sha1")  $TMP/wp.tgz" | sha1sum -c - >/dev/null || { echo "Checksum mismatch for WordPress"; exit 1; }
    tar -xzf "$TMP/wp.tgz" -C "$TMP"
    mkdir -p "$SERVER/wordpress"
    [ ! -d "$SERVER/wordpress/wp-content" ] || rm -rf "$TMP/wordpress/wp-content"
    cp -a "$TMP/wordpress/." "$SERVER/wordpress/"
    # SQLite driver (the official WordPress "SQLite Database Integration" plugin), used when no
    # MySQL/MariaDB server is set. Kept outside the site so deleting plugins can't break the database.
    fetch "https://downloads.wordpress.org/plugin/sqlite-database-integration.zip" "$TMP/sqlite.zip"
    unzip -q -o "$TMP/sqlite.zip" -d "$TMP"
    rm -rf "$SERVER/wp-sqlite" && mv "$TMP/sqlite-database-integration" "$SERVER/wp-sqlite"
    # wp-config.php reads the database settings from the server's startup variables.
    if [ ! -f "$SERVER/wordpress/wp-config.php" ]; then
      cat > "$SERVER/wordpress/wp-config.php" <<'PHP'
<?php
// Written by VaultScope OCD. The database settings come from the server's startup variables:
// with WORDPRESS_DB_HOST empty the site uses SQLite (data/sqlite/), otherwise MySQL/MariaDB.
$vs_env = static function (string $key, string $default = ''): string {
    $value = getenv($key);
    return ($value === false || $value === '') ? $default : $value;
};
define('DB_NAME', $vs_env('WORDPRESS_DB_NAME', 'wordpress'));
define('DB_USER', $vs_env('WORDPRESS_DB_USER', 'wordpress'));
define('DB_PASSWORD', $vs_env('WORDPRESS_DB_PASSWORD'));
define('DB_HOST', $vs_env('WORDPRESS_DB_HOST', 'localhost'));
define('DB_CHARSET', 'utf8mb4');
define('DB_COLLATE', '');
define('DB_DIR', '/home/container/data/sqlite/');
define('DB_FILE', 'wordpress.sqlite');
$table_prefix = 'wp_';
require '/home/container/data/wp-salts.php';
// The VaultScope HTTPS ingress forwards plain HTTP and says so in X-Forwarded-Proto.
if (($_SERVER['HTTP_X_FORWARDED_PROTO'] ?? '') === 'https') {
    $_SERVER['HTTPS'] = 'on';
}
define('FS_METHOD', 'direct');
define('WP_DEBUG', false);
if (!defined('ABSPATH')) {
    define('ABSPATH', __DIR__ . '/');
}
require_once ABSPATH . 'wp-settings.php';
PHP
    fi
    mkdir -p "$SERVER/.vs-wordpress"
    cat > "$SERVER/.vs-wordpress/Caddyfile" <<'CADDY'
{
	admin off
	auto_https off
	persist_config off
	frankenphp {
		num_threads {$VS_PHP_THREADS}
	}
}

:{$SERVER_PORT} {
	root * /home/container/wordpress
	encode zstd br gzip
	request_body {
		max_size 64MB
	}
	@blocked {
		path /wp-config.php /wp-content/debug.log /wp-content/uploads/*.php /.user.ini
		path */.ht* */.git/*
	}
	respond @blocked 403
	php_server
}
CADDY
    cat > "$SERVER/.vs-wordpress/php.ini" <<'INI'
; VaultScope defaults. Put your own settings in data/php/*.ini, they are read after this file.
memory_limit = 256M
upload_max_filesize = 64M
post_max_size = 64M
max_execution_time = 120
max_input_vars = 3000
expose_php = Off
opcache.enable = 1
opcache.memory_consumption = 64
opcache.max_accelerated_files = 20000
opcache.validate_timestamps = 1
opcache.revalidate_freq = 2
INI
    cat > "$SERVER/.vs-wordpress/start.sh" <<'SH'
#!/bin/sh
# Starts WordPress on FrankenPHP. Run by entrypoint.sh.
set -eu
cd /home/container
WP=/home/container/wordpress
DATA=/home/container/data
mkdir -p "$DATA/sqlite" "$DATA/php"
# Secret keys and salts: made on first start, kept in data/.
if [ ! -s "$DATA/wp-salts.php" ]; then
  umask 077
  {
    echo '<?php'
    for k in AUTH_KEY SECURE_AUTH_KEY LOGGED_IN_KEY NONCE_KEY AUTH_SALT SECURE_AUTH_SALT LOGGED_IN_SALT NONCE_SALT; do
      printf "define('%s', '%s');\n" "$k" "$(head -c 48 /dev/urandom | base64 | tr -d '\n=+/')"
    done
  } > "$DATA/wp-salts.php.tmp"
  mv "$DATA/wp-salts.php.tmp" "$DATA/wp-salts.php"
  umask 022
fi
# Database: SQLite unless WORDPRESS_DB_HOST names a MySQL/MariaDB server. Only our own
# db.php drop-in is ever replaced or removed.
DROPIN="$WP/wp-content/db.php"
if [ -z "${WORDPRESS_DB_HOST:-}" ]; then
  if [ ! -f "$DROPIN" ] || grep -q 'VaultScope SQLite' "$DROPIN"; then
    sed -e '1a // VaultScope SQLite drop-in, rewritten on every start.' \
        -e 's#{SQLITE_IMPLEMENTATION_FOLDER_PATH}#/home/container/wp-sqlite#' \
        -e 's#{SQLITE_PLUGIN}#sqlite-database-integration/load.php#' /home/container/wp-sqlite/db.copy > "$DROPIN.tmp"
    mv "$DROPIN.tmp" "$DROPIN"
  fi
elif [ -f "$DROPIN" ] && grep -q 'VaultScope SQLite' "$DROPIN"; then
  rm -f "$DROPIN"
fi
# Show the version WordPress actually runs (it can update itself).
v=$(sed -n "s/^\$wp_version = '\([0-9A-Za-z._-]*\)';.*/\1/p" "$WP/wp-includes/version.php" 2>/dev/null || true)
[ -z "$v" ] || printf '%s\n' "$v" > /home/container/.vs-app-version
# After a core update (VaultScope's update button reinstalls the core), run the database upgrade
# WordPress would otherwise ask for in wp-admin, once the server is up.
if [ -n "$v" ] && [ "$(cat "$DATA/.vs-db-upgraded" 2>/dev/null || true)" != "$v" ]; then
  ( for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15; do
      sleep 2
      if curl -fsS -o /dev/null "http://127.0.0.1:${SERVER_PORT}/wp-admin/upgrade.php?step=1" 2>/dev/null; then
        printf '%s\n' "$v" > "$DATA/.vs-db-upgraded"; break
      fi
    done ) &
fi
# PHP workers: up to 4 per CPU, but no more than the memory allows (about 96 MB each).
cpus=1
quota=max period=100000
[ ! -r /sys/fs/cgroup/cpu.max ] || read -r quota period < /sys/fs/cgroup/cpu.max || true
[ "$quota" = max ] || cpus=$(( (quota + period - 1) / period ))
mem=$(cat /sys/fs/cgroup/memory.max 2>/dev/null || echo max)
[ "$mem" != max ] || mem=8589934592
mem_mb=$(( mem / 1048576 ))
threads=$(( cpus * 4 ))
by_mem=$(( (mem_mb - 192) / 96 ))
[ "$by_mem" -ge "$threads" ] || threads=$by_mem
[ "$threads" -ge 2 ] || threads=2
export VS_PHP_THREADS="$threads"
export PHP_INI_SCAN_DIR="/home/container/.vs-wordpress:$DATA/php"
echo "==> PHP workers: ${threads} (${cpus} CPU, ${mem_mb} MB)"
exec ./frankenphp run --config /home/container/.vs-wordpress/Caddyfile --adapter caddyfile
SH
    chmod +x "$SERVER/.vs-wordpress/start.sh" ;;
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
  wordpress)   export SERVER_PORT="$PORT"; exec sh ./.vs-wordpress/start.sh ;;
  *)          exec ./busybox httpd -f -p "0.0.0.0:${PORT}" -h /home/container/public ;;
esac
SH
chmod +x "$SERVER/entrypoint.sh"
echo "==> Installed ${SLUG} ${VER}"

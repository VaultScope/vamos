#!/bin/sh
# Backs up this server to an SFTP storage every night, encrypted with restic.
# Everything it sets up is in /etc/vaultscope-backup and two systemd units. Running it again is fine.
set -eu

# As one function: a download that breaks off runs nothing, and nothing reads the rest of this as its input.
main() {
fail() { echo "vaultscope-backup: $*" >&2; exit 1; }
[ "$(id -u)" = 0 ] || fail "Run this as root, for example with sudo."
command -v systemctl >/dev/null || fail "This needs a system with systemd."

echo "Installing restic..."
if command -v apt-get >/dev/null; then
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq && apt-get install -y -qq restic openssh-client curl >/dev/null
elif command -v dnf >/dev/null; then
  dnf install -y -q restic openssh-clients curl || { dnf install -y -q epel-release && dnf install -y -q restic openssh-clients curl; }
elif command -v zypper >/dev/null; then
  zypper -q -n install restic openssh-clients curl
elif command -v pacman >/dev/null; then
  pacman -S --noconfirm --needed restic openssh curl >/dev/null
fi
command -v restic >/dev/null || fail "restic could not be installed. Install it and run this again."

systemctl stop vaultscope-backup.service 2>/dev/null || true
umask 077
D=/etc/vaultscope-backup
mkdir -p "$D"
[ -f "$D/key" ] || ssh-keygen -q -t ed25519 -N '' -C '@COMMENT@' -f "$D/key"
printf '%s\n' '@PASSWORD@' > "$D/password"
[ -f "$D/exclude" ] || cat > "$D/exclude" <<'LIST'
/dev
/proc
/sys
/run
/tmp
/mnt
/media
/lost+found
/swapfile
/swap.img
/var/tmp
/var/cache
/var/lib/lxcfs
/var/lib/containerd
/var/lib/docker/overlay2
LIST

cat > "$D/restic" <<'RUN'
#!/bin/sh
# restic for this backup, for example: /etc/vaultscope-backup/restic snapshots
export HOME="${HOME:-/root}" RESTIC_CACHE_DIR=/var/cache/vaultscope-backup
D=/etc/vaultscope-backup
exec restic -r 'sftp:@USER@@@HOST@:@FOLDER@' --password-file "$D/password" \
  -o sftp.command="ssh -p @PORT@ -i $D/key -o IdentitiesOnly=yes -o BatchMode=yes -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile=$D/known_hosts -o ServerAliveInterval=60 @USER@@@HOST@ -s sftp" "$@"
RUN

cat > "$D/run" <<'RUN'
#!/bin/sh
D=/etc/vaultscope-backup
tell() { curl -fsS -m 30 --retry 3 -o /dev/null -X POST -d "$1" '@REPORT@' || true; }
# Leftovers of a backup that was cut off. Locks of one that is running stay.
"$D/restic" unlock
"$D/restic" backup / --exclude-caches --exclude-file "$D/exclude"
how=$?
# 3: some files could not be read. The backup is there all the same.
if [ $how != 0 ] && [ $how != 3 ]; then tell failed; exit $how; fi
# Cleaning up needs the backups for itself. Somebody may be looking at them right now.
for wait in 60 300 900 0; do
  "$D/restic" forget --keep-daily 7 --keep-weekly 4 --keep-monthly 3 --prune && break
  [ $wait = 0 ] || sleep $wait
done
# A backup that could not clean up is still a backup.
tell ok
RUN
chmod 700 "$D/restic" "$D/run"

echo "Connecting this server to your storage..."
curl -fsS -m 60 -X POST --data-binary "@$D/key.pub" '@SETUP@' >/dev/null || fail "This command no longer works. Get a new one from your dashboard."
"$D/restic" cat config >/dev/null 2>&1 || "$D/restic" init >/dev/null || fail "The storage could not be opened."

cat > /etc/systemd/system/vaultscope-backup.service <<'UNIT'
[Unit]
Description=Backup of this server to its SFTP storage
Wants=network-online.target
After=network-online.target

[Service]
Type=oneshot
ExecStart=/etc/vaultscope-backup/run
Nice=10
IOSchedulingClass=idle
UNIT
cat > /etc/systemd/system/vaultscope-backup.timer <<'UNIT'
[Unit]
Description=Nightly backup of this server

[Timer]
OnCalendar=*-*-* 02:00
RandomizedDelaySec=3h
Persistent=true

[Install]
WantedBy=timers.target
UNIT
systemctl daemon-reload
systemctl enable -q --now vaultscope-backup.timer
systemctl start --no-block vaultscope-backup.service
echo "Done. The first backup is running now, then one every night."
echo "Watch it with: journalctl -fu vaultscope-backup"
}
main </dev/null

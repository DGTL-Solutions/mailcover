#!/usr/bin/env bash
# mailcover auf einem frischen Debian 13 einrichten: rootless Docker, keine Logs auf Platte,
# automatische Sicherheitsupdates. Läuft als root, mehrfach ausführbar.
#
#   sudo ./deploy/install.sh <domain> [mx-hostname]
#
# Führt bewusst KEIN "mailcover init" aus: Der Owner-Key darf nie in einem Log landen.
set -euo pipefail

DOMAIN="${1:?Domain fehlt, z. B. mailcover.de}"
MXHOST="${2:-mx.$DOMAIN}"
SRC="$(cd "$(dirname "$0")/.." && pwd)"
SVC_USER=mailcover

[ "$(id -u)" -eq 0 ] || { echo "Bitte als root ausführen"; exit 1; }
export DEBIAN_FRONTEND=noninteractive

echo "==> Pakete"
apt-get update -q
apt-get install -y -q ca-certificates curl gnupg uidmap dbus-user-session slirp4netns \
  fuse-overlayfs iptables unattended-upgrades apt-listchanges

if ! command -v dockerd-rootless-setuptool.sh >/dev/null; then
  echo "==> Docker (offizielles Repo)"
  install -m 0755 -d /etc/apt/keyrings
  curl -fsSL https://download.docker.com/linux/debian/gpg -o /etc/apt/keyrings/docker.asc
  chmod a+r /etc/apt/keyrings/docker.asc
  . /etc/os-release
  echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/debian ${VERSION_CODENAME} stable" \
    > /etc/apt/sources.list.d/docker.list
  apt-get update -q
  apt-get install -y -q docker-ce docker-ce-cli containerd.io docker-compose-plugin docker-ce-rootless-extras
fi
# Kein Docker mit root-Rechten
systemctl disable --now docker.service docker.socket containerd.service 2>/dev/null || true

echo "==> System härten"
# Rootless darf Port 25 binden
echo "net.ipv4.ip_unprivileged_port_start=25" > /etc/sysctl.d/90-mailcover.conf
sysctl -q --system
# Journal nur im RAM: nichts landet auf der Platte
mkdir -p /etc/systemd/journald.conf.d
printf '[Journal]\nStorage=volatile\nRuntimeMaxUse=16M\n' > /etc/systemd/journald.conf.d/volatile.conf
systemctl restart systemd-journald
rm -rf /var/log/journal
# Keine Core Dumps
echo "* hard core 0" > /etc/security/limits.d/90-nocore.conf
printf 'kernel.core_pattern=|/bin/false\nfs.suid_dumpable=0\n' > /etc/sysctl.d/91-nocore.conf
sysctl -q --system
# Sicherheitsupdates automatisch, Neustart nachts falls nötig
cat > /etc/apt/apt.conf.d/52mailcover <<'CONF'
Unattended-Upgrade::Origins-Pattern { "origin=Debian,codename=${distro_codename}-security"; "origin=Docker"; };
Unattended-Upgrade::Automatic-Reboot "true";
Unattended-Upgrade::Automatic-Reboot-Time "04:30";
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
CONF
systemctl enable --now unattended-upgrades >/dev/null

echo "==> Dienstnutzer $SVC_USER"
id "$SVC_USER" >/dev/null 2>&1 || useradd -m -s /bin/bash "$SVC_USER"
UID_N="$(id -u "$SVC_USER")"
loginctl enable-linger "$SVC_USER"
systemctl start "user@${UID_N}.service"
as_user() { runuser -l "$SVC_USER" -c "export XDG_RUNTIME_DIR=/run/user/${UID_N} DOCKER_HOST=unix:///run/user/${UID_N}/docker.sock; $*"; }

echo "==> Rootless Docker"
as_user "dockerd-rootless-setuptool.sh install"
# slirp4netns statt builtin: echte Absender-IP sichtbar (wichtig für die Verbindungslimits)
as_user "mkdir -p ~/.config/systemd/user/docker.service.d && printf '[Service]\nEnvironment=DOCKERD_ROOTLESS_ROOTLESSKIT_PORT_DRIVER=slirp4netns\nEnvironment=DOCKERD_ROOTLESS_ROOTLESSKIT_NET=slirp4netns\n' > ~/.config/systemd/user/docker.service.d/override.conf"
as_user "systemctl --user daemon-reload && systemctl --user enable --now docker && systemctl --user restart docker"
# In .profile, nicht .bashrc: gilt auch für "sudo -iu mailcover <befehl>" (nicht interaktiv)
grep -q DOCKER_HOST "/home/$SVC_USER/.profile" 2>/dev/null || \
  echo "export DOCKER_HOST=unix:///run/user/${UID_N}/docker.sock" >> "/home/$SVC_USER/.profile"

echo "==> mailcover bauen"
DEST="/home/$SVC_USER/mailcover"
if [ "$SRC" != "$DEST" ]; then
  rm -rf "$DEST"
  cp -a "$SRC" "$DEST"
fi
cat > "$DEST/.env" <<ENV
MAILCOVER_DOMAIN=$DOMAIN
MAILCOVER_HOSTNAME=$MXHOST
ENV
chown -R "$SVC_USER:$SVC_USER" "$DEST"
as_user "cd ~/mailcover && docker compose build -q"

cat <<DONE

Fertig. Jetzt einmalig von Hand (der Owner-Key erscheint nur auf deinem Bildschirm):

  sudo -iu $SVC_USER
  cd ~/mailcover
  docker compose run --rm mailcover init     # Owner-Key in Bitwarden sichern!
  docker compose run --rm mailcover dns <ipv4> [ipv6]   # Einträge bei Hetzner/Cloudflare setzen
  docker compose up -d

Neuer Alias (Owner-Key einfügen, Enter):
  docker compose exec -T -e MAILCOVER_OWNER_KEY=- mailcover /mailcover new --to du@example.org
DONE

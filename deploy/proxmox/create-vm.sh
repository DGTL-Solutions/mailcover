#!/usr/bin/env bash
# mailcover-VM auf Proxmox VE anlegen. Läuft auf dem Proxmox-Host, aus dem Repo-Ordner heraus:
#
#   scp -r mailcover root@proxmox:/root/
#   ssh root@proxmox
#   cd /root/mailcover
#   IP=203.0.113.10/32 GW=203.0.113.1 SSH_KEY=~/.ssh/id_ed25519.pub MGMT_CIDR=10.8.0.0/24 \
#     DOMAIN=mailcover.de ./deploy/proxmox/create-vm.sh
#
# Ergebnis: Debian 13 (Cloud-Image), rootless Docker, mailcover gebaut, Proxmox-Firewall:
# rein nur 25 (alle) und 22 (nur MGMT_CIDR), raus nur 25, 53, 80/443, 123.
set -euo pipefail

: "${IP:?IP fehlt, z. B. 203.0.113.10/32 (öffentliche Zusatz-IP) oder dhcp}"
: "${SSH_KEY:?SSH_KEY fehlt, Pfad zum öffentlichen Schlüssel}"
: "${MGMT_CIDR:?MGMT_CIDR fehlt, Netz für SSH, z. B. dein WireGuard-Netz 10.8.0.0/24}"
: "${DOMAIN:?DOMAIN fehlt, z. B. mailcover.de}"
VMID="${VMID:-250}"
NAME="${NAME:-mailcover}"
MXHOST="${MXHOST:-mx.$DOMAIN}"
GW="${GW:-}"
BRIDGE="${BRIDGE:-vmbr0}"
STORAGE="${STORAGE:-local-lvm}"
SNIPPETS="${SNIPPETS:-local}"
CORES="${CORES:-1}"
MEMORY="${MEMORY:-1024}"
DISK="${DISK:-8G}"
NAMESERVER="${NAMESERVER:-9.9.9.9}"
MAC="${MAC:-}" # bei Hetzner-Zusatz-IPs die virtuelle MAC aus dem Robot eintragen
IMG_URL="${IMG_URL:-https://cloud.debian.org/images/cloud/trixie/latest/debian-13-genericcloud-amd64.qcow2}"

REPO="$(cd "$(dirname "$0")/../.." && pwd)"
command -v qm >/dev/null || { echo "Kein Proxmox-Host (qm fehlt)"; exit 1; }
qm status "$VMID" >/dev/null 2>&1 && { echo "VM $VMID existiert schon"; exit 1; }
[ -f "$SSH_KEY" ] || { echo "SSH_KEY $SSH_KEY nicht gefunden"; exit 1; }

SNIPDIR="$(pvesm path "$SNIPPETS:snippets/x" 2>/dev/null | xargs -r dirname || true)"
if [ -z "$SNIPDIR" ] || ! pvesm status --content snippets | awk 'NR>1{print $1}' | grep -qx "$SNIPPETS"; then
  echo "Storage '$SNIPPETS' erlaubt keine Snippets. Einmalig freischalten:"
  echo "  pvesm set $SNIPPETS --content \$(pvesm config $SNIPPETS | awk '/content/{print \$2}'),snippets"
  exit 1
fi
mkdir -p "$SNIPDIR"

echo "==> Cloud-Image"
IMG="/var/lib/vz/template/cache/$(basename "$IMG_URL")"
mkdir -p "$(dirname "$IMG")"
[ -f "$IMG" ] || curl -fL --progress-bar -o "$IMG" "$IMG_URL"

echo "==> Cloud-Init (Code reist im Snippet mit, kein Git-Zugriff nötig)"
TARB64="$(tar -C "$REPO" --exclude=.git --exclude=.env --exclude=data -czf - . | base64 -w0)"
PUBKEY="$(cat "$SSH_KEY")"
IPV4_PLAIN="${IP%%/*}"
[ "$IP" = dhcp ] && IPV4_PLAIN=""
cat > "$SNIPDIR/mailcover-$VMID.yaml" <<YAML
#cloud-config
hostname: $NAME
fqdn: $MXHOST
users:
  - name: admin
    groups: [sudo]
    shell: /bin/bash
    sudo: "ALL=(ALL) NOPASSWD:ALL"
    lock_passwd: true
    ssh_authorized_keys: ["$PUBKEY"]
ssh_pwauth: false
disable_root: true
package_update: true
write_files:
  - path: /opt/mailcover.tgz
    encoding: b64
    permissions: "0600"
    content: $TARB64
  - path: /etc/ssh/sshd_config.d/90-mailcover.conf
    content: |
      PasswordAuthentication no
      KbdInteractiveAuthentication no
      PermitRootLogin no
      KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,curve25519-sha256
runcmd:
  - [mkdir, -p, /opt/mailcover]
  - [tar, -xzf, /opt/mailcover.tgz, -C, /opt/mailcover]
  - [rm, -f, /opt/mailcover.tgz]
  - [bash, /opt/mailcover/deploy/install.sh, "$DOMAIN", "$MXHOST"]
  - [systemctl, restart, ssh]
YAML

echo "==> VM $VMID"
NET="virtio,bridge=$BRIDGE,firewall=1"
[ -n "$MAC" ] && NET="virtio=$MAC,bridge=$BRIDGE,firewall=1"
qm create "$VMID" --name "$NAME" --ostype l26 --cpu host --cores "$CORES" --memory "$MEMORY" \
  --balloon 0 --net0 "$NET" --scsihw virtio-scsi-single --agent 0 \
  --serial0 socket --vga serial0 --onboot 1
qm set "$VMID" --scsi0 "$STORAGE:0,import-from=$IMG,discard=on,ssd=1,backup=0,replicate=0" >/dev/null
qm resize "$VMID" scsi0 "$DISK" >/dev/null
qm set "$VMID" --ide2 "$STORAGE:cloudinit" --boot order=scsi0 >/dev/null
if [ "$IP" = dhcp ]; then
  qm set "$VMID" --ipconfig0 ip=dhcp >/dev/null
else
  qm set "$VMID" --ipconfig0 "ip=$IP${GW:+,gw=$GW}" >/dev/null
fi
qm set "$VMID" --nameserver "$NAMESERVER" --cicustom "user=$SNIPPETS:snippets/mailcover-$VMID.yaml" >/dev/null
# Kein Memory-Sharing mit anderen VMs (PVE ≥ 8.1)
qm set "$VMID" --allow-ksm 0 >/dev/null 2>&1 || true

echo "==> Firewall"
cat > "/etc/pve/firewall/$VMID.fw" <<FW
[OPTIONS]
enable: 1
policy_in: DROP
policy_out: DROP
ndp: 1
dhcp: 1

[RULES]
IN ACCEPT -p tcp -dport 25 -log nolog
IN ACCEPT -source $MGMT_CIDR -p tcp -dport 22 -log nolog
IN ACCEPT -p icmp -log nolog
OUT ACCEPT -p tcp -dport 25 -log nolog
OUT ACCEPT -p udp -dport 53 -log nolog
OUT ACCEPT -p tcp -dport 53 -log nolog
OUT ACCEPT -p tcp -dport 443 -log nolog
OUT ACCEPT -p tcp -dport 80 -log nolog
OUT ACCEPT -p udp -dport 123 -log nolog
OUT ACCEPT -p icmp -log nolog
FW

qm start "$VMID"
cat <<DONE

VM $VMID startet. Cloud-Init braucht ein paar Minuten (Pakete, Docker, Build).
Fortschritt:  qm terminal $VMID     (beenden mit Strg+O)

Danach:
  ssh admin@${IPV4_PLAIN:-<ip>}
  sudo -iu mailcover
  cd ~/mailcover && docker compose run --rm mailcover init

Wichtig:
  - Die VM-Firewall greift nur, wenn die Firewall auf Datacenter-Ebene an ist.
  - Kein Snapshot, kein Suspend auf Platte, kein Backup. Die Platte ist von Backup-Jobs ausgenommen (backup=0).
  - PTR der IP auf $MXHOST setzen (Hetzner Robot / Provider).
DONE

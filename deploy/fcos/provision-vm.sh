#!/usr/bin/env bash
# Legt die mailcover-VM auf Proxmox an. Läuft auf dem Proxmox-Host als root.
#
#   provision-vm.sh <vmid> <mac> <mailcover.ign> <fcos.qcow2> [storage] [bridge]
#
# Das Abbild ist die Proxmox-Variante von Fedora CoreOS (stable):
# https://fedoraproject.org/coreos/download?stream=stable  ("Proxmox VE", qcow2.xz, entpacken).
# Keine Replikation. Backup nur der Systemplatte (scsi0), die Pull-Platte (scsi1) nie.
set -Eeuo pipefail
halt() { echo "ABBRUCH: $*" >&2; exit 1; }
[ $# -ge 4 ] || halt "Aufruf: provision-vm.sh <vmid> <mac> <mailcover.ign> <fcos.qcow2> [storage] [bridge]"
VMID=$1 MAC=$2 IGN=$3 QCOW=$4 STORE=${5:-local-zfs} BR=${6:-vmbr0}
SNIP=/var/lib/vz/snippets/mailcover$VMID.ign

qm status "$VMID" >/dev/null 2>&1 && halt "VMID $VMID existiert bereits"
[ -e "$SNIP" ] && halt "$SNIP existiert bereits"
grep -rqi "$MAC" /etc/pve/qemu-server/ && halt "MAC $MAC ist schon vergeben"
python3 -c 'import json,sys; json.load(open(sys.argv[1]))' "$IGN" || halt "Ignition ist kein gültiges JSON"
[ -f "$QCOW" ] || halt "Abbild $QCOW fehlt"

install -m 0640 "$IGN" "$SNIP"
# RAM: mailcover 512 MiB, zwei Wallets je 768 MiB, Tor 256 MiB, Unbound, System
qm create "$VMID" --name mailcover --ostype l26 --cores 2 --cpu host --memory 3072 --balloon 0 \
  --scsihw virtio-scsi-single --net0 "virtio=$MAC,bridge=$BR,firewall=0" \
  --serial0 socket --vga std --onboot 1 --agent 0 \
  --description "mailcover (Zero-Knowledge-Mailaliasse), Fedora CoreOS. Ignition: local:snippets/mailcover$VMID.ign (nur Erstboot). Backup verschlüsselt, kurz aufbewahrt."
qm set "$VMID" --scsi0 "$STORE:0,import-from=$QCOW,discard=on,ssd=1,iothread=1,replicate=0"
qm disk resize "$VMID" scsi0 16G
# Pull-Postfächer auf eigener Platte ohne Backup: Chiffretext soll nach 72 h weg sein, nicht 7 Tage im Backup liegen
qm set "$VMID" --scsi1 "$STORE:20,discard=on,ssd=1,iothread=1,replicate=0,backup=0"
qm set "$VMID" --ide2 "$STORE:cloudinit" --boot order=scsi0 --cicustom "vendor=local:snippets/mailcover$VMID.ign" --ciupgrade 0
qm set "$VMID" --allow-ksm 0 >/dev/null 2>&1 || true
qm start "$VMID"
echo "VM $VMID gestartet."

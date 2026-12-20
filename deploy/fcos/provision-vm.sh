#!/usr/bin/env bash
# Creates the mailcover VM on Proxmox. Runs on the Proxmox host as root.
#
#   provision-vm.sh <vmid> <mac> <mailcover.ign> <fcos.qcow2> [storage] [bridge]
#
# The image is the Proxmox variant of Fedora CoreOS (stable):
# https://fedoraproject.org/coreos/download?stream=stable  ("Proxmox VE", qcow2.xz, decompress).
# No replication. Backup only of the system disk (scsi0), never the pull disk (scsi1).
set -Eeuo pipefail
halt() { echo "ABORT: $*" >&2; exit 1; }
[ $# -ge 4 ] || halt "usage: provision-vm.sh <vmid> <mac> <mailcover.ign> <fcos.qcow2> [storage] [bridge]"
VMID=$1 MAC=$2 IGN=$3 QCOW=$4 STORE=${5:-local-zfs} BR=${6:-vmbr0}
SNIP=/var/lib/vz/snippets/mailcover$VMID.ign

qm status "$VMID" >/dev/null 2>&1 && halt "VMID $VMID already exists"
[ -e "$SNIP" ] && halt "$SNIP already exists"
grep -rqi "$MAC" /etc/pve/qemu-server/ && halt "MAC $MAC is already in use"
python3 -c 'import json,sys; json.load(open(sys.argv[1]))' "$IGN" || halt "Ignition is not valid JSON"
[ -f "$QCOW" ] || halt "image $QCOW missing"

install -m 0640 "$IGN" "$SNIP"
# RAM: mailcover 512 MiB, two wallets at 768 MiB each, Tor 256 MiB, Unbound, system
qm create "$VMID" --name mailcover --ostype l26 --cores 2 --cpu host --memory 3072 --balloon 0 \
  --scsihw virtio-scsi-single --net0 "virtio=$MAC,bridge=$BR,firewall=0" \
  --serial0 socket --vga std --onboot 1 --agent 0 \
  --description "mailcover (zero-knowledge mail aliases), Fedora CoreOS. Ignition: local:snippets/mailcover$VMID.ign (first boot only). Backup encrypted, kept briefly."
qm set "$VMID" --scsi0 "$STORE:0,import-from=$QCOW,discard=on,ssd=1,iothread=1,replicate=0"
qm disk resize "$VMID" scsi0 16G
# Pull mailboxes on their own disk without backup: ciphertext should be gone after 72 h, not sit in the backup for 7 days
qm set "$VMID" --scsi1 "$STORE:20,discard=on,ssd=1,iothread=1,replicate=0,backup=0"
qm set "$VMID" --ide2 "$STORE:cloudinit" --boot order=scsi0 --cicustom "vendor=local:snippets/mailcover$VMID.ign" --ciupgrade 0
qm set "$VMID" --allow-ksm 0 >/dev/null 2>&1 || true
qm start "$VMID"
echo "VM $VMID started."

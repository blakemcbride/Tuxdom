#!/usr/bin/env bash
#
# Provision the machines the Phase 7 acceptance demonstration runs on.
#
# Four clean virtual machines: one server and the "three fresh Linux computers"
# the demonstration calls for.  One of the three is Debian, deliberately -- a
# demonstration run entirely on one distribution would not show that the two
# supported ones behave identically, which is most of what Version 1 promises.
#
# Usage:  tests/acceptance/provision.sh [--keep]
#
#   --keep   reuse machines that already exist instead of rebuilding them
#
set -uo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
WORK="${TUX_DEMO_WORK:-/tmp/sd-phase7}"
KEY="$WORK/demo_key"
KEEP=0
[ "${1:-}" = "--keep" ] && KEEP=1

FEDORA_IMG="${TUX_FEDORA_IMG:-$WORK/Fedora-Cloud-Base-Generic-44-1.7.x86_64.qcow2}"
DEBIAN_IMG="${TUX_DEBIAN_IMG:-$WORK/debian-13-generic-amd64.qcow2}"
UBUNTU_IMG="${TUX_UBUNTU_IMG:-$WORK/ubuntu-2604.img}"

#      name        ip                distro  memory
MACHINES="
sd-server    192.168.122.70  fedora  3072
sd-acct1     192.168.122.71  fedora  2048
sd-acct2     192.168.122.72  debian  2048
sd-dev1      192.168.122.73  fedora  2048
"

mkdir -p "$WORK"
[ -f "$KEY" ] || ssh-keygen -q -t ed25519 -N '' -f "$KEY" -C sd-phase7

fetch() {   # fetch <url> <dest>
    [ -f "$2" ] && return 0
    echo "  downloading $(basename "$2")..."
    curl -sL -o "$2" "$1" || { echo "download failed: $1" >&2; return 1; }
}

fetch https://download.fedoraproject.org/pub/fedora/linux/releases/44/Cloud/x86_64/images/Fedora-Cloud-Base-Generic-44-1.7.x86_64.qcow2 "$FEDORA_IMG" || exit 1
fetch https://cloud.debian.org/images/cloud/trixie/latest/debian-13-generic-amd64.qcow2 "$DEBIAN_IMG" || exit 1
fetch https://cloud-images.ubuntu.com/releases/26.04/release/ubuntu-26.04-server-cloudimg-amd64.img "$UBUNTU_IMG" || exit 1

echo 'sd-phase7' > "$WORK/rootpw"

while read -r name ip distro mem; do
    [ -z "$name" ] && continue

    if [ "$KEEP" = 1 ] && sudo -n virsh dominfo "$name" >/dev/null 2>&1; then
        echo "  $name: keeping existing"
        sudo -n virsh start "$name" >/dev/null 2>&1
        continue
    fi

    echo "  $name ($distro, $ip)..."
    sudo -n virsh destroy "$name" >/dev/null 2>&1
    sudo -n virsh undefine "$name" --remove-all-storage >/dev/null 2>&1

    case "$distro" in
        fedora) src="$FEDORA_IMG"; variant=fedora40 ;;
        debian) src="$DEBIAN_IMG"; variant=debian12 ;;
        ubuntu) src="$UBUNTU_IMG"; variant=ubuntu24.04 ;;
    esac

    sudo -n cp "$src" "/var/lib/libvirt/images/$name.qcow2"
    sudo -n qemu-img resize "/var/lib/libvirt/images/$name.qcow2" 20G >/dev/null 2>&1

    # A static address and a public resolver.  The guests cannot reach the
    # host's own dnsmasq (the host firewall drops it), which hangs every package
    # manager on name resolution while raw outbound traffic works fine.
    cat > "$WORK/net-$name.yaml" <<EOF
version: 2
ethernets:
  enp1s0:
    dhcp4: false
    addresses: [$ip/24]
    routes:
      - to: default
        via: 192.168.122.1
    nameservers:
      addresses: [1.1.1.1, 8.8.8.8]
EOF

    sudo -n virt-install --name "$name" --memory "$mem" --vcpus 2 \
        --disk "path=/var/lib/libvirt/images/$name.qcow2,format=qcow2" \
        --os-variant "$variant" --network network=default \
        --cloud-init "root-password-file=$WORK/rootpw,root-ssh-key=$KEY.pub,network-config=$WORK/net-$name.yaml,disable=on" \
        --import --graphics none --noautoconsole >/dev/null 2>&1
done <<< "$MACHINES"

echo "  waiting for ssh on all four..."
while read -r name ip distro mem; do
    [ -z "$name" ] && continue
    for i in $(seq 1 60); do
        if ssh -n -i "$KEY" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
               -o LogLevel=ERROR -o ConnectTimeout=5 "root@$ip" true 2>/dev/null; then
            ssh -n -i "$KEY" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
                -o LogLevel=ERROR "root@$ip" "hostnamectl set-hostname $name" 2>/dev/null
            echo "    $name up"
            break
        fi
        sleep 5
    done
done <<< "$MACHINES"

echo "  provisioned."

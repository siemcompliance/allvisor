#!/bin/sh
# A second KVM server on the same computer, to move VMs between two: its own libvirt, its own files and its own name.
# second_kvm.sh FOLDER ADDRESS PORT
# FOLDER must have sshd's "hk" and "keys". It ends when its standard input is closed.
D=$1; mkdir -p "$D/run" "$D/lib" "$D/etc" "$D/log" "$D/cache"
exec unshare -m -u -p -f --mount-proc --kill-child sh -c '
D=$1; hostname second-kvm
cp -a /etc/libvirt/. "$D/etc/"
mount --bind "$D/etc" /etc/libvirt; rm -rf /etc/libvirt/qemu /etc/libvirt/storage
printf "%s\n" "host_uuid = \"$(cat /proc/sys/kernel/random/uuid)\"" "unix_sock_group = \"root\"" "auth_unix_rw = \"none\"" "listen_tls = 0" > /etc/libvirt/libvirtd.conf
mount --bind "$D/lib" /var/lib/libvirt; mount --bind "$D/log" /var/log/libvirt; mount --bind "$D/cache" /var/cache/libvirt
mkdir -p /var/lib/libvirt/images /var/lib/libvirt/qemu; chown -R $(stat -c %u:%g "$4" 2>/dev/null || echo 0:0) /var/lib/libvirt/qemu
mount -t tmpfs tmpfs /run; mkdir -p /run/sshd /run/lock
printf "%s\n" "Port $3" "ListenAddress $2" "HostKey $D/hk" "AuthorizedKeysFile $D/keys" "StrictModes no" "PidFile none" "PermitRootLogin yes" "UsePAM no" "PasswordAuthentication no" > "$D/conf"
sshd -T -f "$D/conf" -o PerSourcePenalties=no >/dev/null 2>&1 && echo "PerSourcePenalties no" >> "$D/conf"
virtlogd -d; libvirtd -d; /usr/sbin/sshd -E "$D/log2" -f "$D/conf"
echo READY; cat >/dev/null
for p in $(virsh -q list --uuid); do virsh -q destroy $p; done
' x "$1" "$2" "$3" /var/lib/libvirt/qemu

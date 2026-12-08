set -eu

USB_DEV="${1:-/dev/sda1}"
MOUNT_POINT="/mnt/lab"

prepare_packages() {
    opkg update
    opkg install block-mount kmod-fs-ext4 e2fsprogs tcpdump ip-full kmod-sched-netem
}

format_and_mount_usb() {
    umount "$USB_DEV" 2>/dev/null || true
    mkfs.ext4 -F -L paketoprovod "$USB_DEV"
    mkdir -p "$MOUNT_POINT"
    mount -t ext4 -o noatime,commit=30 "$USB_DEV" "$MOUNT_POINT"
}

create_directory_layout() {
    mkdir -p \
        "$MOUNT_POINT/pcap_raw" \
        "$MOUNT_POINT/pcap_decrypted" \
        "$MOUNT_POINT/certs" \
        "$MOUNT_POINT/bin" \
        "$MOUNT_POINT/logs" \
        "$MOUNT_POINT/run"
}

configure_persistent_mount() {
    block detect > /etc/config/fstab
    uci set fstab.@mount[0].target="$MOUNT_POINT"
    uci set fstab.@mount[0].options='noatime,commit=30'
    uci set fstab.@mount[0].enabled='1'
    uci commit fstab
    /etc/init.d/fstab enable
}

prepare_packages
format_and_mount_usb
create_directory_layout
configure_persistent_mount
df -h "$MOUNT_POINT"

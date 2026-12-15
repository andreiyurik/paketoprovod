#!/bin/sh
set -eu

LAB_SUBNET_IP="10.77.0.1"
LAB_NETMASK="255.255.255.0"
LAB_SSID="${1:-Beryl-Lab}"
LAB_KEY="${2:-paketoprovod123}"
LAB_TOKEN_FILE="${LAB_TOKEN_FILE:-/etc/paketoprovod/api_token}"
LAB_OLD_TOKEN_FILE="${LAB_OLD_TOKEN_FILE:-/mnt/lab/api_token}"

disable_flow_offloading() {
    uci set firewall.@defaults[0].flow_offloading='0'
    uci set firewall.@defaults[0].flow_offloading_hw='0'
    uci commit firewall
}

enlarge_log_buffer() {
    uci set system.@system[0].log_size='2048'
    uci commit system
}

configure_bridge_and_interface() {
    uci set network.br_lab=device
    uci set network.br_lab.name='br-lab'
    uci set network.br_lab.type='bridge'
    uci set network.br_lab.bridge_empty='1'

    uci set network.lab=interface
    uci set network.lab.device='br-lab'
    uci set network.lab.proto='static'
    uci set network.lab.ipaddr="$LAB_SUBNET_IP"
    uci set network.lab.netmask="$LAB_NETMASK"
    uci set network.lab.ip6assign='64'
    uci commit network
}

configure_dhcp_and_dns_logging() {
    uci set dhcp.lab=dhcp
    uci set dhcp.lab.interface='lab'
    uci set dhcp.lab.dhcpv4='server'
    uci set dhcp.lab.dhcpv6='server'
    uci set dhcp.lab.ra='server'
    uci set dhcp.lab.ra_slaac='1'
    uci set dhcp.lab.start='100'
    uci set dhcp.lab.limit='100'
    uci set dhcp.lab.leasetime='1h'

    uci set dhcp.@dnsmasq[0].logqueries='1'
    uci set dhcp.@dnsmasq[0].logdhcp='1'
    uci -q delete dhcp.@dnsmasq[0].logfile || true
    uci commit dhcp
}

add_lab_input_rule() {
    rule_name="$1"
    rule_proto="$2"
    rule_port="$3"
    uci set "firewall.$rule_name=rule"
    uci set "firewall.$rule_name.name=$rule_name"
    uci set "firewall.$rule_name.src=lab"
    uci set "firewall.$rule_name.proto=$rule_proto"
    uci set "firewall.$rule_name.dest_port=$rule_port"
    uci set "firewall.$rule_name.target=ACCEPT"
}

configure_firewall_zone() {
    uci -q delete firewall.lab_zone || true
    uci -q delete firewall.lab_wan_forwarding || true

    uci set firewall.lab_zone=zone
    uci set firewall.lab_zone.name='lab'
    uci set firewall.lab_zone.input='REJECT'
    uci set firewall.lab_zone.output='ACCEPT'
    uci set firewall.lab_zone.forward='REJECT'
    uci add_list firewall.lab_zone.network='lab'

    uci set firewall.lab_wan_forwarding=forwarding
    uci set firewall.lab_wan_forwarding.src='lab'
    uci set firewall.lab_wan_forwarding.dest='wan'

    add_lab_input_rule lab_allow_dhcp udp 67
    add_lab_input_rule lab_allow_dns_udp udp 53
    add_lab_input_rule lab_allow_dns_tcp tcp 53
    add_lab_input_rule lab_allow_portal tcp 8080
    uci set firewall.lab_allow_portal.dest_ip="$LAB_SUBNET_IP"
    add_lab_input_rule lab_allow_polar_ca tcp 10080
    add_lab_input_rule lab_allow_polar_proxy tcp 10443
    add_lab_input_rule lab_allow_polar_pcap tcp 57012

    uci set firewall.lab_allow_icmp=rule
    uci set firewall.lab_allow_icmp.name='lab_allow_icmp'
    uci set firewall.lab_allow_icmp.src='lab'
    uci set firewall.lab_allow_icmp.proto='icmp'
    uci set firewall.lab_allow_icmp.target='ACCEPT'
    uci commit firewall
}

configure_lab_wifi_ap() {
    uci set wireless.wifinet_lab=wifi-iface
    uci set wireless.wifinet_lab.device='radio0'
    uci set wireless.wifinet_lab.mode='ap'
    uci set wireless.wifinet_lab.network='lab'
    uci set wireless.wifinet_lab.ssid="$LAB_SSID"
    uci set wireless.wifinet_lab.encryption='psk2'
    uci set wireless.wifinet_lab.key="$LAB_KEY"
    uci set wireless.wifinet_lab.disabled='0'
    uci commit wireless
}

file_mode() {
    ls -ld "$1" | cut -c1-10
}

warn_unless_private() {
    [ "$(file_mode "$1")" = "$2" ] || echo "WARNING: $1 is not $2 (found $(file_mode "$1")); the teacher password may be readable by others" >&2
}

ensure_teacher_token() {
    token_dir="$(dirname "$LAB_TOKEN_FILE")"
    mkdir -p "$token_dir"
    chmod 700 "$token_dir"
    if [ ! -s "$LAB_TOKEN_FILE" ] && [ -s "$LAB_OLD_TOKEN_FILE" ]; then
        (umask 077; cat "$LAB_OLD_TOKEN_FILE" > "$LAB_TOKEN_FILE") && rm -f "$LAB_OLD_TOKEN_FILE"
        echo "Teacher password moved from $LAB_OLD_TOKEN_FILE to $LAB_TOKEN_FILE"
    fi
    if [ "${LAB_ROTATE_TOKEN:-0}" = "1" ]; then
        rm -f "$LAB_TOKEN_FILE"
    fi
    if [ -s "$LAB_TOKEN_FILE" ]; then
        chmod 600 "$LAB_TOKEN_FILE"
        warn_unless_private "$token_dir" drwx------
        warn_unless_private "$LAB_TOKEN_FILE" -rw-------
        echo "Teacher password already exists: cat $LAB_TOKEN_FILE"
        return 0
    fi
    (
        umask 077
        tr -dc 'abcdefghjkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789' < /dev/urandom | head -c 16 > "$LAB_TOKEN_FILE.new"
        echo >> "$LAB_TOKEN_FILE.new"
    )
    if [ "$(wc -c < "$LAB_TOKEN_FILE.new")" -lt 17 ]; then
        rm -f "$LAB_TOKEN_FILE.new"
        echo "Could not generate the teacher password" >&2
        return 1
    fi
    chmod 600 "$LAB_TOKEN_FILE.new"
    mv "$LAB_TOKEN_FILE.new" "$LAB_TOKEN_FILE"
    warn_unless_private "$token_dir" drwx------
    warn_unless_private "$LAB_TOKEN_FILE" -rw-------
    echo "Teacher password created. Read it on the router: cat $LAB_TOKEN_FILE"
}

reload_services() {
    /etc/init.d/log restart
    /etc/init.d/network reload
    /etc/init.d/firewall reload
    /etc/init.d/dnsmasq restart
    wifi reload
}

disable_flow_offloading
enlarge_log_buffer
configure_bridge_and_interface
configure_dhcp_and_dns_logging
configure_firewall_zone
configure_lab_wifi_ap
ensure_teacher_token
reload_services

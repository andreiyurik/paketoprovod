set -eu

LAB_SUBNET_IP="10.77.0.1"
LAB_NETMASK="255.255.255.0"
LAB_SSID="${1:-Beryl-Lab}"
LAB_KEY="${2:-paketoprovod123}"

configure_bridge_and_interface() {
    uci set network.br_lab=device
    uci set network.br_lab.name='br-lab'
    uci set network.br_lab.type='bridge'

    uci set network.lab=interface
    uci set network.lab.device='br-lab'
    uci set network.lab.proto='static'
    uci set network.lab.ipaddr="$LAB_SUBNET_IP"
    uci set network.lab.netmask="$LAB_NETMASK"
    uci commit network
}

configure_dhcp_and_dns_logging() {
    mkdir -p /mnt/lab/logs
    uci set dhcp.lab=dhcp
    uci set dhcp.lab.interface='lab'
    uci set dhcp.lab.start='100'
    uci set dhcp.lab.limit='100'
    uci set dhcp.lab.leasetime='1h'

    uci set dhcp.@dnsmasq[0].logqueries='1'
    uci set dhcp.@dnsmasq[0].logdhcp='1'
    uci set dhcp.@dnsmasq[0].logfile='/mnt/lab/logs/dns_dhcp.log'
    uci commit dhcp
}

configure_firewall_zone() {
    uci set firewall.lab_zone=zone
    uci set firewall.lab_zone.name='lab'
    uci set firewall.lab_zone.input='ACCEPT'
    uci set firewall.lab_zone.output='ACCEPT'
    uci set firewall.lab_zone.forward='ACCEPT'
    uci add_list firewall.lab_zone.network='lab'

    uci set firewall.lab_wan_forwarding=forwarding
    uci set firewall.lab_wan_forwarding.src='lab'
    uci set firewall.lab_wan_forwarding.dest='wan'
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

reload_services() {
    /etc/init.d/network reload
    /etc/init.d/firewall reload
    /etc/init.d/dnsmasq restart
    wifi reload
}

configure_bridge_and_interface
configure_dhcp_and_dns_logging
configure_firewall_zone
configure_lab_wifi_ap
reload_services

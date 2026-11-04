#!/bin/sh
# Only nginx workers' outgoing TCP. Incoming ports and other processes are untouched.
set -eu
uid=$(id -u www-data)
chain=TASTYDNS_EGRESS
proxy_ip=$(python3 -c 'import ipaddress,json; a=ipaddress.IPv4Address(json.load(open("/etc/tastydns-bot/server.json"))["proxy_ipv4"]); assert a.is_global; print(a)')
# Reconcile each rule, so interruption during initial setup cannot leave an empty guard.
if ! iptables -w -nL "$chain" >/dev/null 2>&1; then
    iptables -w -N "$chain"
fi
for net in 0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16 172.16.0.0/12 192.0.0.0/24 192.0.2.0/24 192.168.0.0/16 198.18.0.0/15 198.51.100.0/24 203.0.113.0/24 224.0.0.0/4 240.0.0.0/4 "$proxy_ip/32"; do
    iptables -w -C "$chain" -d "$net" -j REJECT 2>/dev/null || iptables -w -I "$chain" 1 -d "$net" -j REJECT
done
iptables -w -C "$chain" -m addrtype --dst-type LOCAL -j REJECT 2>/dev/null ||
    iptables -w -I "$chain" 1 -m addrtype --dst-type LOCAL -j REJECT
iptables -w -C "$chain" -j RETURN 2>/dev/null || iptables -w -A "$chain" -j RETURN
# --syn is crucial: nginx replies to legitimate clients must not be blocked.
iptables -w -C OUTPUT -p tcp --syn -m owner --uid-owner "$uid" -j "$chain" 2>/dev/null ||
    iptables -w -I OUTPUT 1 -p tcp --syn -m owner --uid-owner "$uid" -j "$chain"
ip6tables -w -C OUTPUT -p tcp --syn -m owner --uid-owner "$uid" -j REJECT 2>/dev/null ||
    ip6tables -w -I OUTPUT 1 -p tcp --syn -m owner --uid-owner "$uid" -j REJECT

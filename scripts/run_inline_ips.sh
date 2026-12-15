#!/usr/bin/env bash
# Bring Suricata up as a transparent inline AF_PACKET IPS bridge.
# Run on the SENSOR as root:  sudo bash run_inline_ips.sh
#
# Bridge legs: enp0s3 (attacker side / idslab_a) <-> enp0s9 (victim side /
# idslab_b). The NAT management interface enp0s8 (SSH + Kibana tunnel) is left
# untouched. Before running this, the af-packet: section of
# /etc/suricata/suricata.yaml must contain the two-interface IPS block from
# config/suricata-af-packet-ips.yaml.
#
# Note: this is not persistent across a reboot. Re-run it after booting the
# sensor (the yaml config persists; the interface prep and the daemon do not).
set -e
LEG1=enp0s3
LEG2=enp0s9

echo "[*] preparing bridge legs (no IP, promiscuous, offload off)"
for i in "$LEG1" "$LEG2"; do
  ip addr flush dev "$i"
  ip link set "$i" up promisc on
  ethtool -K "$i" gro off lro off tso off gso off 2>/dev/null || true
done

echo "[*] validating config"
suricata -T -c /etc/suricata/suricata.yaml

echo "[*] (re)starting Suricata inline"
pkill -9 -f suricata 2>/dev/null || true
sleep 2
rm -f /var/run/suricata.pid
suricata -c /etc/suricata/suricata.yaml --af-packet -D
sleep 3
pgrep -a suricata && echo "[+] Suricata is running inline (IPS mode)."

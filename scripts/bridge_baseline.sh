#!/usr/bin/env bash
# Run on the SENSOR as root. Switch to a plain kernel bridge (no inspection)
# for the performance baseline, then restore inline IPS.
#   sudo bash bridge_baseline.sh up     # bridge only, no Suricata
#   sudo bash bridge_baseline.sh down   # restore inline IPS
set -e
case "$1" in
  up)
    pkill -9 -f suricata || true; rm -f /var/run/suricata.pid
    ip addr flush dev enp0s3
    ip link add name br0 type bridge; ip link set br0 type bridge stp_state 0
    ip link set enp0s3 master br0; ip link set enp0s9 master br0
    ip link set enp0s3 up; ip link set enp0s9 up; ip link set br0 up
    echo "bridge up (no inspection)";;
  down)
    ip link set br0 down || true; ip link del br0 || true
    ip addr add 10.0.0.30/24 dev enp0s3
    ip link set enp0s3 up; ip link set enp0s9 up
    suricata -c /etc/suricata/suricata.yaml --af-packet -D
    sleep 4; pgrep -af suricata && echo "inline IPS restored";;
  *) echo "usage: sudo bash bridge_baseline.sh up|down";;
esac

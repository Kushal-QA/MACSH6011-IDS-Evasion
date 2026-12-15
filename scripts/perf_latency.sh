#!/usr/bin/env bash
# HTTP latency through the sensor, 200 sequential requests. Run on Kali.
# Compare two sensor modes (see bridge_baseline.sh) to isolate inspection cost.
# Measured (200 reqs):
#   Bridge (no inspection): median 5.8 ms, p95 10 ms, max 18.6 ms, mean 6.2 ms
#   Inline IPS           : median 16 ms,  p95 1.28 s, max 3.10 s, mean 210 ms
#   Sensor CPU inline 31-100% (peak 100%), RSS ~444 MB; benign 200, attack dropped.
V=10.0.0.20; OUT=${1:-/tmp/lat.txt}
for i in $(seq 1 200); do
  curl -s -o /dev/null -H "Connection: close" -w "%{time_total}\n" --max-time 5 "http://$V/"
done > "$OUT"
sort -n "$OUT" | awk '{a[NR]=$1;s+=$1} END{printf "n=%d mean=%.4fs p50=%.4fs p95=%.4fs max=%.4fs\n",NR,s/NR,a[int(NR*0.5)],a[int(NR*0.95)],a[NR]}'
# Sensor CPU during the run (separate sensor terminal): top -b -n 10 -d 1 | grep -i suricata

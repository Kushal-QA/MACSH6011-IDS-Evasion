#!/usr/bin/env bash
# Expanded false-positive corpus: 130 varied legitimate HTTP requests.
# Run on the attacker (Kali). Count per-SID alerts on the sensor afterwards.
# Measured result: naive SYN rule (1000010) = 130/130 (100%); every custom
# targeted/tuned rule = 0; one Suricata built-in signature (2221036) = 24.
V=10.0.0.20; N=0
paths=("/" "/index.html" "/drupal/" "/phpmyadmin/" "/drupal/?q=node" \
"/phpmyadmin/index.php" "/?search=hello" "/drupal/?q=%20node" \
"/phpmyadmin/?token=abc" "/mutillidae/" "/dvwa/" "/payroll_app.php" \
"/?name=test%20user" "/chat/" "/uploads/")
for i in $(seq 1 8); do for p in "${paths[@]}"; do
  curl -s -o /dev/null --connect-timeout 3 -m 5 -H "Connection: close" "http://$V$p"; N=$((N+1)); done; done
for i in $(seq 1 10); do
  curl -s -o /dev/null --connect-timeout 3 -m 5 -H "Connection: close" -d "user=alice&msg=hello$i" "http://$V/"; N=$((N+1)); done
echo "benign requests sent: $N"
# Count on the sensor:
#   for sid in 1000010 1000001 1000021 1000030 1000060; do
#     printf "SID %s: %s\n" "$sid" "$(sudo grep -c "1:$sid:" /var/log/suricata/fast.log)"; done

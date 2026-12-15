#!/usr/bin/env bash
# False-positive test: 30 legitimate requests to the victim's real pages.
# Run on the attacker (Kali).
#
# Expected result (counted on the sensor):
#   - targeted/tuned rules (1000001, 1000020, 1000021, 1000030, 1000040,
#     1000050, 1000060): 0 false positives each.
#   - baseline SYN rule (1000010): ~30, one per TCP handshake (unusable
#     catch-all, 100% false-positive rate on normal connections).
VICTIM=10.0.0.20
for i in $(seq 1 10); do
  curl -s -o /dev/null http://$VICTIM/
  curl -s -o /dev/null http://$VICTIM/drupal/
  curl -s -o /dev/null http://$VICTIM/phpmyadmin/
done
echo "benign traffic sent: 30 requests"

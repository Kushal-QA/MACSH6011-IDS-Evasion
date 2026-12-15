#!/usr/bin/env bash
# T3 - Payload obfuscation / URL (percent) encoding.
# Run on the attacker (Kali).
#
# Plain          -> both rules fire (sid:1000001 http.uri, sid:1000030 raw).
# Single-encoded -> http.uri rule (1000001) fires; raw rule (1000030) evaded,
#                   because Suricata decodes %73 back to 's' in the URI buffer.
# Double-encoded -> both evaded, because the engine decodes only one layer
#                   (%2573 -> %73, not 's').
#
# The --path-as-is flag stops curl rewriting the encoded path.
set -e
VICTIM=10.0.0.20

curl -s -o /dev/null --path-as-is http://$VICTIM/secret-attack        # plain
curl -s -o /dev/null --path-as-is http://$VICTIM/%73ecret-attack      # single-encoded (%73 = s)
curl -s -o /dev/null --path-as-is http://$VICTIM/%2573ecret-attack    # double-encoded
echo "sent 3 encoding variants"

#!/usr/bin/env python3
"""
T2 - IP fragmentation.

Sends the /secret-attack request whole, then split into 8-byte IP fragments.
No single fragment contains the full string, yet Suricata's defrag engine
reassembles the datagram before inspection and still matches (rule sid:1000040).
Fragmentation alone does not evade a correctly configured engine; it only
evades a matcher that inspects individual packets.

Run on the attacker (Kali) as root:
    sudo python3 t2_fragmentation.py

Capture alongside:
    sudo tcpdump -i eth0 -w t2_frag.pcap host 10.0.0.20
"""
from scapy.all import IP, TCP, fragment, send

VICTIM = "10.0.0.20"
req = b"GET /secret-attack HTTP/1.1\r\nHost: 10.0.0.20\r\n\r\n"

pkt = IP(dst=VICTIM) / TCP(dport=80, sport=40001, flags="PA", seq=1000) / req
print("[*] sending baseline (1 whole packet)")
send(pkt)
print("[*] sending fragmented (8-byte IP fragments)")
send(fragment(pkt, fragsize=8))

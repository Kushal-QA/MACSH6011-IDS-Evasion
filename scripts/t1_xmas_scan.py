#!/usr/bin/env python3
"""
T1 - Protocol manipulation: Xmas scan (FIN/PSH/URG) with Scapy.

Run on the attacker (Kali) as root:
    sudo python3 t1_xmas_scan.py

Capture alongside (separate terminal):
    sudo tcpdump -i eth0 -w t1_xmas.pcap host 10.0.0.20 and tcp

Why it works: the baseline rule sid:1000010 matches flags:S (the SYN bit).
The Xmas packet sets FIN/PSH/URG with SYN unset, so that rule never fires;
the packet is decoded but unmatched (failure at the rule-logic layer, not
visibility). Rule sid:1000020/1000021 (flags:FPU) detects it. A closed port
replies RST while open ports stay silent, which is how the scan maps the host.
"""
from scapy.all import IP, TCP, sr

VICTIM = "10.0.0.20"
PORTS = [21, 22, 80, 9999]   # 9999 is closed -> RST; open ports stay silent

ans, unans = sr(IP(dst=VICTIM) / TCP(dport=PORTS, flags="FPU"), timeout=3)
ans.summary(lambda s, r: r.sprintf("port %TCP.sport% replied %TCP.flags%"))
unans.summary(lambda s: s.sprintf("port %TCP.dport% no reply (open|filtered)"))

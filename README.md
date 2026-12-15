# IDS Evasion: Testing and Hardening Suricata

**Author:** Kushal Prakasam Jaya Prakasam (A00083541)
**Module:** MACSH6011 Network Security, Assignment 2
**Engine:** Suricata 8.0.8 RELEASE

This repository contains the configuration, scripts, rules and evidence used to
evaluate the open-source Suricata IDS/IPS against four evasion techniques and to
harden it. It accompanies the research paper and the recorded demonstration.

## Testbed

Three VirtualBox VMs on isolated internal networks (no internet, no host bridge):

| Role | VM | OS / software | Address |
| --- | --- | --- | --- |
| Attacker | kali-linux-2026.3 | Kali, Scapy, Nmap, curl | 10.0.0.10 |
| Victim | Metasploitable3-ub1404 | Ubuntu 14.04, Apache 2.4.7 | 10.0.0.20 |
| Sensor | sensor | Ubuntu, Suricata 8.0.8, ELK | inline bridge |

Passive phase: all three on one internal network `idslab`; the sensor monitors
in promiscuous mode. Inline phase: the sensor is a transparent bridge between
`idslab_a` (attacker, sensor `enp0s3`) and `idslab_b` (victim, sensor `enp0s9`),
with its NAT management interface (`enp0s8`, used for SSH and the Kibana tunnel)
kept separate.

```
[Kali 10.0.0.10] --- idslab_a --- (enp0s3)[SENSOR](enp0s9) --- idslab_b --- [Victim 10.0.0.20]
                                    Suricata inline (AF_PACKET IPS, copy-mode: ips)
```

## Repository layout

```
ids-evasion-lab/
  README.md
  rules/local.rules                      custom Suricata rules (sids 1000001-1000060)
  config/suricata-af-packet-ips.yaml     inline IPS af-packet block
  scripts/
    t1_xmas_scan.py                      T1 protocol manipulation (Xmas scan)
    t2_fragmentation.py                  T2 IP fragmentation
    t3_encoding.sh                       T3 URL/percent encoding
    t4_overlap.py                        T4 overlapping fragments (advanced)
    benign_traffic.sh                    false-positive test traffic
    run_inline_ips.sh                    bring Suricata up inline (run on sensor)
  evidence/                              screenshots per technique
  docs/                                  assignment brief
```

## Custom rules (SID reference)

| SID | Rule | Purpose |
| --- | --- | --- |
| 1000001 | http.uri content "/secret-attack" | custom URI detection |
| 1000010 | tcp flags:S | baseline SYN (naive, noisy) |
| 1000020 | tcp flags:FPU | Xmas naive |
| 1000021 | tcp flags:FPU + detection_filter | Xmas tuned (1 alert/window) |
| 1000030 | tcp content "/secret-attack" (raw) | T3 encoding control |
| 1000040 | ip content "/secret-attack" | T2 fragmentation test |
| 1000050 | decode-event ipv4.frag_overlap | T4 overlap anomaly (did not fire) |
| 1000060 | drop http.uri "/secret-attack" | inline IPS drop |

## Setup

1. Install the rules on the sensor:
   ```bash
   sudo cp rules/local.rules /var/lib/suricata/rules/local.rules
   # ensure local.rules is listed under rule-files: in /etc/suricata/suricata.yaml
   sudo suricata -T -c /etc/suricata/suricata.yaml && sudo systemctl restart suricata
   ```
2. Confirm the baseline (detection works before any evasion):
   ```bash
   # attacker
   sudo nmap -sS -p 80,22,21 10.0.0.20
   curl http://10.0.0.20/secret-attack
   # sensor
   sudo grep -E '1000010|1000001' /var/log/suricata/fast.log
   ```

## Running the techniques

All attack scripts run on the attacker (Kali). Capture with tcpdump in a second
terminal, for example:
`sudo tcpdump -i eth0 -w <name>.pcap host 10.0.0.20`.

```bash
sudo python3 scripts/t1_xmas_scan.py     # T1 protocol manipulation
sudo python3 scripts/t2_fragmentation.py # T2 IP fragmentation
bash        scripts/t3_encoding.sh       # T3 URL encoding
sudo python3 scripts/t4_overlap.py       # T4 overlapping fragments
```

Count alerts on the sensor after each run, for example:
```bash
sudo grep -c "1:1000040:" /var/log/suricata/fast.log
```

## Inline IPS

1. Put the inline block from `config/suricata-af-packet-ips.yaml` into the
   `af-packet:` section of `/etc/suricata/suricata.yaml`.
2. On the sensor: `sudo bash scripts/run_inline_ips.sh`
3. Test the drop from the attacker:
   ```bash
   curl -v --max-time 6 http://10.0.0.20/secret-attack   # dropped, times out
   curl -v --max-time 6 http://10.0.0.20/                # benign, 200 OK
   ```
4. Confirm on the sensor:
   ```bash
   sudo grep 1000060 /var/log/suricata/fast.log          # [Drop]
   sudo grep -a '"action":"blocked"' /var/log/suricata/eve.json | tail
   ```

## False-positive test

```bash
# sensor: clear the log
sudo truncate -s 0 /var/log/suricata/fast.log
# attacker: 30 legitimate requests
bash scripts/benign_traffic.sh
# sensor: count per rule
for sid in 1000001 1000010 1000020 1000021 1000030 1000040 1000050 1000060; do
  echo "sid $sid: $(sudo grep -c "1:$sid:" /var/log/suricata/fast.log)"
done
```

## Results summary

| Technique | Category | Evaded default? | Countermeasure | Detected after? | FP on benign |
| --- | --- | --- | --- | --- | --- |
| T1 Xmas | Protocol manipulation | yes (flags:S unmatched) | flags:FPU rule + detection_filter | yes (100 -> 1) | 0 |
| T2 Fragmentation | Fragmentation | no (defrag reassembles) | defrag on | yes | 0 |
| T3 Encoding | Payload encoding | raw: yes; http.uri: double only | normalised http.uri buffer | single yes; double no | 0 |
| T4 Overlap | Segment overlap (advanced) | yes (all policies) | normalise / drop overlaps | no (undetectable) | 0 |
| IPS drop | Countermeasure | n/a | inline drop | attack blocked | benign / = 200 OK |

Baseline SYN rule (1000010): 30 false positives on 30 benign requests (one per
connection).

## Reproduction notes

- Disable NIC offload on the sensor capture interfaces
  (`sudo ethtool -K <iface> gro off lro off tso off gso off`) so the kernel does
  not pre-reassemble traffic and confound the fragmentation tests.
- The inline IPS setup is not persistent across reboots; re-run
  `scripts/run_inline_ips.sh` after booting the sensor.
- ELK runs on the sensor and reads `eve.json` in place; Kibana is reached over
  an SSH tunnel on the NAT management interface, so no monitored traffic leaves
  the isolated segment:
  `ssh -L 5601:localhost:5601 kushal@localhost -p 2222`.

## Ethics

All work was carried out only within this isolated lab. No system or network
outside the lab was scanned, tested or sent traffic.

## Measured results (reproducible)

**False-positive test (130 benign requests, `scripts/benign_corpus_130.sh`):**

| Rule | Alerts on 130 benign requests |
| --- | --- |
| Naive SYN baseline (1000010) | 130 (100% of connections) |
| Every custom targeted/tuned rule (1000001/20/21/30/40/50/60) | 0 |
| Suricata built-in (2221036, not a custom rule) | 24 |

See `figures/false_positive_incidence_130.png`.

**Performance (200 requests, `scripts/perf_latency.sh` + `scripts/bridge_baseline.sh`):**

| Metric | Bridge (no inspection) | Inline IPS |
| --- | --- | --- |
| Median latency | 5.8 ms | 16.0 ms |
| p95 latency | 10.0 ms | 1,277 ms |
| Max latency | 18.6 ms | 3,096 ms |
| Sensor CPU | negligible | 31-100% (peak 100%) |
| Benign / attack | pass / pass | 200 OK / dropped (000) |

Inline inspection is cheap at the median (~10 ms) but the two-core sensor becomes
CPU-bound under load, so tail latency grows sharply. Correctness held: benign
delivered, attack dropped.

See `figures/testbed_architecture.png` for the topology diagram.

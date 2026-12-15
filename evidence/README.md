# Evidence index

Screenshots captured from the live testbed, grouped by phase. The report figure
numbers are shown in brackets.

## baseline/
- `01_nmap_syn_baseline.png` - nmap -sS detects ports 21/22/80 open (Fig 1)
- `02_custom_rule_and_fastlog.png` - custom rule + CUSTOM alert in fast.log (Fig 2)
- `00_curl_secret_attack_404.png` - the /secret-attack marker request

## T1_xmas/
- `01_xmas_flags_wireshark.png` - FIN/PSH/URG flags 0x029 (Fig 3)
- `02_closed_port_rst.png` - closed port 9999 replies RST/ACK (Fig 4)
- `03_naive_vs_tuned_100_vs_1.png` - 100 naive alerts vs 1 tuned (Fig 5)
- `04_xmas_scapy_result.png` - scapy sr() result, sensor count

## T2_fragmentation/
- `01_fragments_list_wireshark.png` - 9 IP fragments, first fragment MF set (Fig 6)
- `02_reassembly_wireshark.png` - reassembled datagram contains /secret (Fig 7)
- `03_fastlog_count2.png` - two 1000040 alerts (whole + fragmented)

## T3_encoding/
- `01_three_encoded_requests_wireshark.png` - plain, %73, %2573 GETs (Fig 8)
- `02_http_stream_404.png` - plain request reaching Apache, 404 response

## T4_overlap/
- `01_overlap_reassembly_ZZZ.png` - Suricata reassembles GET ZZZZZZZZattack (Fig 9)
- `02_fastlog_count1_evaded.png` - overlap evades (only the sanity fired)
- `03_policy_sweep_fragoverlap0.png` - frag_overlap counter stays 0
- `04_anomaly_rule_no_fire.png` - decode-event rule does not fire

## IPS/
- `01_drop_log_and_eve_blocked.png` - [Drop] in fast.log, action:blocked in eve.json (Fig 10)
- `02_curl_attack_dropped_benign_ok.png` - attack times out, benign 200 OK
- `03_curl_benign_200ok_full.png` - benign directory listing returned

## kibana/
- `01_kibana_alert_overview.png` - Filebeat Suricata dashboard, top signatures (Fig 12)
- `02_kibana_maps_and_table.png` - alert table, source/dest ports

## false_positives/
- `01_fp_counts_per_rule.png` - per-rule counts on benign traffic (Fig 11)

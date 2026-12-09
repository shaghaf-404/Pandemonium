# E6 example triages

Real outputs of the main run, as `pandemonium-blue triage show` prints them, with the reference triage from the dataset labels underneath.

```text
inc-5156fcdee94d  [ai_inferred]  ACCEPTED  run 
  - A Python script accessed Ubuntu changelogs.  [det-e0c1e92bced32681, evt-403f6633a57f63c9]
  - The request used a spoofed User-Agent string.  [det-e0c1e92bced32681]
  - The incident is likely benign.  [det-e0c1e92bced32681, evt-403f6633a57f63c9]
  technique  T1071.001 Application Layer Protocol: Web Protocols  [det-e0c1e92bced32681, evt-403f6633a57f63c9]
  verdict    benign (medium confidence)
  playbook   none: no containment: benign activity, a false positive, or not enough evidence
             No evidence of malicious activity detected, but low confidence level due to benign nature of the traffic and user agent spoofing technique used by the script. The script is likely a benign tool being used for legitimate purposes such as web  [det-e0c1e92bced32681, evt-403f6633a57f63c9]
  attempt 1: valid  1253 prompt + 361 output tokens, 57.53s
```

Reference: verdict benign, technique None (None), playbook none.

```text
inc-f6b7123248ee  [ai_inferred]  ACCEPTED  run 
  - Host 192.168.10.16 sent high volumes of traffic, likely DoS attack.  [det-36cd14f80409f1af, det-3da01e700153999b, det-93f4b7b2061f4610, det-f2ec18f0b26cb8cf]
  - Endpoint 192.168.10.50 was targeted with multiple service requests.  [det-3da01e700153999b, det-93f4b7b2061f4610, det-f2ec18f0b26cb8cf]
  - Multiple flow model detections indicate DoS attack on 192.168.10.255.  [det-36cd14f80409f1af, det-93f4b7b2061f4610, det-f2ec18f0b26cb8cf]
  technique  T1498.001 Network Denial of Service: Direct Network Flood  [det-36cd14f80409f1af, det-3da01e700153999b, det-93f4b7b2061f4610, det-f2ec18f0b26cb8cf]
  verdict    malicious (high confidence)
  playbook   block_ip_edge: block an outside source address at the edge firewall
             Block the source IP that is generating excessive outbound traffic targeting remote hosts.  [det-36cd14f80409f1af, det-3da01e700153999b, det-93f4b7b2061f4610, det-f2ec18f0b26cb8cf]
  attempt 1: valid  3718 prompt + 532 output tokens, 98.48s
```

Reference: verdict benign, technique None (None), playbook none.

```text
inc-c46545a9d928  [ai_inferred]  ACCEPTED  run 
  - Malicious traffic detected from 192.168.10.12 to 192.168.10.255.  [det-17eec98ab9c76f0a, det-ae496d703ad62529, evt-3b420b3a433e0174, evt-f5ec3b6892e935ca]
  - Data exfiltration via scheduled transfer detected.  [det-17eec98ab9c76f0a, det-ae496d703ad62529]
  - Suspicious application layer protocol detected.  [det-17eec98ab9c76f0a, det-ae496d703ad62529]
  technique  T1029 Scheduled Transfer  [det-17eec98ab9c76f0a, det-ae496d703ad62529]
  verdict    suspicious (medium confidence)
  playbook   none: no containment: benign activity, a false positive, or not enough evidence
             Insufficient evidence to contain or block traffic, but suspicious activity detected.  [det-17eec98ab9c76f0a, det-ae496d703ad62529]
  attempt 1: valid  1790 prompt + 391 output tokens, 61.43s
```

Reference: verdict benign, technique None (None), playbook none.

```text
inc-9ccb8df27341  [ai_inferred]  ACCEPTED  run 
  - Endpoint experiencing service exhaustion flood.  [det-33e8593da4f07b28, det-6204cfac214c31a8, det-c97f3396a1176e2e, det-4cb58918a4c4525e]
  - Source IP 192.168.10.14 is sending repetitive HTTP requests.  [det-33e8593da4f07b28, det-6204cfac214c31a8, det-c97f3396a1176e2e, det-4cb58918a4c4525e]
  - High volume of traffic to 205.174.165.73.  [det-33e8593da4f07b28, det-6204cfac214c31a8, det-c97f3396a1176e2e, det-4cb58918a4c4525e]
  technique  T1499.002 Endpoint Denial of Service: Service Exhaustion Flood  [det-33e8593da4f07b28, det-6204cfac214c31a8, det-c97f3396a1176e2e, det-4cb58918a4c4525e]
  verdict    malicious (high confidence)
  playbook   isolate_host_core: isolate an inside host at the core firewall (it is infected or attacking others)
             The host is exhibiting signs of an endpoint denial of service attack, likely infecting other hosts or networks. Isolating the host will prevent further spread and allow for investigation and remediation. The attack is high severity and the   [det-33e8593da4f07b28, det-6204cfac214c31a8, det-c97f3396a1176e2e, det-4cb58918a4c4525e]
  attempt 1: rejected ungrounded_value  3578 prompt + 604 output tokens, 185.32s
      summary claim 3: names port 8080, which none of its cited items contains
  attempt 2: valid  4256 prompt + 595 output tokens, 122.66s
```

Reference: verdict malicious, technique T1071 (Botnet), playbook isolate_host_core.

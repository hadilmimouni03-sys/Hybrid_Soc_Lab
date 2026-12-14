# ATT&CK coverage map

The detections are mapped on a
[MITRE ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/) layer.

[`soc_lab_detection_coverage.json`](soc_lab_detection_coverage.json).
A static export is in [`SOC_Lab_detection_coverage.svg`](SOC_Lab_detection_coverage.svg).

## Scoring

The score is the number of sensors that see the technique (Suricata, Zeek,
Wazuh). A score of 0 marks a technique that was tested and missed.

| Technique | ID | Sensors | Score |
|---|---|---|---|
| Network Service Discovery | T1046 | Suricata, Zeek | 2 |
| Active Scanning | T1595 | Suricata, Zeek | 2 |
| Wordlist Scanning | T1595.003 | Zeek | 1 |
| Exploit Public-Facing Application | T1190 | Suricata, Zeek | 2 |
| Brute Force | T1110 | Zeek, Wazuh | 2 |
| Password Spraying | T1110.003 | Wazuh | 1 |
| Valid Accounts | T1078 | Wazuh | 1 |
| Account Manipulation | T1098 | Wazuh | 1 |
| SSH Authorized Keys | T1098.004 | Wazuh | 1 |
| Sudo and Sudo Caching | T1548.003 | Wazuh | 1 |
| Create Account / Local Account | T1136 / T1136.001 | Wazuh | 1 |
| Cron | T1053.003 | Wazuh | 1 |
| Non-Standard Port | T1571 | Zeek | 1 |
| Ingress Tool Transfer | T1105 | Zeek | 1 |
| Network Denial of Service | T1498 | Suricata, Zeek | 2 |
| Local Account discovery | T1087.001 | none | 0 |
| Clear Linux Logs | T1070.002 | none | 0 |
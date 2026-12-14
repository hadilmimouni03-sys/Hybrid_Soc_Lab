# Hybrid SOC Lab

A small Security Operations Center split between a local VMware network and two
Azure VMs, joined by a Tailscale VPN. Suricata, Zeek and Wazuh watch the network
and the host, Splunk collects everything, Grafana shows it, and the detection
logic is kept here as Sigma rules that are checked and converted to SPL in CI.

The full write-up is in [`Report/SOC_Report.pdf`](Report/SOC_Report.pdf).

## Architecture

![Project architecture](assets/project_architecture.webp)

| Machine | Where | Address | Role |
|---|---|---|---|
| Kali | VMware | 192.168.10.10 | attacker |
| Ubuntu target | VMware | 192.168.10.20 | DVWA + Apache, Wazuh agent |
| NIDS probe | VMware | no IP on `ens33` | Suricata + Zeek, passive |
| Splunk | Azure | 172.16.0.4 / 100.100.20.30 | SIEM |
| Wazuh + Grafana | Azure | 172.16.0.5 / 100.100.20.10 | HIDS manager, dashboards |

The probe's capture interface has no IP address, so it never answers anything on
the segment it watches. The Tailscale overlay (`100.100.20.0/24`) replaces the
separate SOC segment (`192.168.20.0/24`) we could not build across local and
cloud. More detail in [`docs/architecture.md`](docs/architecture.md).

## What is in the repo

```
detections/
  sigma/base/          9 single-event rules
  sigma/correlation/   5 correlation rules (count, distinct count, ordered)
  pipelines/           maps Sigma log sources to this lab's Splunk indexes
  splunk/              SPL generated from the rules (do not edit by hand)
  splunk_manual/       hand-written SPL where the generated one falls short
configs/
  NIDS/                suricata.yaml, local.rules, Zeek scripts, forwarder
  HIDS/                Wazuh agent and manager, custom rules, manager forwarder
  SIEM/splunk/         props.conf (parsing + field aliases), savedsearches.conf
  grafana/dashboards/  the three dashboards (Grafana 12 v2 JSON schema)
docs/                  architecture, ATT&CK layer, Atomic Red Team results
Report/                project report (PDF)
assets/                diagrams and the LaTeX source of the report
scripts/build_spl.py   Sigma -> SPL, also run by CI
.github/workflows/     sigma check + "is the SPL up to date" check
```

## Detections

Each technique is listed with the sensor (or log source) that covers it.

| Tactic | Technique | Seen by |
|---|---|---|
| Discovery | T1046 Network Service Discovery | Suricata, Zeek |
| Reconnaissance | T1595.003 Wordlist Scanning | Zeek (404 burst, Sigma) |
| Initial Access | T1190 Exploit Public-Facing Application | Suricata, Zeek |
| Credential Access | T1110 Brute Force | Zeek, Wazuh |
| Credential Access | T1110.003 Password Spraying | Wazuh logs (Sigma correlation) |
| Initial Access / Persistence | T1078 Valid Accounts | Wazuh |
| Persistence | T1098.004 SSH Authorized Keys | Wazuh FIM |
| Persistence | T1136.001 Local Account | Wazuh |
| Persistence | T1053.003 Cron | Wazuh FIM |
| Command and Control | T1571 Non-Standard Port, T1105 Ingress Tool Transfer | Zeek |
| Impact | T1498 Network DoS | Suricata, Zeek |
| Discovery | T1087.001 Local Account | **not detected** |
| Defense Evasion | T1070.002 Clear Linux Logs | **not detected** |

## Testing with Atomic Red Team

I ran test #1 of five host techniques from
[Atomic Red Team](https://github.com/redcanaryco/atomic-red-team) on the target:
**3 of 5 detected** (new user, SSH key added, cron job). Reading the account
files and clearing logs are not detected yet. Details
and the plan to close the two gaps are in
[`docs/coverage-report.md`](docs/coverage-report.md).

To rebuild the SPL after changing a rule:

```bash
pip install sigma-cli && sigma plugin install splunk
python scripts/build_spl.py
```

## Known shortcuts

- The two detection gaps (T1087.001, T1070.002) have a planned auditd fix that
  is not deployed yet.
- Only one SIEM. Sigma would let the same rules go to Elastic or Sentinel, but
  that has not been tried here.
- The SOC segment is a VPN overlay, not a separate firewalled network.
- Several services run as root.

## Tools

Suricata, Zeek, Wazuh, Splunk, Grafana (Infinity data source), Sigma / pySigma,
GitHub Actions, MITRE ATT&CK Navigator, Atomic Red Team, Tailscale, VMware, Azure.
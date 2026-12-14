# Detections

The Sigma files are the source. Everything in `splunk/` is generated from them by
`scripts/build_spl.py`; CI fails if the two drift apart.

```
sigma/base/          9 rules, each matches one event
sigma/correlation/   5 rules that count or order events from the base rules
pipelines/           where each log source lives in this Splunk (index, source)
splunk/              generated SPL, one file per rule
```

## Rules

| Rule | Type | Log source | ATT&CK |
|---|---|---|---|
| ssh_failed_login | base | linux / sshd (Wazuh) | T1110 |
| ssh_successful_login | base | linux / sshd (Wazuh) | T1078 |
| new_user_created | base | linux / auth (Wazuh) | T1136.001 |
| sensitive_file_modified | base | linux / file_event (Wazuh FIM) | T1098, T1548.003 |
| authorized_keys_modified | base | linux / file_event (Wazuh FIM) | T1098.004 |
| cron_file_modified | base | linux / file_event (Wazuh FIM) | T1053.003 |
| web_404_response | base | zeek / http | T1595 |
| attack_tool_useragent | base | zeek / http | T1190, T1595.002 |
| connection_unexpected_port | base | zeek / conn | T1571 |
| ssh_brute_force | event_count, 5 in 1 min | | T1110 |
| password_spraying | value_count, 5 users in 10 min | | T1110.003 |
| web_content_discovery | event_count, 30 in 1 min | | T1595.003 |
| brute_force_then_success | temporal_ordered, 10 min | | T1110, T1078 |
| recon_then_bruteforce | temporal_ordered, 15 min | | T1595, T1110 |

## Field names

The rules use common names (`src_ip`, `dest_ip`, `dest_port`, `user`,
`file_path`). Splunk produces them with the `FIELDALIAS` entries in
`configs/SIEM/splunk/props.conf` (for example Zeek `id.orig_h` and Wazuh
`data.srcip` both become `src_ip`). Without those aliases the correlations have
nothing to group on.

## Known limits of the generated SPL

- pySigma turns `timespan` into `bin _time span=...`, i.e. fixed buckets. Five
  failures split across two one-minute buckets (3 + 2) are not counted as a brute
  force. A sliding window fixes it but has to be written by hand: see
  `splunk_manual/ssh_brute_force_sliding.spl`.
- The SSH rules are keyword searches (`"Failed password"`), so they only work on
  the raw Wazuh alert text, not on a parsed field.

## Rebuild

```bash
pip install sigma-cli
sigma plugin install splunk

sigma check detections/sigma/      # needs internet for the ATT&CK tag check
python scripts/build_spl.py        # rewrites detections/splunk/
```

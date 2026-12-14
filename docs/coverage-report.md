# Detection Coverage Report (Atomic Red Team)

Purple-team validation: I ran small, single-technique tests from
[Atomic Red Team](https://github.com/redcanaryco/atomic-red-team) against the
Ubuntu target and checked whether the SOC detected each one in Splunk. Host
techniques were tested with atomics; the network ones (scan, web attack) were
tested by hand in the attack scenarios of the report (Chapter 8).

## Results

| Technique | Atomic | Detected? | Sensor | Delay | Notes |
|---|---|---|---|---|---|
| T1136.001 Create Local Account | #1 | ✅ | Wazuh | 1 s | built-in rule 5902 (new user) |
| T1098.004 SSH Authorized Keys | #1 | ✅ | Wazuh FIM | 1 s | rule 100103 (authorized_keys) |
| T1053.003 Cron | #1 | ✅ | Wazuh FIM | 2 s | FIM event under /var/spool/cron (Sigma rule `cron_file_modified` added since) |
| T1087.001 Account Discovery | #1 | ❌ | — | — | reading /etc/passwd not alerted |
| T1070.002 Clear Linux Logs | #1 | ❌ | — | — | log truncation not alerted |

**Result: 3 of 5 detected.**

## How I verified 

For each test I noted the time, ran the atomic, then searched Splunk over the
last 15 minutes. For the create-account test:

```
index=hids_wazuh rule.description="*user*"
| table _time, rule.id, rule.description, data.srcuser
```

## Gaps and how I'd close them

- **T1087.001 : Account Discovery (Local Account).** Reads of `/etc/passwd` and
  `/etc/shadow`, and enumeration commands such as `id` or `getent`, currently
  generate no alert. The proposed fix is an auditd rule that records access to
  these files by interactive users (`auid>=1000`), matched by a low-severity
  Wazuh rule. Because legitimate activity also reads these files, this signal
  is meant to feed correlation rules rather than raise a standalone alert.
- **T1070.002 : Indicator Removal: Clear Linux or Mac System Logs.** Truncating
  or deleting files under `/var/log` is not detected. The proposed fix is an
  auditd rule that records writes, truncations and deletions in `/var/log` by
  interactive users, matched by a high-severity Wazuh rule. Log tampering by a
  user account is rare in normal operation and is a strong sign of an intruder
  covering their tracks, so it warrants an immediate alert.

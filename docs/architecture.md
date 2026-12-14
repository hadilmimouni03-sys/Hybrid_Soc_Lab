# Architecture

The lab is split in two halves joined by a VPN: the monitored network runs
locally in VMware, and the SOC back-end (SIEM + dashboards) runs in Azure.

## Machines

| Machine | Where | Address | Role |
|---|---|---|---|
| Kali | VMware | `192.168.10.10` | Attacker |
| Ubuntu target | VMware | `192.168.10.20` | Victim; runs the Wazuh agent |
| NIDS probe | VMware | *no IP* (ens33) | Passive Suricata + Zeek sensor |
| Splunk | Azure | `172.16.0.4` / `100.100.20.30` | SIEM: indexes + saved alerts |
| Wazuh + Grafana | Azure | `172.16.0.5` / `100.100.20.10` | HIDS manager + dashboards |

The two addresses on the Azure VMs are the Azure private IP and the Tailscale
(VPN overlay) IP.

## The passive probe

The NIDS probe deliberately has no IP address. Its interface (`ens33`) sits
on a mirrored/span port and only listens. Because it never sends a packet, an
attacker scanning the network can't see it or attack it.Suricata and Zeek both read from that interface.

## Data flow

![Network and security architecture](../assets/network_architecture.webp)

| From | To | Port | Path |
|---|---|---|---|
| Wazuh agent (target) | Wazuh manager | 1514 (1515 to enrol) | VPN |
| Forwarder on the probe (eve.json, Zeek logs) | Splunk | 9997 | VPN |
| Forwarder on the Wazuh manager (alerts.json) | Splunk | 9997 | Azure VNet |
| Grafana | Splunk REST API | 8089 | Azure VNet |

## The VPN "SOC segment"

A real SOC usually lives on its own locked-down network segment. Ie couldn't build that physically across
local + cloud, so a **Tailscale** overlay (`100.100.20.0/24`) stands in for it:
the agent and the probe's forwarder reach the Azure servers over the VPN, as if
they were on that dedicated segment. The transport is different but the traffic
separation is the same: attack traffic stays on 192.168.10.0/24, collection
traffic goes over the tunnel.
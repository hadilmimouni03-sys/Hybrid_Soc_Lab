# Zeek detections mapped to MITRE ATT&CK
@load base/frameworks/notice
@load base/protocols/http
@load protocols/ssh/detect-bruteforcing

module MITRE_ATTACK;

export {
    redef enum Notice::Type += {
        T1046_Port_Scan,
        T1190_Web_Attack,
        T1105_Tool_Download,
        T1571_Unexpected_Port,
	T1110_SSH_Brute_Force
    };
}

const target = 192.168.10.20;
const allowed_ports: set[port] = { 22/tcp, 80/tcp };

const attack_pattern = /union.*select|\.\.\/|<script|\/etc\/passwd/;

const tool_pattern = /\.(sh|py|pl|elf|exe|bin)$/;


# ---------- T1110 Brute Force (Credential Access) ----------
redef SSH::password_guesses_limit = 5;


# ---------- T1046 Network Service Discovery (Discovery) ----------

global refused: table[addr] of count &default=0 &write_expire=1min;

event connection_rejected(c: connection)
    {
    local src = c$id$orig_h;
    refused[src] = refused[src] + 1;

    if ( refused[src] == 20 )
        NOTICE([$note=T1046_Port_Scan, $conn=c,
                $msg=fmt("[MITRE T1046] Port scan: %s was refused 20 times in 1 minute", src)]);
    }


# ---------- T1190 and T1105 ----------
event http_request(c: connection, method: string, original_URI: string, unescaped_URI: string, version: string)
    {
    local uri = to_lower(unescaped_URI);

    # T1190 Exploit Public-Facing Application (Initial Access)
    if ( c$id$resp_h == target && attack_pattern in uri )
        NOTICE([$note=T1190_Web_Attack, $conn=c,
                $msg=fmt("[MITRE T1190] Web attack from %s: %s", c$id$orig_h, unescaped_URI),
                $identifier=cat(c$id$orig_h), $suppress_for=1min]);

    # T1105 Ingress Tool Transfer (Command and Control)
    if ( c$id$orig_h == target && tool_pattern in uri )
        NOTICE([$note=T1105_Tool_Download, $conn=c,
                $msg=fmt("[MITRE T1105] The target downloaded a tool/script from %s: %s", c$id$resp_h, unescaped_URI)]);
    }


# ---------- T1571 Non-Standard Port (Command and Control) ----------
event connection_established(c: connection)
    {
    if ( c$id$resp_h == target && c$id$resp_p !in allowed_ports )
        NOTICE([$note=T1571_Unexpected_Port, $conn=c,
                $msg=fmt("[MITRE T1571] %s connected to unexpected port %s on the target", c$id$orig_h, c$id$resp_p)]);
    }
# ---------- T1110 Brute Force (Credential Access) , counting SSH connections ----------
global ssh_conns: table[addr] of count &default=0 &create_expire=5min;

event connection_established(c: connection)
    {
    if ( c$id$resp_h != target || c$id$resp_p != 22/tcp )
        return;

    local src = c$id$orig_h;
    ssh_conns[src] = ssh_conns[src] + 1;

    if ( ssh_conns[src] == 5 )
        NOTICE([$note=T1110_SSH_Brute_Force, $conn=c,
                $msg=fmt("[MITRE T1110] Possible SSH brute force: %s opened 5 SSH connections to the target in 5 minutes", src)]);
    }

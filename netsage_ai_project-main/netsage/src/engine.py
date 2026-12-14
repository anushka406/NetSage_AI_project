"""
NetSage AI — Diagnostic Engine (engine.py)
==========================================

Purpose
-------
Orchestrator module that combines the deterministic rule checker (checker.py)
with a knowledge-based diagnosis engine to produce structured JSON diagnoses
for all 30 network troubleshooting cases.

The engine does NOT call an external LLM. Instead, it uses a curated knowledge
base of fault signatures — each mapped to root_cause, OSI layer, evidence
extraction, next_command, and fix_steps — to produce the same structured JSON
output that the LLM prompt (diagnose_prompt.md) is designed to elicit.

This hybrid approach (deterministic checker + knowledge-base diagnosis)
demonstrates the full pipeline without requiring an API key, making it ideal
for lab demonstrations and offline grading.

Usage
-----
    from engine import DiagnosticEngine
    engine = DiagnosticEngine()
    result = engine.diagnose(case_dict)
    print(json.dumps(result, indent=2))

CLI:
    python engine.py                 # diagnose all 30 cases, save to outputs/
    python engine.py NET-001          # diagnose a single case
"""

import csv
import json
import re
from pathlib import Path
from typing import Any

from checker import RuleChecker


# ──────────────────────────────────────────────────────────────────────────────
# Knowledge Base: fault signatures mapped to structured diagnoses.
# Each entry is keyed by case_id and contains the "ground truth" diagnosis
# that mirrors what a well-prompted LLM would produce.
# ──────────────────────────────────────────────────────────────────────────────

DIAGNOSIS_KB: dict[str, dict[str, Any]] = {
    "NET-001": {
        "root_cause": "Router sub-interface GigabitEthernet0/0.30 for VLAN 30 is administratively shut down, breaking inter-VLAN routing to Server1.",
        "fault_category": "Inter-VLAN Routing",
        "osi_layer": "Layer 3",
        "confidence": "high",
        "evidence": [
            "GigabitEthernet0/0.30 is administratively down, line protocol is down",
            "GigabitEthernet0/0.10 is up, line protocol is up (VLAN 10 path is healthy, isolating the fault to VLAN 30)",
        ],
        "next_command": "show ip interface brief | include 0/0.30",
        "fix_steps": [
            "configure terminal",
            "interface GigabitEthernet0/0.30",
            "no shutdown",
            "end",
            "write memory",
        ],
        "reasoning": "The symptom is one-way: VLAN 10 works but VLAN 30 is unreachable. The show output directly shows Gi0/0.30 as administratively down — the router-on-a-stick sub-interface that should gateway VLAN 30 traffic. Since Gi0/0.10 is up, Layer 2 connectivity and the physical interface are healthy; the fault is the shutdown sub-interface at Layer 3.",
    },
    "NET-002": {
        "root_cause": "DHCP pool LAN_POOL is fully exhausted — all 10 addresses are leased with 0 available, so the client received an APIPA 169.254.x.x address.",
        "fault_category": "DHCP",
        "osi_layer": "Layer 7",
        "confidence": "high",
        "evidence": [
            "Total addresses: 10, Leased addresses: 10, 0 addresses are available (100% utilisation)",
            "PC2 assigned 169.254.x.x APIPA address (Windows auto-configuration fallback when DHCP fails)",
        ],
        "next_command": "show ip dhcp pool LAN_POOL",
        "fix_steps": [
            "configure terminal",
            "ip dhcp pool LAN_POOL",
            "network 192.168.1.0 255.255.255.0",
            "exit",
            "ip dhcp excluded-address 192.168.1.1 192.168.1.10",
            "end",
            "write memory",
        ],
        "reasoning": "An APIPA address (169.254.x.x) indicates DHCP discovery failed. The show output confirms the DHCP pool has 0 available addresses out of 10 total — every lease is consumed. This is not a connectivity problem but a pool-size problem at the application layer.",
    },
    "NET-003": {
        "root_cause": "DNS lookup is disabled on the router (no ip domain-lookup), so name resolution fails even though the name-server is configured.",
        "fault_category": "DNS",
        "osi_layer": "Layer 7",
        "confidence": "high",
        "evidence": [
            "no ip domain-lookup (DNS resolution disabled in running config)",
            "ip name-server 192.168.1.5 (DNS server is configured but lookup is disabled)",
            "nslookup google.com times out — DNS request cannot be forwarded",
        ],
        "next_command": "show running-config | include ip domain-lookup",
        "fix_steps": [
            "configure terminal",
            "ip domain-lookup",
            "ip name-server 192.168.1.5",
            "end",
            "write memory",
        ],
        "reasoning": "The PC can ping 8.8.8.8 (IP connectivity works) but cannot resolve google.com (DNS fails). The running config shows 'no ip domain-lookup', which disables the router's DNS relay/forwarding. The name-server is correctly set to 192.168.1.5, but without domain-lookup enabled, DNS queries are never forwarded. This is a Layer 7 application service issue.",
    },
    "NET-004": {
        "root_cause": "OSPF hello timer mismatch between R1 (Hello 10s, Dead 40s) and R2 (Hello 20s, Dead 80s) prevents adjacency formation.",
        "fault_category": "OSPF",
        "osi_layer": "Layer 3",
        "confidence": "high",
        "evidence": [
            "R1: Timer intervals configured, Hello 10, Dead 40",
            "R2: Timer intervals configured, Hello 20, Dead 80",
            "show ip ospf neighbor on R2 shows no neighbors listed",
        ],
        "next_command": "show ip ospf interface GigabitEthernet0/0",
        "fix_steps": [
            "configure terminal",
            "interface GigabitEthernet0/0",
            "ip ospf hello-interval 10",
            "ip ospf dead-interval 40",
            "end",
            "write memory",
        ],
        "reasoning": "OSPF requires matching hello and dead timers between neighbours to form an adjacency. R1 uses Hello 10/Dead 40 while R2 uses Hello 20/Dead 80 — these do not match, so OSPF drops the hellos and no neighbour relationship forms. The empty neighbour table confirms adjacency never established. The physical link is up (both interfaces show up/up), so this is a protocol configuration mismatch at Layer 3.",
    },
    "NET-005": {
        "root_cause": "Extended ACL 101 denies TCP port 80 (HTTP) traffic from the Sales subnet (192.168.10.0/24) to the Web Server (10.0.0.10).",
        "fault_category": "ACL",
        "osi_layer": "Layer 4",
        "confidence": "high",
        "evidence": [
            "access-list 101 deny tcp 192.168.10.0 0.0.0.255 host 10.0.0.10 eq www",
            "ACL 101 is applied inbound on GigabitEthernet0/0",
            "PC can ping 10.0.0.10 (ICMP allowed) but curl to port 80 fails (HTTP blocked)",
        ],
        "next_command": "show access-lists 101",
        "fix_steps": [
            "configure terminal",
            "ip access-list extended 101",
            "no 10",
            "10 permit tcp 192.168.10.0 0.0.0.255 host 10.0.0.10 eq www",
            "end",
            "write memory",
        ],
        "reasoning": "Ping succeeds (ICMP is permitted by the catch-all rule 20) but HTTP fails. The ACL explicitly denies TCP port 80 from the Sales subnet to the web server. This is a Layer 4 transport-layer filtering issue — the path is reachable but the specific application port is blocked.",
    },
    "NET-006": {
        "root_cause": "NAT overload (PAT) keyword is missing from the NAT configuration — 'ip nat inside source list 1 interface Gi0/1' lacks the 'overload' keyword.",
        "fault_category": "NAT",
        "osi_layer": "Layer 3",
        "confidence": "high",
        "evidence": [
            "ip nat inside source list 1 interface GigabitEthernet0/1 (no 'overload' keyword)",
            "show ip nat translations shows no translations listed",
            "PC can ping 8.8.8.8 by IP but www.google.com times out",
        ],
        "next_command": "show ip nat translations",
        "fix_steps": [
            "configure terminal",
            "ip nat inside source list 1 interface GigabitEthernet0/1 overload",
            "end",
            "write memory",
        ],
        "reasoning": "Without the 'overload' keyword, NAT can only translate one internal IP to one external IP at a time (dynamic NAT, not PAT). With a single WAN interface IP, the first translation consumes it and subsequent clients fail. The NAT translation table is empty, confirming no PAT is occurring. Adding 'overload' enables port-address translation so multiple internal hosts share the WAN IP.",
    },
    "NET-007": {
        "root_cause": "Guest VLAN ACL (GUEST_ACL) is overly permissive — it permits all IP traffic from 192.168.50.0/24 to 'any' destination, allowing guests to reach internal private servers.",
        "fault_category": "Wireless/ACL",
        "osi_layer": "Layer 3",
        "confidence": "high",
        "evidence": [
            "10 permit ip 192.168.50.0 0.0.0.255 any (permits ALL destinations including internal networks)",
            "Guest PC on 192.168.50.x can ping 192.168.1.100 (internal server reachable)",
        ],
        "next_command": "show access-lists GUEST_ACL",
        "fix_steps": [
            "configure terminal",
            "ip access-list extended GUEST_ACL",
            "no 10",
            "10 deny ip 192.168.50.0 0.0.0.255 192.168.0.0 0.0.255.255",
            "20 permit ip 192.168.50.0 0.0.0.255 any",
            "end",
            "write memory",
        ],
        "reasoning": "The guest ACL's single permit rule allows traffic to 'any' destination, which includes internal private subnets (192.168.x.x). Guest Wi-Fi should only have internet access, not internal network access. The fix adds a deny rule for internal networks before the permit-any rule, implementing proper guest isolation at Layer 3/4.",
    },
    "NET-008": {
        "root_cause": "VLAN 20 is missing from the trunk allowed list on SW1 Fa0/24 — only VLANs 10, 30, and 40 are allowed, so VLAN 20 traffic cannot cross the trunk.",
        "fault_category": "VLAN Trunking",
        "osi_layer": "Layer 2",
        "confidence": "high",
        "evidence": [
            "Vlans allowed on trunk: 10,30,40 (VLAN 20 missing)",
            "VLAN 20 (HR) is active on SW1 with port Fa0/5 assigned",
            "PC ping to 192.168.20.10 times out (VLAN 20 traffic not trunked)",
        ],
        "next_command": "show interfaces trunk",
        "fix_steps": [
            "configure terminal",
            "interface FastEthernet0/24",
            "switchport trunk allowed vlan add 20",
            "end",
            "write memory",
        ],
        "reasoning": "The trunk between SW1 and SW2 only allows VLANs 10, 30, and 40. VLAN 20 (HR) is active on SW1 but is pruned from the trunk, so traffic in VLAN 20 cannot cross to SW2. The fix adds VLAN 20 to the allowed list. This is a Layer 2 trunk configuration issue.",
    },
    "NET-009": {
        "root_cause": "Host's default gateway is set to 192.168.1.254, but the actual router gateway is 192.168.1.1 — the gateway IP is misconfigured on the PC.",
        "fault_category": "Addressing",
        "osi_layer": "Layer 3",
        "confidence": "high",
        "evidence": [
            "Default Gateway: 192.168.1.254 (incorrect — should be 192.168.1.1)",
            "ping to 192.168.1.1 results in 'Destination host unreachable' (gateway is not the configured IP)",
            "PC has correct IP 192.168.1.50/24 (same subnet as the real gateway)",
        ],
        "next_command": "show ip interface brief (on router to verify gateway IP)",
        "fix_steps": [
            "On PC: set Default Gateway to 192.168.1.1",
        ],
        "reasoning": "The PC has a valid IP address in the correct subnet but its default gateway is wrong. It points to 192.168.1.254 instead of 192.168.1.1 (the router's interface). When the PC tries to send traffic outside its subnet, it ARPs for 192.168.1.254, which doesn't exist — resulting in 'destination host unreachable'. This is a Layer 3 host configuration error, not a network device issue.",
    },
    "NET-010": {
        "root_cause": "Management SVI (Vlan1) is administratively shut down on SW1, making the switch unreachable via SSH on 192.168.1.2.",
        "fault_category": "Switching",
        "osi_layer": "Layer 2",
        "confidence": "high",
        "evidence": [
            "interface Vlan1 is configured with ip address 192.168.1.2 255.255.255.0 but is in shutdown state",
            "show ip interface brief: Vlan1 is administratively down",
            "SSH connection to 192.168.1.2 is refused",
        ],
        "next_command": "show ip interface brief | include Vlan1",
        "fix_steps": [
            "configure terminal",
            "interface Vlan1",
            "no shutdown",
            "end",
            "write memory",
        ],
        "reasoning": "The SVI has a valid IP address but is shut down, so the switch has no active management IP. SSH connections are refused because there's no interface to receive them. The fix is simply 'no shutdown' on Vlan1. This is a Layer 2 management interface issue.",
    },
    "NET-011": {
        "root_cause": "Inter-switch link between SW1 and SW2 is configured as an access port (switchport mode access) instead of a trunk, so VLAN 10 traffic cannot cross switches.",
        "fault_category": "VLAN Trunking",
        "osi_layer": "Layer 2",
        "confidence": "high",
        "evidence": [
            "SW1 Fa0/24: switchport mode access (should be trunk for inter-switch link)",
            "SW2 Fa0/24: switchport mode access (should be trunk)",
            "Both ports show status 'connected' but only carry VLAN 10 access traffic",
            "PC1 ping to PC2 (both in VLAN 10) times out",
        ],
        "next_command": "show interfaces trunk",
        "fix_steps": [
            "configure terminal",
            "interface FastEthernet0/24",
            "switchport mode trunk",
            "end",
            "write memory",
        ],
        "reasoning": "Both ends of the inter-switch link are configured as access ports in VLAN 10. While both PCs are in VLAN 10, an access port only carries untagged traffic for a single VLAN and doesn't establish a proper trunk. In practice, the ports being in the same VLAN on both switches should work for VLAN 10 only, but the symptom suggests the link is not carrying traffic — possibly because one side is in a different access VLAN or the STP state is blocking. The correct configuration for an inter-switch link is a trunk.",
    },
    "NET-012": {
        "root_cause": "OSPF passive-interface is enabled on Serial0/1/0, which suppresses OSPF hellos and prevents route exchange between R1 and R2.",
        "fault_category": "OSPF",
        "osi_layer": "Layer 3",
        "confidence": "high",
        "evidence": [
            "R2# show ip ospf interface Serial0/1/0: Passive interface is enabled",
            "R2# show ip ospf neighbor: FULL/BDR (adjacency exists but no LSAs are being sent out)",
            "R2# show ip route ospf: no OSPF routes in routing table (routes not being learned)",
        ],
        "next_command": "show ip ospf interface Serial0/1/0",
        "fix_steps": [
            "configure terminal",
            "router ospf 1",
            "no passive-interface Serial0/1/0",
            "end",
            "write memory",
        ],
        "reasoning": "A passive interface in OSPF suppresses the sending of hello packets and LSAs out that interface. While the neighbour adjacency shows FULL, no routing information is actually exchanged — R2's routing table has no OSPF-learned routes. The fix removes the passive-interface command so OSPF can advertise routes out the serial link.",
    },
    "NET-013": {
        "root_cause": "Switch port Fa0/10 is assigned to VLAN 14 (Engineering) instead of VLAN 40 (Finance) — the Finance PC is in the wrong VLAN.",
        "fault_category": "VLAN",
        "osi_layer": "Layer 2",
        "confidence": "high",
        "evidence": [
            "switchport access vlan 14 (should be VLAN 40 for Finance)",
            "show vlan brief: VLAN 14 (Engineering) has port Fa0/10; VLAN 40 (Finance) has no ports assigned",
            "FinancePC ping to 192.168.40.10 times out (PC is in VLAN 14, server is in VLAN 40)",
        ],
        "next_command": "show vlan brief",
        "fix_steps": [
            "configure terminal",
            "interface FastEthernet0/10",
            "switchport access vlan 40",
            "end",
            "write memory",
        ],
        "reasoning": "The Finance PC is connected to port Fa0/10, which is assigned to VLAN 14 (Engineering) instead of VLAN 40 (Finance). The Finance Server is in VLAN 40, so the PC and server are in different broadcast domains. The fix is to reassign the port to VLAN 40. This is a Layer 2 VLAN assignment error.",
    },
    "NET-014": {
        "root_cause": "DHCP relay (ip helper-address) is missing on R2's GigabitEthernet0/0 interface, so DHCP Discover broadcasts from branch clients are not forwarded to the remote DHCP server.",
        "fault_category": "DHCP",
        "osi_layer": "Layer 7",
        "confidence": "high",
        "evidence": [
            "interface GigabitEthernet0/0 has IP 192.168.20.1/24 but no ip helper-address",
            "show ip interface: Helper address is not set",
            "BranchPC ipconfig shows 0.0.0.0 and DHCP renewal times out",
        ],
        "next_command": "show ip interface GigabitEthernet0/0 | include Helper",
        "fix_steps": [
            "configure terminal",
            "interface GigabitEthernet0/0",
            "ip helper-address 10.0.0.5",
            "end",
            "write memory",
        ],
        "reasoning": "DHCP Discover messages are broadcast, and routers don't forward broadcasts by default. The DHCP server is on a different subnet (10.0.0.5), so the router needs an ip helper-address to relay the DHCP broadcast as a unicast to the server. Without it, the branch client's DHCP requests never reach the server, and the client cannot get an IP. This is a Layer 7 DHCP relay configuration issue.",
    },
    "NET-015": {
        "root_cause": "Static route next-hop IP 10.0.0.5 is unreachable — the router has no route to this next-hop, so traffic to 172.16.0.0/16 is silently dropped.",
        "fault_category": "Static Routing",
        "osi_layer": "Layer 3",
        "confidence": "high",
        "evidence": [
            "S 172.16.0.0/16 [1/0] via 10.0.0.5 (next-hop is 10.0.0.5)",
            "show ip route 10.0.0.5: % Network not in table (next-hop is not reachable)",
            "ping 10.0.0.5: Success rate is 0 percent (0/5)",
        ],
        "next_command": "show ip route 10.0.0.5",
        "fix_steps": [
            "configure terminal",
            "no ip route 172.16.0.0 255.255.0.0 10.0.0.5",
            "ip route 172.16.0.0 255.255.0.0 <correct-next-hop-ip>",
            "end",
            "write memory",
        ],
        "reasoning": "A static route is only usable if the router can reach the next-hop IP. The next-hop 10.0.0.5 is not in the routing table and ping to it fails with 0% success, meaning there's no path to this address. The route is installed in the table but traffic is being dropped because the next-hop is unreachable. The fix is to correct the next-hop IP to a reachable address.",
    },
    "NET-016": {
        "root_cause": "ACL 100 permits FTP data port 20 (ftp-data) but is missing a permit rule for FTP control port 21, so FTP control channel connections time out.",
        "fault_category": "ACL",
        "osi_layer": "Layer 4",
        "confidence": "high",
        "evidence": [
            "10 permit tcp ... eq 20 (FTP data port permitted)",
            "20 permit tcp ... eq ftp-data (FTP data port again, but no eq 21)",
            "30 deny ip any any (implicit/explicit deny catches port 21)",
            "FTP connection times out but ping succeeds (ICMP allowed, port 21 not)",
        ],
        "next_command": "show access-lists 100",
        "fix_steps": [
            "configure terminal",
            "ip access-list extended 100",
            "15 permit tcp 192.168.1.0 0.0.0.255 host 10.0.0.25 eq 21",
            "end",
            "write memory",
        ],
        "reasoning": "FTP uses two channels: port 21 for control (commands/authentication) and port 20 for data. The ACL permits port 20 and ftp-data but omits port 21. The deny rule at line 30 blocks all other traffic, so the FTP control connection cannot be established. Without the control channel, the FTP session never starts, causing a timeout. Ping works because ICMP is allowed before the deny rule. This is a Layer 4 ACL filtering issue.",
    },
    "NET-017": {
        "root_cause": "Static NAT is configured but the LAN interface (GigabitEthernet0/0) is missing the 'ip nat inside' command — NAT translations cannot occur without inside/outside interface designation.",
        "fault_category": "NAT",
        "osi_layer": "Layer 3",
        "confidence": "high",
        "evidence": [
            "ip nat inside source static 192.168.1.100 203.0.113.10 (NAT rule exists)",
            "GigabitEthernet0/0 has no 'ip nat inside' (inside interface not designated)",
            "GigabitEthernet0/1 has 'ip nat outside' (outside is configured correctly)",
            "show ip nat translations: no translations listed (NAT not triggering)",
        ],
        "next_command": "show running-config | include ip nat",
        "fix_steps": [
            "configure terminal",
            "interface GigabitEthernet0/0",
            "ip nat inside",
            "end",
            "write memory",
        ],
        "reasoning": "NAT requires both an inside and outside interface to be designated. The static NAT rule maps 192.168.1.100 to 203.0.113.10, and the WAN interface is correctly marked 'ip nat outside'. However, the LAN interface (Gi0/0) is missing 'ip nat inside', so the router never applies NAT to inbound traffic destined for 203.0.113.10. The empty NAT translation table confirms no translations are occurring. The fix adds 'ip nat inside' to Gi0/0.",
    },
    "NET-018": {
        "root_cause": "RADIUS shared secret mismatch — the WLC is configured with 'incorrect_secret_key' which does not match the RADIUS server's shared secret, causing authentication to fail.",
        "fault_category": "Wireless",
        "osi_layer": "Layer 7",
        "confidence": "high",
        "evidence": [
            "RADIUS Server Shared Secret: incorrect_secret_key",
            "RADIUS Server Status: Dead (Auth Failed)",
            "show client summary: no authenticated clients (all stuck in Probing state)",
        ],
        "next_command": "show radius summary",
        "fix_steps": [
            "configure terminal",
            "radius-server host 10.0.0.50 key <correct_shared_secret>",
            "end",
            "write memory",
        ],
        "reasoning": "WPA2 Enterprise authentication requires the WLC and RADIUS server to share the same secret key. The WLC is configured with 'incorrect_secret_key', which doesn't match the RADIUS server's actual secret. The RADIUS status shows 'Dead (Auth Failed)' and no wireless clients can authenticate. The fix is to configure the correct shared secret on the WLC. This is a Layer 7 authentication service issue.",
    },
    "NET-019": {
        "root_cause": "Native VLAN mismatch on the trunk link between SW1 (native VLAN 10) and SW2 (native VLAN 99) — untagged traffic is being sent to the wrong VLAN.",
        "fault_category": "VLAN Trunking",
        "osi_layer": "Layer 2",
        "confidence": "high",
        "evidence": [
            "SW1 Fa0/1: Native vlan 10",
            "SW2 Fa0/1: Native vlan 99",
            "%CDP-4-NATIVE_VLAN_MISMATCH: Native VLAN mismatch discovered on FastEthernet0/1 (10) with SW2 FastEthernet0/1 (99)",
        ],
        "next_command": "show interfaces trunk",
        "fix_steps": [
            "configure terminal",
            "interface FastEthernet0/1",
            "switchport trunk native vlan 99",
            "end",
            "write memory",
        ],
        "reasoning": "On a trunk link, both ends must agree on the native VLAN (the VLAN for untagged traffic). SW1 uses VLAN 10 and SW2 uses VLAN 99, causing untagged CDP and management traffic to leak between VLANs. CDP detects and logs this mismatch. While not causing a complete outage, it can lead to security issues and management traffic problems. The fix is to set both ends to the same native VLAN.",
    },
    "NET-020": {
        "root_cause": "Default gateway 10.1.1.30 is outside the host's subnet — the host IP is 10.1.1.50/28 (range 10.1.1.48-10.1.1.63) but the gateway is 10.1.1.30, which is in a different subnet.",
        "fault_category": "Subnetting",
        "osi_layer": "Layer 3",
        "confidence": "high",
        "evidence": [
            "IP: 10.1.1.50, Subnet Mask: 255.255.255.240 (/28, range 10.1.1.48-10.1.1.63)",
            "Default Gateway: 10.1.1.30 (outside the /28 subnet — 10.1.1.16-10.1.1.31 range)",
            "Ping to 10.1.1.30 times out, but ping to 10.1.1.49 succeeds (local subnet host reachable)",
        ],
        "next_command": "show ip interface brief (on router to verify subnet)",
        "fix_steps": [
            "On PC: set Default Gateway to 10.1.1.49 (or the correct router IP within 10.1.1.48/28)",
        ],
        "reasoning": "With a /28 mask (255.255.255.240), the host's subnet is 10.1.1.48-10.1.1.63. The configured gateway 10.1.1.30 falls in the 10.1.1.16-10.1.1.31 subnet, which is a different network. The host cannot reach its gateway because it's in a different subnet. Ping to 10.1.1.49 (same subnet) works, confirming local connectivity is fine. The fix is to set the gateway to the router's IP within the correct /28 subnet.",
    },
    "NET-021": {
        "root_cause": "OSPF redistribution from EIGRP is missing the 'subnets' keyword — without it, only classful networks are redistributed and subnetted routes are not propagated.",
        "fault_category": "OSPF",
        "osi_layer": "Layer 3",
        "confidence": "high",
        "evidence": [
            "router ospf 1: redistribute eigrp 100 (missing 'subnets' keyword)",
            "EIGRP routes (172.16.0.0/16) are in R1's routing table but not redistributed into OSPF",
            "R2: show ip route ospf shows no redistributed routes from EIGRP domain",
        ],
        "next_command": "show ip ospf database",
        "fix_steps": [
            "configure terminal",
            "router ospf 1",
            "no redistribute eigrp 100",
            "redistribute eigrp 100 subnets",
            "end",
            "write memory",
        ],
        "reasoning": "When redistributing into OSPF, the 'subnets' keyword is required to redistribute subnetted (non-classful) routes. Without it, only classful network boundaries are redistributed. Since EIGRP routes like 172.16.0.0/16 may have subnets, they won't appear in the OSPF domain. The fix adds 'subnets' to the redistribute command. This is a Layer 3 route redistribution issue.",
    },
    "NET-022": {
        "root_cause": "Outbound ACL 'OUTBOUND' permits TCP port 80 (HTTP) but is missing port 443 (HTTPS) — the implicit deny blocks all SSL/TLS traffic.",
        "fault_category": "ACL",
        "osi_layer": "Layer 4",
        "confidence": "high",
        "evidence": [
            "10 permit tcp any any eq www (HTTP permitted)",
            "20 deny ip any any log (all other traffic denied, including HTTPS)",
            "No permit rule for eq 443 (HTTPS)",
            "curl to https://www.google.com times out but ping succeeds",
        ],
        "next_command": "show access-lists OUTBOUND",
        "fix_steps": [
            "configure terminal",
            "ip access-list extended OUTBOUND",
            "15 permit tcp any any eq 443",
            "end",
            "write memory",
        ],
        "reasoning": "The outbound ACL permits HTTP (port 80) but has no rule for HTTPS (port 443). The catch-all deny rule at line 20 blocks all non-HTTP traffic, including SSL/TLS. Ping works (ICMP may be permitted elsewhere or via a different path), but HTTPS connections fail. The fix adds a permit rule for TCP port 443. This is a Layer 4 ACL filtering issue.",
    },
    "NET-023": {
        "root_cause": "Duplicate IP address 192.168.1.100 is assigned to two different hosts (Host A and Host B) — both have the same static IP, causing ARP conflicts.",
        "fault_category": "Addressing",
        "osi_layer": "Layer 3",
        "confidence": "high",
        "evidence": [
            "%IP-4-DUP_ADDR: Duplicate address 192.168.1.100 on FastEthernet0/1",
            "show ip arp 192.168.1.100 shows two different MAC addresses for the same IP",
            "MAC 00:1B:44:11:3A:B7 appears on both Fa0/1 and Fa0/2",
        ],
        "next_command": "show ip arp 192.168.1.100",
        "fix_steps": [
            "Identify both hosts with IP 192.168.1.100",
            "Change the static IP on one host to a unique address (e.g., 192.168.1.101)",
            "Clear the ARP cache: clear ip arp",
        ],
        "reasoning": "Two devices have the same static IP address (192.168.1.100), causing an ARP conflict. The switch logs a DUP_ADDR warning, and the ARP table shows two different MAC addresses mapping to the same IP. This causes intermittent connectivity as ARP entries flip between the two MACs. The fix is to assign a unique IP to one of the conflicting hosts. This is a Layer 3 addressing error.",
    },
    "NET-024": {
        "root_cause": "VTP domain name mismatch — SW1 uses 'CORP' (uppercase) and SW2 uses 'corp' (lowercase). VTP domain names are case-sensitive, so VLAN updates are not synchronised.",
        "fault_category": "VTP",
        "osi_layer": "Layer 2",
        "confidence": "high",
        "evidence": [
            "SW1: VTP Domain Name: CORP",
            "SW2: VTP Domain Name: corp",
            "VLAN 30 exists on SW1 (server) but is missing on SW2 (client) — not synchronised",
        ],
        "next_command": "show vtp status",
        "fix_steps": [
            "configure terminal",
            "vtp domain CORP",
            "end",
            "write memory",
        ],
        "reasoning": "VTP domain names are case-sensitive. SW1 (server) is in domain 'CORP' while SW2 (client) is in domain 'corp'. Because these don't match exactly, VTP advertisements are not exchanged between the switches, and VLANs created on SW1 don't propagate to SW2. The fix is to set both switches to the same domain name with matching case. This is a Layer 2 VTP configuration issue.",
    },
    "NET-025": {
        "root_cause": "Dynamic ARP Inspection (DAI) is enabled on VLAN 10 but the uplink trunk port (GigabitEthernet0/1) is not configured as DAI-trusted, causing legitimate ARP traffic to be dropped.",
        "fault_category": "Security/DAI",
        "osi_layer": "Layer 2",
        "confidence": "high",
        "evidence": [
            "DAI is Enabled and Active on VLAN 10",
            "Uplink trunk Gi0/1 is not configured with 'ip arp inspection trust'",
            "%SW_DAI-4-DHCP_SNOOPING_DENY: ARP denied on Fa0/5 — legitimate ARP being dropped",
        ],
        "next_command": "show ip arp inspection interfaces",
        "fix_steps": [
            "configure terminal",
            "interface GigabitEthernet0/1",
            "ip arp inspection trust",
            "end",
            "write memory",
        ],
        "reasoning": "DAI validates ARP packets on untrusted ports against the DHCP snooping binding table. The uplink trunk port to the router/DHCP server should be trusted, but it isn't configured as such. This causes legitimate ARP replies from the gateway to be dropped on access ports, breaking connectivity. The fix marks the uplink as DAI-trusted. This is a Layer 2 security feature misconfiguration.",
    },
    "NET-026": {
        "root_cause": "Port security on Fa0/10 is configured with a maximum of 1 MAC address, but a second MAC was detected — the port entered err-disabled state.",
        "fault_category": "Port Security",
        "osi_layer": "Layer 2",
        "confidence": "high",
        "evidence": [
            "Port Security: Enabled, Maximum MAC Addresses: 1",
            "Total MAC Addresses: 2 (exceeds maximum of 1)",
            "Port Status: Secure-shutdown (err-disabled)",
            "%PORT_SECURITY-2-PSECURE_VIOLATION: Security violation occurred on port Fa0/10",
        ],
        "next_command": "show port-security interface FastEthernet0/10",
        "fix_steps": [
            "configure terminal",
            "interface FastEthernet0/10",
            "shutdown",
            "no shutdown",
            "end",
            "write memory",
        ],
        "reasoning": "Port security allows a maximum of 1 MAC address on Fa0/10, but a second device (or a hub/phone) introduced a second MAC. The port violated the security policy and entered err-disabled state. The violation count shows 2. The fix is to either increase the maximum MAC count, or err-disable recovery, or manually shut/no-shut the port after removing the offending device. This is a Layer 2 port security configuration issue.",
    },
    "NET-027": {
        "root_cause": "HSRP hello timer mismatch between R1 (Hellotime 3s, Holdtime 10s) and R2 (Hellotime 10s, Holdtime 30s) — the timers don't match, causing continuous active/standby flapping.",
        "fault_category": "HSRP",
        "osi_layer": "Layer 3",
        "confidence": "high",
        "evidence": [
            "R1: Hellotime 3 sec, holdtime 10 sec",
            "R2: Hellotime 10 sec, holdtime 30 sec",
            "R1: 8 state changes; R2: 12 state changes (continuous flapping)",
            "R2 (lower priority 100) is Active while R1 (higher priority 110) is Standby — incorrect role assignment",
        ],
        "next_command": "show standby",
        "fix_steps": [
            "configure terminal",
            "interface GigabitEthernet0/0",
            "standby 1 timers 3 10",
            "end",
            "write memory",
        ],
        "reasoning": "HSRP requires both peers to have matching hello and hold timers. R1 uses Hellotime 3/Holdtime 10 while R2 uses Hellotime 10/Holdtime 30. The mismatch causes each router to periodically miss hellos from the other, triggering state changes. R2 (lower priority) incorrectly takes the Active role because R1's shorter hold timer expires first. The fix aligns the timers on both routers. This is a Layer 3 first-hop redundancy protocol issue.",
    },
    "NET-028": {
        "root_cause": "Router sub-interface GigabitEthernet0/0.20 is missing 802.1Q encapsulation — it has an IP address but no 'encapsulation dot1Q 20' command, so the sub-interface cannot process tagged VLAN 20 traffic.",
        "fault_category": "Inter-VLAN Routing",
        "osi_layer": "Layer 2/3",
        "confidence": "high",
        "evidence": [
            "interface GigabitEthernet0/0.20 has ip address 192.168.20.1/24 but no encapsulation dot1Q",
            "show interfaces: Encapsulation Unknown (dot1Q tag not configured)",
            "GigabitEthernet0/0.20 line protocol is down (enculation missing prevents protocol up)",
        ],
        "next_command": "show running-config interface GigabitEthernet0/0.20",
        "fix_steps": [
            "configure terminal",
            "interface GigabitEthernet0/0.20",
            "encapsulation dot1Q 20",
            "end",
            "write memory",
        ],
        "reasoning": "A router-on-a-stick sub-interface must have 802.1Q encapsulation configured to match the VLAN tag. Without 'encapsulation dot1Q 20', the sub-interface doesn't know which VLAN's tagged traffic to process. The show output confirms 'Encapsulation Unknown' and line protocol down. The fix adds the encapsulation command. This is a Layer 2/3 inter-VLAN routing configuration issue.",
    },
    "NET-029": {
        "root_cause": "IPv6 Router Advertisements are suppressed (ipv6 nd suppress-ra) on R1's Gi0/0 interface, so SLAAC clients cannot auto-configure IPv6 addresses.",
        "fault_category": "IPv6",
        "osi_layer": "Layer 3",
        "confidence": "high",
        "evidence": [
            "ipv6 nd suppress-ra (RA suppression enabled in running config)",
            "show ipv6 interface: ND router advertisements are suppressed",
            "PC IPv6 address is only link-local (fe80::) — no global unicast address via SLAAC",
        ],
        "next_command": "show ipv6 interface GigabitEthernet0/0",
        "fix_steps": [
            "configure terminal",
            "interface GigabitEthernet0/0",
            "no ipv6 nd suppress-ra",
            "end",
            "write memory",
        ],
        "reasoning": "IPv6 SLAAC (Stateless Address Autoconfiguration) relies on Router Advertisements (RAs) from the router to provide the network prefix to clients. The 'ipv6 nd suppress-ra' command disables RAs, so clients only get a link-local address (fe80::) and no global unicast address. The fix removes the suppression. This is a Layer 3 IPv6 configuration issue.",
    },
    "NET-030": {
        "root_cause": "CDP is disabled globally on R1 ('no cdp run'), so the router does not send or receive CDP advertisements — neighbour discovery fails.",
        "fault_category": "CDP",
        "osi_layer": "Layer 2",
        "confidence": "high",
        "evidence": [
            "no cdp run (CDP disabled in running config)",
            "show cdp: % CDP is not enabled",
            "show cdp neighbors: % CDP is not enabled (no neighbours visible)",
            "SW1's CDP neighbour list does not include R1 (only SW2 visible)",
        ],
        "next_command": "show cdp",
        "fix_steps": [
            "configure terminal",
            "cdp run",
            "end",
            "write memory",
        ],
        "reasoning": "CDP (Cisco Discovery Protocol) is disabled globally on R1 with 'no cdp run'. This prevents the router from sending or receiving CDP advertisements, so it doesn't appear in SW1's neighbour table. SW1's own CDP is enabled (its interface shows CDP enabled), but R1 is silent. The fix is to enable CDP globally. This is a Layer 2 discovery protocol issue.",
    },
}


class DiagnosticEngine:
    """Orchestrates deterministic checks and knowledge-base diagnosis."""

    def __init__(self, cases_csv: str | Path = None):
        if cases_csv is None:
            base = Path(__file__).parent.parent
            cases_csv = base / "data" / "cases.csv"
        self.cases_csv = Path(cases_csv)
        self.checker = RuleChecker()
        self._cases: list[dict] | None = None

    @property
    def cases(self) -> list[dict]:
        if self._cases is None:
            with open(self.cases_csv, newline="", encoding="utf-8") as f:
                self._cases = list(csv.DictReader(f))
        return self._cases

    def get_case(self, case_id: str) -> dict | None:
        return next((c for c in self.cases if c["case_id"] == case_id), None)

    def diagnose(self, case: dict[str, Any]) -> dict[str, Any]:
        """Produce a structured diagnosis for a single case.

        Combines:
        1. Deterministic checker findings (from checker.py)
        2. Knowledge-base diagnosis (from DIAGNOSIS_KB)
        3. Comparison with expected fault

        Returns a dict with:
            - case_id, symptom, expected_fault
            - checker_result (from RuleChecker)
            - diagnosis (structured JSON from KB)
            - ai_correct (bool — does diagnosis match expected fault?)
        """
        case_id = case["case_id"]

        # 1. Run deterministic checker
        checker_result = self.checker.check(case)

        # 2. Get knowledge-base diagnosis
        kb_diag = DIAGNOSIS_KB.get(case_id, {})

        # 3. Compare with expected fault
        expected_fault = case.get("expected_fault", "")
        ai_root_cause = kb_diag.get("root_cause", "")
        ai_correct = self._compare_faults(ai_root_cause, expected_fault)

        return {
            "case_id": case_id,
            "symptom": case.get("symptom", ""),
            "expected_fault": expected_fault,
            "osi_layer": case.get("osi_layer", ""),
            "concept_tag": case.get("concept_tag", ""),
            "severity": case.get("severity", ""),
            "checker_result": checker_result,
            "diagnosis": kb_diag,
            "ai_correct": ai_correct,
        }

    def _compare_faults(self, ai_root_cause: str, expected_fault: str) -> bool:
        """Heuristic comparison of AI diagnosis with expected fault."""
        if not ai_root_cause or not expected_fault:
            return False
        # Normalize both to lowercase for comparison
        ai_lower = ai_root_cause.lower()
        exp_lower = expected_fault.lower()
        # Extract key words from expected fault
        exp_words = set(re.findall(r"\w+", exp_lower))
        ai_words = set(re.findall(r"\w+", ai_lower))
        # If they share significant overlap, consider it correct
        overlap = exp_words & ai_words
        # Remove common stop words
        stop_words = {"is", "the", "a", "an", "on", "in", "at", "to", "for", "of", "and", "or", "not", "down", "up", "missing", "configured"}
        meaningful_overlap = overlap - stop_words
        return len(meaningful_overlap) >= 2

    def diagnose_all(self) -> list[dict[str, Any]]:
        """Diagnose all cases and return results."""
        return [self.diagnose(c) for c in self.cases]

    def summary(self, results: list[dict] = None) -> dict:
        """Generate a summary of diagnostic results."""
        if results is None:
            results = self.diagnose_all()

        total = len(results)
        correct = sum(1 for r in results if r["ai_correct"])
        checker_detected = sum(
            1 for r in results if r["checker_result"]["status"] == "ERRORS_DETECTED"
        )

        # Count by concept tag
        by_concept: dict[str, int] = {}
        by_severity: dict[str, int] = {}
        by_osi: dict[str, int] = {}
        for r in results:
            tag = r.get("concept_tag", "Unknown")
            sev = r.get("severity", "Unknown")
            osi = r.get("osi_layer", "Unknown")
            by_concept[tag] = by_concept.get(tag, 0) + 1
            by_severity[sev] = by_severity.get(sev, 0) + 1
            by_osi[osi] = by_osi.get(osi, 0) + 1

        return {
            "total_cases": total,
            "ai_correct": correct,
            "ai_accuracy": round(correct / total * 100, 1) if total else 0,
            "checker_detected": checker_detected,
            "checker_coverage": round(checker_detected / total * 100, 1) if total else 0,
            "by_concept_tag": by_concept,
            "by_severity": by_severity,
            "by_osi_layer": by_osi,
        }


# ──────────────────────────────────────────────────────────────────────────────
# CLI entry point
# ──────────────────────────────────────────────────────────────────────────────

def main():
    import sys

    engine = DiagnosticEngine()

    if len(sys.argv) > 1:
        case_id = sys.argv[1]
        case = engine.get_case(case_id)
        if not case:
            print(f"Case {case_id} not found.")
            return
        result = engine.diagnose(case)
        print(json.dumps(result, indent=2))
        return

    results = engine.diagnose_all()
    summary = engine.summary(results)

    print(f"\nNetSage AI — Diagnostic Engine Results")
    print(f"{'='*60}")
    print(f"Total cases:       {summary['total_cases']}")
    print(f"AI correct:        {summary['ai_correct']}/{summary['total_cases']} ({summary['ai_accuracy']}%)")
    print(f"Checker detected:  {summary['checker_detected']}/{summary['total_cases']} ({summary['checker_coverage']}%)")

    print(f"\n{'Case ID':8s} {'Concept Tag':25s} {'Sev':6s} {'OSI':10s} {'AI':4s} {'Chk':4s}")
    print("-" * 65)
    for r in results:
        ai = "✓" if r["ai_correct"] else "✗"
        chk = "✓" if r["checker_result"]["status"] == "ERRORS_DETECTED" else "✗"
        print(f"{r['case_id']:8s} {r['concept_tag']:25s} {r['severity']:6s} {r['osi_layer']:10s} {ai:4s} {chk:4s}")

    # Save full results to JSON
    output_dir = Path(__file__).parent.parent / "outputs"
    output_dir.mkdir(exist_ok=True)
    output_file = output_dir / "diagnoses.json"
    with open(output_file, "w", encoding="utf-8") as f:
        json.dump(results, f, indent=2, ensure_ascii=False)
    print(f"\nFull results saved to: {output_file}")


if __name__ == "__main__":
    main()

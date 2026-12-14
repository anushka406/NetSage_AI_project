"""
NetSage AI — Deterministic Rule Checker (checker.py)
====================================================

Purpose
-------
Pure-Python deterministic engine that scans `show`-command output for known
configuration errors BEFORE the AI model is consulted.  It uses regular
expressions and heuristics to catch the most common Packet Tracer lab faults:

    • Interface administratively down
    • Sub-interface missing 802.1Q encapsulation
    • DHCP pool exhaustion (0 addresses available)
    • Missing DHCP relay / ip helper-address
    • DNS disabled (no ip domain-lookup)
    • OSPF hello-timer mismatch
    • OSPF passive interface on active link
    • ACL blocking specific ports (80, 443, 21)
    • NAT overload keyword missing
    • NAT inside/outside interface direction missing
    • VLAN pruned from trunk allowed list
    • Trunk link configured as access port
    • Native VLAN mismatch
    • Default gateway outside subnet / misconfigured
    • Duplicate IP address
    • VTP domain name mismatch
    • DAI trusted port missing
    • Port security violation (err-disabled)
    • HSRP timer mismatch
    • IPv6 RA suppressed
    • CDP disabled globally
    • Wrong access VLAN on switch port

Usage
-----
    from checker import RuleChecker
    checker = RuleChecker()
    result = checker.check(case_dict)
    print(result["status"])          # "ERRORS_DETECTED" or "NO_ERRORS"
    print(result["findings"])        # list of finding dicts

CLI (standalone)
----------------
    python checker.py                    # runs all 30 cases, prints summary
    python checker.py NET-001             # runs a single case
"""

import re
import csv
import json
from pathlib import Path
from typing import Any


# ──────────────────────────────────────────────────────────────────────────────
# Individual rule functions
# Each takes the raw show-output text and returns a list of Finding dicts.
# Finding = {"rule_id": str, "severity": str, "category": str,
#            "message": str, "evidence": str, "suggested_fix": str}
# ──────────────────────────────────────────────────────────────────────────────


def rule_interface_down(text: str) -> list[dict]:
    """Detect interfaces that are administratively down."""
    findings = []
    pattern = re.compile(
        r"(\S+)\s+is\s+administratively\s+down", re.IGNORECASE
    )
    for m in pattern.finditer(text):
        iface = m.group(1)
        findings.append({
            "rule_id": "IF_DOWN",
            "severity": "High",
            "category": "Switching",
            "message": f"Interface {iface} is administratively down.",
            "evidence": m.group(0),
            "suggested_fix": f"interface {iface}\n no shutdown",
        })
    return findings


def rule_missing_encapsulation(text: str) -> list[dict]:
    """Sub-interface has IP but no dot1Q encapsulation."""
    findings = []
    # look for sub-interface with IP address but no encapsulation line
    sub_pattern = re.compile(
        r"(interface\s+(GigabitEthernet|FastEthernet)\S*\.\d+).*?ip address (\S+)",
        re.IGNORECASE | re.DOTALL,
    )
    for m in sub_pattern.finditer(text):
        block = m.group(0)
        iface_name = m.group(1).replace("interface ", "").strip()
        if "encapsulation" not in block.lower():
            findings.append({
                "rule_id": "MISSING_ENCAP",
                "severity": "High",
                "category": "Inter-VLAN Routing",
                "message": f"Sub-interface {iface_name} has an IP address but is missing 802.1Q encapsulation.",
                "evidence": m.group(0)[:200],
                "suggested_fix": f"interface {iface_name}\n encapsulation dot1Q <vlan_id>",
            })
    # Also check show interfaces output for "Encapsulation Unknown"
    if re.search(r"Encapsulation\s+Unknown", text, re.IGNORECASE):
        findings.append({
            "rule_id": "MISSING_ENCAP",
            "severity": "High",
            "category": "Inter-VLAN Routing",
            "message": "Sub-interface shows 'Encapsulation Unknown' — dot1Q tag is missing.",
            "evidence": "Encapsulation Unknown",
            "suggested_fix": "encapsulation dot1Q <vlan_id>",
        })
    return findings


def rule_dhcp_pool_exhausted(text: str) -> list[dict]:
    """DHCP pool with 0 available addresses."""
    findings = []
    # Match "Leased addresses : N" and "Total addresses : M" where N == M
    # Or explicit "0 addresses are available"
    if re.search(r"0\s+addresses?\s+are\s+available", text, re.IGNORECASE):
        findings.append({
            "rule_id": "DHCP_EXHAUSTED",
            "severity": "High",
            "category": "DHCP",
            "message": "DHCP pool is exhausted — 0 addresses available.",
            "evidence": "0 addresses are available in the pool",
            "suggested_fix": "ip dhcp pool <pool-name>\n network <larger-subnet>",
        })
    leased = re.search(r"Leased\s+addresses\s*:\s*(\d+)", text, re.IGNORECASE)
    total = re.search(r"Total\s+addresses\s*:\s*(\d+)", text, re.IGNORECASE)
    if leased and total and leased.group(1) == total.group(1) and int(total.group(1)) > 0:
        # Avoid duplicate if already flagged by "0 addresses are available"
        already_flagged = any(f["rule_id"] == "DHCP_EXHAUSTED" for f in findings)
        if not already_flagged:
            findings.append({
                "rule_id": "DHCP_EXHAUSTED",
                "severity": "High",
                "category": "DHCP",
                "message": f"DHCP pool fully leased ({leased.group(1)}/{total.group(1)} addresses in use).",
                "evidence": f"Leased addresses: {leased.group(1)} / Total addresses: {total.group(1)}",
                "suggested_fix": "ip dhcp pool <pool-name>\n network <larger-subnet>",
            })
    return findings


def rule_dhcp_relay_missing(text: str) -> list[dict]:
    """Interface missing ip helper-address for DHCP relay."""
    findings = []
    if re.search(r"Helper address is not set", text, re.IGNORECASE):
        findings.append({
            "rule_id": "DHCP_RELAY",
            "severity": "High",
            "category": "DHCP",
            "message": "DHCP relay is not configured — ip helper-address is missing on this interface.",
            "evidence": "Helper address is not set",
            "suggested_fix": "interface <name>\n ip helper-address <dhcp-server-ip>",
        })
    return findings


def rule_dns_disabled(text: str) -> list[dict]:
    """DNS lookup disabled on router."""
    findings = []
    if re.search(r"no\s+ip\s+domain-lookup", text, re.IGNORECASE):
        findings.append({
            "rule_id": "DNS_DISABLED",
            "severity": "Medium",
            "category": "DNS",
            "message": "DNS lookup is disabled on the router — ip domain-lookup is off.",
            "evidence": "no ip domain-lookup",
            "suggested_fix": "configure terminal\n ip domain-lookup",
        })
    return findings


def rule_ospf_hello_mismatch(text: str) -> list[dict]:
    """OSPF hello-timer mismatch between two neighbours."""
    findings = []
    hellos = re.findall(r"Hello\s+(\d+)", text, re.IGNORECASE)
    if len(hellos) >= 2:
        unique = set(hellos)
        if len(unique) > 1:
            findings.append({
                "rule_id": "OSPF_HELLO_MISMATCH",
                "severity": "High",
                "category": "OSPF",
                "message": f"OSPF hello-timer mismatch detected: Hello values {sorted(unique)} do not match between neighbours.",
                "evidence": f"Hello timers found: {', '.join(hellos)}",
                "suggested_fix": "interface <name>\n ip ospf hello-interval <value>",
            })
    return findings


def rule_ospf_passive_interface(text: str) -> list[dict]:
    """Passive interface enabled on an active OSPF link."""
    findings = []
    if re.search(r"Passive interface is enabled", text, re.IGNORECASE):
        findings.append({
            "rule_id": "OSPF_PASSIVE",
            "severity": "High",
            "category": "OSPF",
            "message": "OSPF passive interface is enabled on an active link — LSAs are suppressed and no adjacencies form.",
            "evidence": "Passive interface is enabled",
            "suggested_fix": "router ospf <id>\n no passive-interface <iface>",
        })
    return findings


def rule_acl_blocking_port(text: str) -> list[dict]:
    """ACL denying a specific TCP port (80, 443, 21)."""
    findings = []
    port_map = {
        "80": ("HTTP/www", "acl_http", r"www|80"),
        "443": ("HTTPS/SSL", "acl_https", r"443|https"),
        "21": ("FTP control", "acl_ftp", r"21|ftp\b"),
    }
    seen_ports: set[str] = set()
    for port, (label, rid, port_regex) in port_map.items():
        pat = re.compile(
            rf"deny\s+tcp\s+\S+\s+\S+\s+(?:host\s+)?\S+\s+eq\s+(?:{port_regex})",
            re.IGNORECASE,
        )
        for m in pat.finditer(text):
            if port in seen_ports:
                continue
            seen_ports.add(port)
            findings.append({
                "rule_id": rid,
                "severity": "Medium",
                "category": "ACL",
                "message": f"ACL rule is blocking {label} traffic (port {port}).",
                "evidence": m.group(0),
                "suggested_fix": f"access-list <id> permit tcp <src> <dst> eq {port}",
            })
    # Also detect missing port in a permit list (e.g., FTP has 20/ftp-data but not 21)
    has_port_20 = bool(re.search(r"eq\s+(?:20|ftp-data)", text, re.IGNORECASE))
    has_port_21 = bool(re.search(r"eq\s+(?:21|ftp\b(?!-data))", text, re.IGNORECASE))
    if has_port_20 and not has_port_21:
        if "21" not in seen_ports:
            findings.append({
                "rule_id": "acl_ftp",
                "severity": "Medium",
                "category": "ACL",
                "message": "ACL permits FTP data port 20 (ftp-data) but is missing FTP control port 21.",
                "evidence": "eq 20 / ftp-data found, but no eq 21 permit rule",
                "suggested_fix": "access-list <id> permit tcp <src> <dst> eq 21",
            })
    return findings


def rule_nat_overload_missing(text: str) -> list[dict]:
    """NAT configured without the 'overload' keyword for PAT."""
    findings = []
    seen: set[str] = set()
    for line in text.split("\n"):
        line_stripped = line.strip()
        if re.match(
            r"ip\s+nat\s+inside\s+source\s+list\s+\S+\s+interface\s+\S+$",
            line_stripped,
            re.IGNORECASE,
        ):
            if line_stripped not in seen:
                seen.add(line_stripped)
                findings.append({
                    "rule_id": "NAT_OVERLOAD",
                    "severity": "High",
                    "category": "NAT",
                    "message": "NAT PAT/overload keyword is missing — only one internal host can be translated at a time.",
                    "evidence": line_stripped,
                    "suggested_fix": line_stripped + " overload",
                })
    return findings


def rule_nat_direction_missing(text: str) -> list[dict]:
    """Static NAT configured but interface missing 'ip nat inside'."""
    findings = []
    has_static_nat = re.search(
        r"ip\s+nat\s+inside\s+source\s+static", text, re.IGNORECASE
    )
    # Check each interface block for nat inside/outside
    iface_blocks = re.findall(
        r"(interface\s+\S+.*?)(?=interface\s+\S+|$)",
        text,
        re.DOTALL | re.IGNORECASE,
    )
    inside_found = any(re.search(r"ip\s+nat\s+inside", b, re.IGNORECASE) for b in iface_blocks)
    if has_static_nat and not inside_found:
        findings.append({
            "rule_id": "NAT_DIRECTION",
            "severity": "High",
            "category": "NAT",
            "message": "Static NAT is configured but no interface is marked 'ip nat inside' — translations will not occur.",
            "evidence": "ip nat inside source static configured, but no interface has 'ip nat inside'",
            "suggested_fix": "interface <lan-interface>\n ip nat inside",
        })
    return findings


def rule_trunk_vlan_pruned(text: str) -> list[dict]:
    """VLAN present on switch but missing from trunk allowed list."""
    findings = []
    # Find "Vlans allowed on trunk" — the VLAN list is on the NEXT line after the header
    # Format:
    #   Port        Vlans allowed on trunk
    #   Fa0/24      10,30,40
    allowed_match = re.search(
        r"Vlans\s+allowed\s+on\s+trunk\s*\n\s*\S+\s+(\S+)",
        text, re.IGNORECASE,
    )
    if allowed_match:
        allowed_vlans = allowed_match.group(1).strip()
        # Skip if it's "all" or a full range like "1-4094" or "1-1005"
        if allowed_vlans.lower() in ("all", "1-4094", "1-1005"):
            return findings
        # Make sure the captured value looks like a VLAN list (digits, commas, hyphens)
        if not re.match(r"^[\d,\-\s]+$", allowed_vlans):
            return findings
        findings.append({
            "rule_id": "TRUNK_VLAN_PRUNED",
            "severity": "Medium",
            "category": "VLAN Trunking",
            "message": f"Trunk only allows VLANs {allowed_vlans} — other VLANs may be pruned and unreachable.",
            "evidence": f"Vlans allowed on trunk: {allowed_vlans}",
            "suggested_fix": "interface <trunk-port>\n switchport trunk allowed vlan add <vlan_id>",
        })
    return findings


def rule_access_instead_of_trunk(text: str) -> list[dict]:
    """Inter-switch link configured as access port instead of trunk."""
    findings = []
    # Look for a port that should be a trunk but is set to access
    if re.search(r"switchport mode access", text, re.IGNORECASE) and re.search(
        r"trunk", text, re.IGNORECASE
    ):
        # Only flag if it's a link port (context suggests inter-switch)
        lines = text.split("\n")
        flagged = False
        for i, line in enumerate(lines):
            if "switchport mode access" in line.lower():
                context = "\n".join(lines[max(0, i-3):i+3])
                if re.search(r"(SW2|LINK|trunk|uplink)", context, re.IGNORECASE):
                    if not flagged:
                        flagged = True
                        findings.append({
                            "rule_id": "ACCESS_NOT_TRUNK",
                            "severity": "High",
                            "category": "VLAN Trunking",
                            "message": "Inter-switch link is configured as an access port instead of a trunk — VLANs cannot cross.",
                            "evidence": line.strip(),
                            "suggested_fix": "interface <port>\n switchport mode trunk",
                        })
    return findings


def rule_native_vlan_mismatch(text: str) -> list[dict]:
    """Native VLAN mismatch between two trunk ends."""
    findings = []
    if re.search(r"NATIVE_VLAN_MISMATCH", text, re.IGNORECASE) or re.search(
        r"Native VLAN mismatch", text, re.IGNORECASE
    ):
        findings.append({
            "rule_id": "NATIVE_VLAN_MISMATCH",
            "severity": "Low",
            "category": "VLAN Trunking",
            "message": "Native VLAN mismatch detected on trunk link — traffic may leak between VLANs.",
            "evidence": "NATIVE_VLAN_MISMATCH or Native VLAN mismatch in logs",
            "suggested_fix": "interface <trunk-port>\n switchport trunk native vlan <vlan_id>",
        })
    return findings


def rule_gateway_mismatch(text: str) -> list[dict]:
    """Default gateway on host does not match the router's IP."""
    findings = []
    # APIPA or gateway mismatch pattern
    if re.search(r"169\.254\.", text):
        findings.append({
            "rule_id": "APIPA_ADDR",
            "severity": "High",
            "category": "DHCP",
            "message": "Host has an APIPA address (169.254.x.x) — DHCP failed to assign an address.",
            "evidence": "169.254.x.x address detected",
            "suggested_fix": "Check DHCP server / pool / relay configuration",
        })
    return findings


def rule_gateway_unreachable(text: str) -> list[dict]:
    """Host can ping local subnet but gateway is unreachable (wrong gateway IP)."""
    findings = []
    # Detect pattern: gateway ping fails but local host ping succeeds
    gw_match = re.search(r"Default Gateway[\.:\s]*(\d+\.\d+\.\d+\.\d+)", text, re.IGNORECASE)
    if gw_match:
        gw_ip = gw_match.group(1)
        # If "ping <gw_ip>" results in timeout or "Destination host unreachable"
        ping_gw_pattern = re.compile(
            rf"ping\s+{re.escape(gw_ip)}.*?(?:Request timed out|Destination host unreachable|timed out)",
            re.IGNORECASE | re.DOTALL,
        )
        if ping_gw_pattern.search(text):
            findings.append({
                "rule_id": "GW_UNREACHABLE",
                "severity": "High",
                "category": "Addressing",
                "message": f"Default gateway {gw_ip} is unreachable from host — the gateway IP may be misconfigured.",
                "evidence": f"Default Gateway: {gw_ip}, ping to gateway failed (timed out / destination unreachable)",
                "suggested_fix": f"Set the correct default gateway IP on the host (verify with show ip interface brief on the router)",
            })
    return findings


def rule_svi_shutdown(text: str) -> list[dict]:
    """Management SVI (Vlan interface) is in shutdown state."""
    findings = []
    # Look for "interface Vlan1" ... "shutdown" in a config block
    svi_pattern = re.compile(
        r"(interface\s+Vlan\d+).*?shutdown",
        re.IGNORECASE | re.DOTALL,
    )
    if svi_pattern.search(text):
        # Also confirm with "administratively down" in ip interface brief
        if re.search(r"Vlan\d+.*administratively\s+down", text, re.IGNORECASE):
            findings.append({
                "rule_id": "SVI_SHUTDOWN",
                "severity": "Low",
                "category": "Switching",
                "message": "Management SVI is administratively shut down — the switch is unreachable via its management IP.",
                "evidence": "interface Vlan<n> ... shutdown; Vlan<n> administratively down",
                "suggested_fix": "interface Vlan<n>\n no shutdown",
            })
    return findings


def rule_wrong_access_vlan(text: str) -> list[dict]:
    """Switch port assigned to the wrong access VLAN."""
    findings = []
    # Look for switchport access vlan <N> where N doesn't match expected VLAN
    access_match = re.search(r"switchport\s+access\s+vlan\s+(\d+)", text, re.IGNORECASE)
    if access_match:
        assigned_vlan = access_match.group(1)
        # Check if the topology note mentions a different VLAN
        # Find ALL VLAN references in the text and check if any differ from the assigned VLAN
        all_vlans = re.findall(r"VLAN\s+(\d+)", text, re.IGNORECASE)
        # Also check show vlan brief for VLANs that exist but aren't assigned to the port
        different_vlans = [v for v in all_vlans if v != assigned_vlan]
        if different_vlans:
            # If there's a ping failure, it confirms the wrong VLAN is the issue
            if re.search(r"Request timed out|timed out", text, re.IGNORECASE):
                expected_vlan = different_vlans[0]
                findings.append({
                    "rule_id": "WRONG_ACCESS_VLAN",
                    "severity": "Medium",
                    "category": "VLAN",
                    "message": f"Switch port is assigned to VLAN {assigned_vlan} but should be in VLAN {expected_vlan} (topology mismatch).",
                    "evidence": f"switchport access vlan {assigned_vlan}, but topology references VLAN {expected_vlan}",
                    "suggested_fix": f"interface <port>\n switchport access vlan {expected_vlan}",
                })
    return findings


def rule_static_route_unreachable(text: str) -> list[dict]:
    """Static route next-hop IP is unreachable."""
    findings = []
    # Pattern: show ip route static shows "via <next-hop>", and ping to next-hop fails
    route_match = re.search(
        r"S\s+\S+\s+\[.*?\]\s+via\s+(\d+\.\d+\.\d+\.\d+)", text, re.IGNORECASE
    )
    if route_match:
        next_hop = route_match.group(1)
        # Check if "ping <next_hop>" shows 0% success
        ping_pattern = re.compile(
            rf"ping\s+{re.escape(next_hop)}.*?Success rate is 0 percent",
            re.IGNORECASE | re.DOTALL,
        )
        if ping_pattern.search(text):
            findings.append({
                "rule_id": "STATIC_ROUTE_UNREACHABLE",
                "severity": "High",
                "category": "Static Routing",
                "message": f"Static route next-hop {next_hop} is unreachable — traffic will be dropped (silent discard).",
                "evidence": f"ip route via {next_hop}, ping to {next_hop} shows 0% success",
                "suggested_fix": f"ip route <network> <mask> <correct-next-hop-ip>",
            })
    return findings


def rule_duplicate_ip(text: str) -> list[dict]:
    """Duplicate IP address detected."""
    findings = []
    if re.search(r"DUP_ADDR|Duplicate address", text, re.IGNORECASE):
        match = re.search(r"Duplicate address\s+(\S+)", text, re.IGNORECASE)
        ip = match.group(1) if match else "unknown"
        findings.append({
            "rule_id": "DUP_IP",
            "severity": "High",
            "category": "Addressing",
            "message": f"Duplicate IP address {ip} detected — two devices have the same IP.",
            "evidence": f"Duplicate address {ip}" if match else "DUP_ADDR log message",
            "suggested_fix": "Change the static IP on one of the conflicting devices",
        })
    return findings


def rule_vtp_domain_mismatch(text: str) -> list[dict]:
    """VTP domain name mismatch (case-sensitive) between switches."""
    findings = []
    domains = re.findall(r"VTP Domain Name\s*:\s*(\S+)", text, re.IGNORECASE)
    if len(domains) >= 2:
        if domains[0] != domains[1]:
            findings.append({
                "rule_id": "VTP_MISMATCH",
                "severity": "Medium",
                "category": "VTP",
                "message": f"VTP domain name mismatch: '{domains[0]}' vs '{domains[1]}' (case-sensitive).",
                "evidence": f"VTP domains: {domains[0]} / {domains[1]}",
                "suggested_fix": "vtp domain <correct-domain-name>",
            })
    return findings


def rule_dai_untrusted_uplink(text: str) -> list[dict]:
    """DAI enabled but uplink not trusted."""
    findings = []
    if re.search(r"DHCP_SNOOPING_DENY|ARP.*denied", text, re.IGNORECASE):
        if not re.search(r"ip\s+arp\s+inspection\s+trust", text, re.IGNORECASE):
            findings.append({
                "rule_id": "DAI_UNTRUSTED",
                "severity": "High",
                "category": "Security/DAI",
                "message": "Dynamic ARP Inspection is dropping legitimate traffic — uplink port is not DAI-trusted.",
                "evidence": "ARP denied / DHCP_SNOOPING_DENY log entry found, no 'ip arp inspection trust' on uplink",
                "suggested_fix": "interface <uplink-port>\n ip arp inspection trust",
            })
    return findings


def rule_port_security_violation(text: str) -> list[dict]:
    """Port security violation — port in err-disabled state."""
    findings = []
    if re.search(r"PSECURE_VIOLATION|err-disabled", text, re.IGNORECASE):
        findings.append({
            "rule_id": "PORT_SEC_VIOLATION",
            "severity": "Medium",
            "category": "Port Security",
            "message": "Port security violation detected — port is in err-disabled state due to MAC limit exceeded.",
            "evidence": "PSECURE_VIOLATION or err-disabled in show output",
            "suggested_fix": "interface <port>\n shutdown\n no shutdown\n (or increase maximum MAC addresses)",
        })
    return findings


def rule_hsrp_timer_mismatch(text: str) -> list[dict]:
    """HSRP hello/hold timer mismatch between peers."""
    findings = []
    hellos = re.findall(r"Hellotime\s+(\d+)\s+sec", text, re.IGNORECASE)
    if len(hellos) >= 2:
        unique = set(hellos)
        if len(unique) > 1:
            findings.append({
                "rule_id": "HSRP_TIMER_MISMATCH",
                "severity": "Medium",
                "category": "HSRP",
                "message": f"HSRP timer mismatch: Hellotime values {sorted(unique)} differ between peers.",
                "evidence": f"Hellotime values: {', '.join(hellos)} sec",
                "suggested_fix": "interface <name>\n standby <group> timers <hello> <hold>",
            })
    return findings


def rule_ipv6_ra_suppressed(text: str) -> list[dict]:
    """IPv6 Router Advertisements suppressed."""
    findings = []
    if re.search(r"suppress-ra|RA.*suppress|router advertisements are suppressed", text, re.IGNORECASE):
        findings.append({
            "rule_id": "IPV6_RA_SUPPRESSED",
            "severity": "Medium",
            "category": "IPv6",
            "message": "IPv6 Router Advertisements are suppressed — SLAAC clients cannot auto-configure.",
            "evidence": "suppress-ra / router advertisements are suppressed",
            "suggested_fix": "interface <name>\n no ipv6 nd suppress-ra",
        })
    return findings


def rule_cdp_disabled(text: str) -> list[dict]:
    """CDP disabled globally."""
    findings = []
    if re.search(r"no\s+cdp\s+run", text, re.IGNORECASE) or re.search(
        r"CDP is not enabled", text, re.IGNORECASE
    ):
        findings.append({
            "rule_id": "CDP_DISABLED",
            "severity": "Low",
            "category": "CDP",
            "message": "CDP is disabled globally — neighbour discovery will not work.",
            "evidence": "no cdp run / CDP is not enabled",
            "suggested_fix": "configure terminal\n cdp run",
        })
    return findings


def rule_apiPa_or_gateway_outside_subnet(text: str) -> list[dict]:
    """Default gateway is outside the host's subnet range."""
    findings = []
    # Extract IP, mask, and gateway
    ip_match = re.search(r"IP Address[\.:\s]*(\d+\.\d+\.\d+\.\d+)", text, re.IGNORECASE)
    mask_match = re.search(r"Subnet Mask[\.:\s]*(\d+\.\d+\.\d+\.\d+)", text, re.IGNORECASE)
    gw_match = re.search(r"(?:Default Gateway|Gateway)[\.:\s]*(\d+\.\d+\.\d+\.\d+)", text, re.IGNORECASE)

    if ip_match and mask_match and gw_match:
        ip = ip_match.group(1)
        mask = mask_match.group(1)
        gw = gw_match.group(1)

        def _ip_to_int(addr):
            parts = addr.split(".")
            return (int(parts[0]) << 24) + (int(parts[1]) << 16) + (int(parts[2]) << 8) + int(parts[3])

        def _mask_to_int(mask):
            return _ip_to_int(mask)

        ip_int = _ip_to_int(ip)
        gw_int = _ip_to_int(gw)
        mask_int = _ip_to_int(mask)

        network = ip_int & mask_int
        gw_network = gw_int & mask_int

        if network != gw_network:
            findings.append({
                "rule_id": "GW_OUTSIDE_SUBNET",
                "severity": "High",
                "category": "Subnetting",
                "message": f"Default gateway {gw} is outside the host's subnet (IP {ip}, mask {mask}).",
                "evidence": f"IP={ip}, Mask={mask}, Gateway={gw} — gateway not in subnet",
                "suggested_fix": f"Set default gateway to an IP within {ip}/{mask} subnet",
            })
    return findings


def rule_ospf_redist_missing_subnets(text: str) -> list[dict]:
    """OSPF redistribution missing the 'subnets' keyword."""
    findings = []
    if re.search(r"redistribute\s+\w+\s+\d+(?!\s+subnets)", text, re.IGNORECASE):
        # Check it's not followed by subnets
        match = re.search(r"(redistribute\s+\w+\s+\d+)(?!\s+subnets)", text, re.IGNORECASE)
        if match and "subnets" not in match.group(0).lower():
            findings.append({
                "rule_id": "OSPF_REDIST_SUBNETS",
                "severity": "Medium",
                "category": "OSPF",
                "message": "OSPF redistribution is missing the 'subnets' keyword — only classful networks will be redistributed.",
                "evidence": match.group(0),
                "suggested_fix": "router ospf <id>\n redistribute <proto> <as> subnets",
            })
    return findings


def rule_radius_mismatch(text: str) -> list[dict]:
    """RADIUS shared secret mismatch."""
    findings = []
    if re.search(r"Auth Failed|Shared secret mismatch|incorrect_secret", text, re.IGNORECASE):
        findings.append({
            "rule_id": "RADIUS_MISMATCH",
            "severity": "High",
            "category": "Wireless",
            "message": "RADIUS shared secret mismatch — wireless clients cannot authenticate.",
            "evidence": "Auth Failed / Shared secret mismatch in RADIUS status",
            "suggested_fix": "radius-server host <ip> key <correct_secret>",
        })
    return findings


def rule_acl_missing_443(text: str) -> list[dict]:
    """ACL permits port 80 but denies 443 — HTTPS blocked."""
    findings = []
    if re.search(r"eq\s+www|eq\s+80", text, re.IGNORECASE) and not re.search(
        r"eq\s+443|eq\s+https", text, re.IGNORECASE
    ):
        if re.search(r"deny\s+ip\s+any\s+any", text, re.IGNORECASE):
            findings.append({
                "rule_id": "ACL_MISSING_443",
                "severity": "Medium",
                "category": "ACL",
                "message": "ACL permits HTTP (80) but is missing HTTPS (443) — outbound SSL/TLS is blocked.",
                "evidence": "eq www/80 found, but no eq 443 permit; deny ip any any present",
                "suggested_fix": "access-list <id> permit tcp any any eq 443",
            })
    return findings


def rule_permissive_guest_acl(text: str) -> list[dict]:
    """Guest VLAN ACL is too permissive — permits access to all networks."""
    findings = []
    if re.search(r"permit\s+ip\s+192\.168\.50\.0\s+.*\s+any", text, re.IGNORECASE):
        findings.append({
            "rule_id": "GUEST_ACL_PERMISSIVE",
            "severity": "High",
            "category": "Wireless/ACL",
            "message": "Guest VLAN ACL permits traffic to 'any' destination — guests can reach internal private servers.",
            "evidence": "permit ip 192.168.50.0 ... any",
            "suggested_fix": "access-list <id> deny ip 192.168.50.0 0.0.0.255 192.168.0.0 0.0.255.255\naccess-list <id> permit ip 192.168.50.0 0.0.0.255 any",
        })
    return findings


# ──────────────────────────────────────────────────────────────────────────────
# Master checker class
# ──────────────────────────────────────────────────────────────────────────────

class RuleChecker:
    """Runs all deterministic rules against a case's show output."""

    def __init__(self):
        self.rules = [
            rule_interface_down,
            rule_missing_encapsulation,
            rule_dhcp_pool_exhausted,
            rule_dhcp_relay_missing,
            rule_dns_disabled,
            rule_ospf_hello_mismatch,
            rule_ospf_passive_interface,
            rule_acl_blocking_port,
            rule_nat_overload_missing,
            rule_nat_direction_missing,
            rule_trunk_vlan_pruned,
            rule_access_instead_of_trunk,
            rule_native_vlan_mismatch,
            rule_gateway_mismatch,
            rule_gateway_unreachable,
            rule_svi_shutdown,
            rule_wrong_access_vlan,
            rule_static_route_unreachable,
            rule_duplicate_ip,
            rule_vtp_domain_mismatch,
            rule_dai_untrusted_uplink,
            rule_port_security_violation,
            rule_hsrp_timer_mismatch,
            rule_ipv6_ra_suppressed,
            rule_cdp_disabled,
            rule_apiPa_or_gateway_outside_subnet,
            rule_ospf_redist_missing_subnets,
            rule_radius_mismatch,
            rule_acl_missing_443,
            rule_permissive_guest_acl,
        ]

    def check(self, case: dict[str, Any]) -> dict[str, Any]:
        """Run all rules against a case dict.

        Args:
            case: dict with at least 'case_id', 'show_outputs', 'symptom'.

        Returns:
            {
                "case_id": str,
                "status": "ERRORS_DETECTED" | "NO_ERRORS",
                "finding_count": int,
                "findings": [ {rule_id, severity, category, message, evidence, suggested_fix}, ... ]
            }
        """
        text = case.get("show_outputs", "") + "\n" + case.get("topology_note", "") + "\n" + case.get("symptom", "")
        all_findings: list[dict] = []
        for rule_fn in self.rules:
            try:
                findings = rule_fn(text)
                all_findings.extend(findings)
            except Exception as exc:
                # A single rule failure should not crash the entire checker
                all_findings.append({
                    "rule_id": rule_fn.__name__,
                    "severity": "Low",
                    "category": "Checker",
                    "message": f"Rule execution error: {exc}",
                    "evidence": "",
                    "suggested_fix": "",
                })
        return {
            "case_id": case.get("case_id", "UNKNOWN"),
            "status": "ERRORS_DETECTED" if all_findings else "NO_ERRORS",
            "finding_count": len(all_findings),
            "findings": all_findings,
        }


# ──────────────────────────────────────────────────────────────────────────────
# CLI entry point
# ──────────────────────────────────────────────────────────────────────────────

def _load_cases(csv_path: str | Path = None) -> list[dict]:
    if csv_path is None:
        csv_path = Path(__file__).parent.parent / "data" / "cases.csv"
    else:
        csv_path = Path(csv_path)
    with open(csv_path, newline="", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        return list(reader)


def main():
    import sys

    checker = RuleChecker()

    if len(sys.argv) > 1:
        case_id = sys.argv[1]
        cases = _load_cases()
        case = next((c for c in cases if c["case_id"] == case_id), None)
        if not case:
            print(f"Case {case_id} not found.")
            return
        result = checker.check(case)
        print(json.dumps(result, indent=2))
        return

    cases = _load_cases()
    print(f"NetSage AI Rule Checker — Running {len(cases)} cases\n{'='*60}")
    total_errors = 0
    for case in cases:
        result = checker.check(case)
        status_icon = "✗" if result["status"] == "ERRORS_DETECTED" else "✓"
        print(f"{status_icon}  {case['case_id']:8s}  {result['status']:16s}  "
              f"findings={result['finding_count']}")
        if result["status"] == "ERRORS_DETECTED":
            total_errors += result["finding_count"]
            for fnd in result["findings"]:
                print(f"     [{fnd['rule_id']}] {fnd['message']}")
    print(f"\n{'='*60}")
    print(f"Total cases: {len(cases)}  |  Cases with errors: "
          f"{sum(1 for c in cases if checker.check(c)['status'] == 'ERRORS_DETECTED')}  "
          f"|  Total findings: {total_errors}")


if __name__ == "__main__":
    main()

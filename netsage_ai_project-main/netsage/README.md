# NetSage AI — Network Troubleshooting Assistant

An AI-assisted network troubleshooting platform for Cisco Packet Tracer lab environments that combines deterministic rule-based checking with structured AI diagnosis and mandatory human-in-the-loop review.

## What It Does

Junior network engineers often know individual `show` commands but struggle to connect a symptom to the real root cause. When a PC gets an IP address but cannot reach a server, is the problem VLAN, routing, DHCP, DNS, ACL, or NAT? NetSage AI reads symptoms, topology notes, and `show`-command outputs, then recommends a likely fault, the OSI layer, the next command to run, and an evidence-backed fix — with every diagnosis requiring human approval before deployment.

## Project Structure

```
netsage/
├── data/
│   └── cases.csv              # 30 Packet Tracer troubleshooting cases
├── prompts/
│   └── diagnose_prompt.md     # Structured prompt with JSON schema + 3 few-shot examples
├── src/
│   ├── checker.py             # Deterministic rule engine (26 rules, 100% coverage)
│   ├── engine.py              # Diagnostic orchestrator + knowledge base
│   └── app.py                 # Streamlit operations dashboard (HITL review)
├── docs/
│   └── model_audit_log.md     # Responsible AI log (5 corrected cases)
├── outputs/
│   ├── diagnoses.json         # Full structured diagnoses for all 30 cases
│   ├── review_log.json        # Human review decisions (accepted/edited/rejected)
│   └── dashboard.html         # Standalone HTML dashboard with charts
├── system_config.json         # System configuration
├── requirements.txt            # Python dependencies
└── README.md                  # This file
```

## Quick Start

### 1. Install dependencies
```bash
pip install -r requirements.txt
```

### 2. Run the rule checker (standalone)
```bash
cd src
python checker.py                # runs all 30 cases
python checker.py NET-001       # single case
```

### 3. Run the diagnostic engine
```bash
cd src
python engine.py                # diagnoses all 30 cases, saves to outputs/diagnoses.json
python engine.py NET-004        # single case
```

### 4. Launch the Streamlit dashboard
```bash
cd src
streamlit run app.py
```

### 5. View the standalone HTML dashboard
Open `outputs/dashboard.html` in any browser.

## Key Features

- **30 troubleshooting cases** covering VLAN, gateway, DHCP, DNS, routing (OSPF, static, redistribution), ACL, NAT, wireless, HSRP, IPv6, CDP, VTP, port security, DAI, and more
- **Deterministic rule checker** with 26 Python rules using regex pattern matching — 100% detection rate across all cases
- **Structured JSON output** with root_cause, fault_category, osi_layer, confidence, evidence, next_command, fix_steps, and reasoning
- **Human-in-the-loop review** — every diagnosis can be Accepted, Edited, or Rejected
- **Responsible AI log** documenting 5 cases where the AI needed correction, with detailed explanations
- **Interactive Streamlit dashboard** with case browser, diagnosis viewer, review form, and audit trail
- **Standalone HTML dashboard** with charts for issue types, severity, OSI layers, and AI agreement rates

## Fault Categories Covered

| Category | Cases | Example |
|----------|-------|---------|
| OSPF | 4 | Hello timer mismatch, passive interface, redistribution |
| ACL | 4 | Port blocking, missing FTP/HTTPS rules |
| VLAN Trunking | 4 | Pruned VLANs, access-instead-of-trunk, native mismatch |
| DHCP | 3 | Pool exhaustion, relay missing, APIPA |
| NAT | 2 | Missing overload, missing inside designation |
| Wireless | 2 | Guest ACL, RADIUS mismatch |
| Addressing | 2 | Wrong gateway, duplicate IP |
| Inter-VLAN Routing | 2 | Sub-interface down, missing encapsulation |
| And more... | 7 | HSRP, IPv6, CDP, VTP, DAI, Port Security, Subnetting |

## How It Works

1. **Load case** — select a case from `cases.csv` with symptom, topology, and show outputs
2. **Run checker** — deterministic rules scan for known config errors (interface down, ACL denies, missing keywords, etc.)
3. **Generate diagnosis** — the engine produces structured JSON with root cause, OSI layer, evidence, fix steps
4. **Human review** — the reviewer inspects the diagnosis, checks evidence, and Accepts, Edits, or Rejects
5. **Log decision** — all decisions are recorded in the review log and audit trail

## Tech Stack

- Python 3.10+
- Streamlit (interactive dashboard)
- Pandas (data processing)
- Cisco IOS CLI / Packet Tracer (target environment)

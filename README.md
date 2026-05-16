# Sentinel Enterprise v5.0 - Network Discovery & Vulnerability Auditor

An advanced, Python-based automation engine designed for security engineers and auditors to perform active network asset discovery, OS fingerprinting, and vulnerability mapping.

## Key Features
* **Active Asset Discovery:** High-speed network mapping utilizing ARP/Ping scanning to discover live hosts.
* **OS Fingerprinting:** Advanced operating system detection powered by Nmap's raw packet analysis.
* **Vulnerability Assessment:** Service version detection linked with the Nmap Scripting Engine (NSE) to maps potential CVEs.
* **Automated Compliance Reporting:** Dynamically generates standardized Markdown (.md) audit reports ready for clients or IT administration.

## Technical Stack
* **Language:** Python 3
* **Core Library:** `python-nmap` (Requires Nmap installed on the host OS)
* **UI Components:** `prettytable` for dynamic terminal rendering, `colorama` for severity color-coding.

## Project Structure
```text
├── scanner.py          # Main core engine
├── README.md           # Professional portfolio documentation
└── Vulnerability_Report_*.md  # Generated compliance report samples

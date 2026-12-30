# SOC Analyst Lab Portfolio

Blue-team investigation write-ups documenting hands-on SOC lab work - alert triage, phishing and threat-actor investigation, and digital forensics - completed as part of a deliberate transition into cybersecurity from a product management background.

Each write-up focuses on **methodology and analysis**: how the investigation was approached, what was found, and how findings map to industry frameworks. The aim is to demonstrate the analytical and reporting skills a SOC analyst uses day to day.

> **Disclaimer:** All investigations documented here were carried out in controlled, educational lab environments (TryHackMe SOC Simulator and SOC learning paths). No real systems, organisations, or data are involved. Specific answer values (flags, exact indicator strings, hashes) are redacted or masked in line with the platform's terms of use - the focus is on methodology, not solutions.

---

## Write-ups

| Investigation | Environment | Focus | Key skills demonstrated |
|---|---|---|---|
| [APT28: Link to Trouble](writeups/apt28-link-to-trouble.md) | TryHackMe SOC Simulator | Threat-actor intrusion, full attack lifecycle | Log correlation, TTP attribution, ATT&CK mapping, case reporting |
| [Phishing Unfolding](writeups/phishing-unfolding.md) | TryHackMe SOC Simulator | Real-time phishing triage | Alert triage, dispositioning, IOC extraction, MTTR |
| [SOC 1 Capstone](writeups/soc1-capstone.md) | TryHackMe SOC 1 | Multi-stage intrusion DFIR | Endpoint/memory/network forensics, PowerShell deobfuscation |
| [OpenFire - Network Forensics](writeups/openfire-network-forensics.md) | CyberDefenders | PCAP analysis of an Openfire server compromise (CVE-2023-32315) | Network forensics, Wireshark, stream analysis, ATT&CK mapping |
| [NerisBot-Splunk C2 Hunt](writeups/nerisbot-splunk-c2-hunt.md) | CyberDefenders | Splunk threat hunt across Suricata/Zeek logs to trace botnet C2 | Splunk (SPL), threat hunting, log correlation VirusTotal
| [XLMRat - Malware Analysis](writeups/xlmrat-malware-analysis.md) | CyberDefenders | Multi-stage de-obfuscation of a RAT infection chain from PCAP | Malware analysis, CyberChef, de-obfuscation, VirusTotal, ATT&CK |
---

## Tools & techniques

- **SIEM / monitoring:** Splunk, Elastic Stack / Kibana
- **DFIR / analysis:** Wireshark, Volatility 3, Sysmon, Timeline Explorer, oletools, CyberChef, VirusTotal
- **Frameworks / methods:** MITRE ATT&CK, Cyber Kill Chain, 5 Ws case reporting, IOC extraction
- **Core competencies:** Alert triage & dispositioning, phishing analysis, log correlation, memory & endpoint forensics, threat-actor / TTP analysis, incident documentation

## Certifications

- TryHackMe Security Analyst Level 1 (SAL1)
- Splunk Certified Cybersecurity Defense Analyst (SPLK-5001)
- TryHackMe SOC 1 and SOC 2
- TryHackMe Ai Security
- TryHackMe Agentic Ai Security
- CompTIA CySA+ (CS0-003) - *in progress*

## Contact

- **LinkedIn:** https://www.linkedin.com/in/viditkumar17/
- **Email:** viditkumaruk@gmail.com

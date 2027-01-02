# SOC Analyst Lab Portfolio

Blue-team investigation write-ups documenting hands-on SOC lab work across alert triage, threat hunting, digital forensics, network forensics, and malware analysis - completed as part of a deliberate transition into cybersecurity from a product management background.

Each write-up focuses on **methodology and analysis**: how the investigation was approached, what was found, and how findings map to industry frameworks. The aim is to demonstrate the analytical and reporting skills a SOC analyst uses day to day, not to reproduce solutions.

> **Disclaimer:** All investigations here were carried out in controlled, educational lab environments (TryHackMe and CyberDefenders). No real systems, organisations, or data are involved. Specific answer values (flags, exact indicator strings, hashes, usernames) are redacted or masked in line with each platform's terms of use - the focus is on methodology, not solutions.

---

## Write-ups by discipline

### Alert Triage & Incident Response
| Investigation | Environment | What it demonstrates |
|---|---|---|
| [Phishing Unfolding](writeups/phishing-unfolding.md) | TryHackMe SOC Simulator | Real-time alert triage, dispositioning and analyst case reporting in Splunk - 100% true-positive rate, 6-minute MTTR |

### Threat Hunting & Threat-Actor Investigation
| Investigation | Environment | What it demonstrates |
|---|---|---|
| [APT28: Link to Trouble](writeups/apt28-link-to-trouble.md) | TryHackMe SOC Simulator | Full attack-lifecycle investigation of a simulated APT28 intrusion; log correlation and TTP attribution in Splunk, mapped to MITRE ATT&CK |
| [NerisBot](writeups/nerisbot-splunk-c2-hunt.md) | CyberDefenders | Splunk threat hunt across Suricata and Zeek logs to trace botnet C2; VirusTotal enrichment |

### Threat Intelligence
| Investigation | Environment | What it demonstrates |
|---|---|---|
| [GrabThePhisher](writeups/grabthephisher-phishing-kit.md) | CyberDefenders | Static analysis of a MetaMask phishing kit; exfiltration mechanism, IOC extraction and actor attribution |
| [3CX Supply Chain](writeups/3cx-supply-chain.md) | CyberDefenders | Threat-intel analysis of the 3CX software supply-chain compromise; DLL side-loading, VirusTotal/OSINT, Lazarus attribution |

### Digital Forensics (DFIR)
| Investigation | Environment | What it demonstrates |
|---|---|---|
| [SOC 1 Capstone](writeups/soc1-capstone.md) | TryHackMe SOC 1 | Multi-stage intrusion forensics across endpoint, memory, network and SIEM - Wireshark, Volatility 3, Sysmon, Timeline Explorer, oletools |

### Network Forensics
| Investigation | Environment | What it demonstrates |
|---|---|---|
| [OpenFire](writeups/openfire-network-forensics.md) | CyberDefenders | PCAP analysis of an Openfire server compromise (CVE-2023-32315); Wireshark stream reconstruction |
| [PoisonedCredentials](writeups/poisonedcredentials-llmnr.md) | CyberDefenders | LLMNR/NBT-NS poisoning and NTLM credential theft/reuse from PCAP; an Active Directory attack analysed in Wireshark |

### Malware Analysis
| Investigation | Environment | What it demonstrates |
|---|---|---|
| [XLMRat](writeups/xlmrat-malware-analysis.md) | CyberDefenders | Multi-stage de-obfuscation of a RAT infection chain; static payload hashing in CyberChef, VirusTotal attribution |

### Endpoint & Memory Forensics
| Investigation | Environment | What it demonstrates |
|---|---|---|
| [Ramnit](writeups/ramnit-memory-forensics.md) | CyberDefenders | Volatility 3 memory analysis to unmask a process masquerading as a Chrome installer; network IOCs, file dumping and VirusTotal attribution |

### Cloud Forensics
| Investigation | Environment | What it demonstrates |
|---|---|---|
| AWSRaid *(in progress)* | CyberDefenders | AWS CloudTrail investigation in Splunk - cloud persistence, privilege escalation and credential access |

---

## Tools & techniques

- **SIEM & monitoring:** Splunk, Elastic Stack / Kibana
- **DFIR & analysis:** Wireshark, Volatility 3, Sysmon, Timeline Explorer, oletools, CyberChef, VirusTotal
- **Network forensics & hunting:** PCAP & stream analysis, Suricata & Zeek log analysis, threat hunting, C2 identification
- **Malware analysis:** multi-stage de-obfuscation, static payload hashing, PE metadata analysis
- **Frameworks & methods:** MITRE ATT&CK, Cyber Kill Chain, 5 Ws case reporting, IOC extraction

## Certifications & Training

**Certifications**
- TryHackMe Security Analyst Level 1 (SAL1)
- Splunk Certified Cybersecurity Defense Analyst (SPLK-5001)
- CompTIA CySA+ (CS0-003) - *in progress*

**Training & learning paths**
- TryHackMe SOC Level 1 and SOC Level 2 paths
- TryHackMe AI Security and AI Agentic Security paths

## Contact

- **LinkedIn:** https://www.linkedin.com/in/viditkumar17/
- **Email:** viditkumaruk@gmail.com

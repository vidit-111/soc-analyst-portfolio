# 3CX Supply Chain - Threat Intelligence Analysis

**Environment:** CyberDefenders (Blue Team CTF) | **Category:** Threat Intelligence / Supply Chain | **Difficulty:** [add] | **Date completed:** [add your date, YYYY-MM-DD]
**Tags:** `threat-intelligence` `supply-chain` `dll-side-loading` `virustotal` `osint` `attribution` `mitre-attack`

> Educational lab exercise from CyberDefenders, based on the real, publicly-documented 3CX supply-chain attack. Narrow answer-specific values (exact timestamps, counts, and the specific evasion details) are masked in line with platform terms; the publicly-reported incident facts - the trojanized installer, the side-loading technique, and the attribution - are named as they would be in any threat-intelligence report.

---

## Scenario & objective

An organisation running the 3CX Desktop App saw antivirus begin flagging the application after a routine update, alongside degraded performance and unusual outbound traffic. The task was to work out how the trusted 3CX software came to be compromised, analyse the malicious artifacts, attribute the activity to a threat actor, and assess the scope - a threat-intelligence investigation of a software supply-chain compromise.

The defining feature of this incident is that the malware arrived inside a *legitimate, signed vendor update*. The trust placed in the 3CX installer was the attack vector, which is what makes supply-chain compromise so dangerous and so different from ordinary phishing delivery.

## Approach & data sources

- **VirusTotal** - the core of the analysis: the Details tab for file metadata, the Behavior tab and Bundled Files for the dropped DLLs, and the Capabilities / Crypto entries for the malware's anti-analysis and encryption behaviour
- **OSINT (web research)** - vendor reporting (Huntress and Qualys) for the affected-version context and, critically, the attribution
- **MITRE ATT&CK** - mapping the observed techniques to their framework IDs

No sandbox detonation was needed; VirusTotal's static behaviour data plus primary-source reporting told the whole story.

## Investigation & findings

**The compromised installer.** The starting artifact was a trojanized 3CX Desktop App MSI installer (`3CXDesktopApp-<version>.msi`, identified by its SHA256). VirusTotal confirmed broad AV detection and, on the Details tab, the MSI's build metadata.

**DLL side-loading.** The malicious behaviour was not in the MSI's visible code but in the DLLs it dropped. VirusTotal's Behavior / Bundled Files showed the installer dropping malicious DLLs - including `ffmpeg.dll` - which are loaded via **DLL side-loading**: the technique of placing a malicious DLL where a legitimate, trusted executable will load it, so the malicious code runs under the cover of signed software.

**Anti-analysis and encryption.** Examining the DLLs' VirusTotal behaviour showed deliberate evasion: anti-analysis checks against a virtualisation/sandbox environment (to avoid running inside analyst VMs), and an encryption routine used to conceal its strings/payload. These are hallmarks of a carefully-built, evasion-aware implant rather than commodity malware.

**Attribution.** This was the instructive part. Community and early vendor sources pointed at several North Korea-linked designations, and the obvious community answers were a deliberate trap. Cross-checking primary vendor reporting (Qualys, Huntress) resolved the activity to the **Lazarus Group**, the North Korea-linked actor behind the 3CX compromise.

## Questions addressed

The investigation questions worked through, with narrow answer values masked and public incident facts named:

1. Windows 3CX versions flagged as malware - `<redacted count>` (from Huntress reporting)
2. UTC creation time of the malicious `.msi` - `<redacted>` (VirusTotal Details)
3. Malicious DLLs dropped by the `.msi` - **`ffmpeg.dll`** and a second bundled DLL (VirusTotal Behavior / Bundled Files)
4. MITRE sub-technique for the `.msi`'s DLL loading - **T1574.002 (DLL Side-Loading)**
5. Threat category of the two DLLs - `<redacted>` (shown on each DLL's VT behaviour)
6. MITRE ID for the virtualisation/sandbox evasion - **T1497 (Virtualization/Sandbox Evasion)**
7. Hypervisor targeted by `ffmpeg.dll`'s anti-analysis - `<redacted>`
8. Encryption algorithm used by `ffmpeg.dll` - `<redacted>`
9. Responsible APT group - **Lazarus Group** (North Korea-linked), per Qualys/Huntress reporting

## Indicators of compromise (IOCs)

*Narrow answer-specific values masked in line with platform terms.*

| Type | Indicator | Notes |
|---|---|---|
| File | `3CXDesktopApp-<version>.msi` | Trojanized 3CX installer |
| Hash | `<msi-sha256>` | SHA256 of the trojanized MSI |
| File | `ffmpeg.dll` | Side-loaded malicious DLL |
| File | `<second-dll>` | Second bundled malicious DLL |
| Actor | Lazarus Group (North Korea-linked) | Attribution per Qualys / Huntress |

## MITRE ATT&CK mapping

| Tactic | Technique | Observed as |
|---|---|---|
| Initial Access | T1195.002 - Supply Chain Compromise: Compromise Software Supply Chain | Trojanized 3CX Desktop App installer |
| Defense Evasion | T1574.002 - Hijack Execution Flow: DLL Side-Loading | Malicious DLLs loaded by the signed application |
| Defense Evasion | T1497 - Virtualization/Sandbox Evasion | DLL anti-analysis checks against a hypervisor |
| Defense Evasion | T1027 - Obfuscated Files or Information | Encrypted strings/payload in the DLL |

## Remediation & recommendations

- **Immediate:** uninstall/quarantine the affected 3CX versions per vendor guidance; hunt for the known malicious DLL hashes and the MSI across the estate; block and investigate the associated C2 infrastructure from vendor IOC lists.
- **Detection:** alert on trusted, signed applications loading unexpected DLLs from their own directory - the side-loading signature - rather than relying only on detecting unknown executables.
- **Resilience:** treat vendor updates as a managed risk - stagger rollouts, monitor post-update behaviour, and maintain the ability to roll back quickly when an update starts behaving anomalously.

## Lessons learned

- **Supply-chain compromise turns trust into the attack vector.** The malware arrived in a legitimate, signed update, so "it came from a trusted vendor" was no assurance at all - a mindset shift that matters for how updates are monitored.
- **Side-loading hides malice inside legitimate processes.** Watching for unexpected DLLs loaded by trusted binaries is a far better detection than chasing unknown executables alone.
- **VirusTotal's Behavior tab is fast, deep static intel.** Bundled files, capabilities, and crypto data gave the full technical picture without ever detonating the sample.
- **Verify attribution against primary sources.** The obvious community answer was wrong on purpose; cross-checking vendor reporting was what landed the correct actor. Taking the first name you see is how bad attribution spreads - primary-source discipline is the real skill here.

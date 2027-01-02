# Ramnit - Memory Forensics (Volatility)

**Environment:** CyberDefenders (Blue Team CTF) | **Category:** Endpoint / Memory Forensics | **Difficulty:** Easy | **Date completed:** [add your date, YYYY-MM-DD]
**Tags:** `memory-forensics` `volatility3` `malware` `masquerading` `virustotal` `geolocation` `mitre-attack`

> Educational lab exercise from CyberDefenders. Challenge-specific answer values (the exact user path, C2 IP, city, SHA1 hash, compile timestamp, and domain) are redacted or masked in line with the platform's terms. The focus is the memory-analysis methodology and the Volatility workflow used.

---

## Scenario & objective

An IDS alerted on suspicious behaviour on a Windows workstation, and a memory dump was taken for analysis. The objective was to work the image with Volatility to identify the responsible process, establish where it ran and what it talked to, recover and hash its executable, and enrich those findings with threat intelligence (geolocation, compile time, and the associated domain).

A discipline the lab rewards, and that I kept throughout: a suspicious name is a *candidate*, not a verdict. The malware poses as a Chrome installer (`ChromeSetup`), so every lead was corroborated with path, network behaviour, and file reputation before being treated as proof.

## Environment & tools

- **Evidence:** a Windows memory image
- **Volatility 3** - installed via `pip`; plugins `windows.pstree`, `windows.netscan`, `windows.dumpfiles`
- **VirusTotal** - hash lookup for family attribution, PE compile timestamp, and contacted domains
- **IP2Location** - historical geolocation reference for the remote IP

## Investigation & methodology

The workflow: identify the process, establish its path and network behaviour, recover its executable cleanly, then enrich the file hash and network indicators - observed evidence first, enrichment second.

**1. Identify the process (Q1) and its path (Q2).** A process tree gave the relationships and, crucially, the full command line:
```
python -m pip install volatility3
vol -f "$Memory" windows.pstree > .\out.txt
```
`explorer.exe` had a child process **PID 4628**, shown in the short column as `ChromeSetup.ex` but identified by its full path as **`ChromeSetup.exe`**, launched from the user's Downloads folder (`C:\Users\<user>\Downloads\ChromeSetup.exe`). An installer running from Downloads under Explorer can be legitimate, so this was logged as a candidate to test, not a verdict.

**2. Pull the network indicators (Q3).** Scanning memory for network objects and filtering to the suspect process exposed its connections:
```
vol -f "$Memory" windows.netscan | Select-String -Pattern "ChromeSetup"
```
The objects owned by PID 4628 showed a consistent remote endpoint (one `SYN_SENT`, two `CLOSED`) - the C2 IP (`<redacted-ip>`). These records show a connection *attempt*, not proven C2 or exfiltration, which is how I recorded it.

**3. Geolocate the remote IP (Q4).** Using a pinned IP2Location reference (DB6, dated) for repeatability, the remote address geolocated to `<redacted-city>`. Noted as infrastructure enrichment, explicitly *not* attribution of the attacker.

**4. Recover and hash the executable (Q5).** Rather than trust the name, I dumped the process's cached files to a clean folder and hashed the right one:
```
New-Item -ItemType Directory -Path .\ramnit-output
vol -f "$Memory" -o .\ramnit-output windows.dumpfiles --pid 4628
```
`dumpfiles` returns multiple rows; I selected the **successful `ImageSectionObject`** result for `ChromeSetup.exe` (not the `DataSectionObject` row, which errored), then took its **SHA1** (`<redacted-sha1>`). Selecting by success and cache type - not by filename or directory order - is what makes the hash trustworthy.

**5. Enrich via VirusTotal (Q6, Q7).** Searching the SHA1 on VirusTotal (after confirming its hash matched the recovered file) gave the PE **compilation timestamp** from the Details tab (`<redacted>`), and the Behavior tab's contacted domains gave the associated **domain** - registered domain `<redacted-domain>` (full host `ddos.<redacted-domain>`, with HTTP requests for `.rar` files). The family was confirmed as **Ramnit**, a long-running banking trojan / worm. PE timestamps can be forged, so this was treated as a timeline lead, not a proven build date.

## Questions addressed

The seven investigation questions, with flag-type values masked in line with platform terms:

1. Name of the suspicious process - **`ChromeSetup.exe`** (PID 4628, child of `explorer.exe`)
2. Exact path of the executable - `C:\Users\<user>\Downloads\ChromeSetup.exe`
3. IP address the malware connected to - `<redacted>` (`windows.netscan`, owner PID 4628)
4. City associated with the IP - `<redacted>` (IP2Location reference)
5. SHA1 of the malware executable - `<redacted>` (recovered `ImageSectionObject`)
6. Compilation timestamp - `<redacted>` (VirusTotal PE header)
7. Domain connected to the malware - `<redacted>` (VirusTotal contacted domains)

## Indicators of compromise (IOCs)

*Answer-specific values masked in line with platform terms.*

| Type | Indicator | Notes |
|---|---|---|
| Process | `ChromeSetup.exe` (PID 4628) | Malicious process posing as a Chrome installer, run from Downloads |
| Network | `<redacted-ip>` | C2 endpoint (SYN_SENT / CLOSED objects owned by PID 4628) |
| Domain | `<redacted-domain>` | Contacted domain (full host `ddos.<redacted-domain>`) |
| File | `<redacted-sha1>` (SHA1) | Executable recovered from memory (`ImageSectionObject`) |
| Malware | Ramnit | Family confirmed via VirusTotal |

## MITRE ATT&CK mapping

| Tactic | Technique | Observed as |
|---|---|---|
| Defense Evasion | T1036 - Masquerading | Process named to impersonate a Chrome installer |
| Execution | T1204.002 - User Execution: Malicious File | Fake installer run from the user's Downloads folder |
| Command & Control | T1071.001 - Application Layer Protocol: Web Protocols | Outbound connection and HTTP requests from the process |
| Command & Control | T1105 - Ingress Tool Transfer | Observed HTTP requests for `.rar` payloads |

## Remediation & recommendations

- **Immediate:** isolate the host; kill PID 4628; block the C2 IP and the domain at firewall, proxy, and DNS.
- **Containment:** hunt the SHA1 and the domain across the estate, and search historical DNS, proxy, and firewall logs for the same indicators; Ramnit spreads, so check for other infected hosts and lateral movement.
- **Detection:** alert on installer-named processes (`*Setup.exe`) launched from user Downloads folders that then open external connections - the masquerade only survives until you check the path and behaviour, not just the name.

## Lessons learned

- **A name is a candidate, not a verdict.** The malware's whole disguise was a trustworthy-looking name; only the path, the network objects, and the file reputation together justified calling it malicious. Corroborate before you conclude.
- **Keep observed, inferred, and not-established separate.** A Downloads path, a geolocation city, and a PE timestamp are each a lead - none is attribution on its own. Recording that distinction is what keeps a report honest under review.
- **Recover the right object.** Choosing the successful `ImageSectionObject` over the erroring `DataSectionObject` is what made the SHA1 trustworthy - sloppy selection produces a confident but wrong answer.
- **Dump, don't detonate.** Hashing the recovered bytes and pivoting through VirusTotal gave the family, timeline, and domain without ever running the sample.

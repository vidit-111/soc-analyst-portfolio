# PoisonedCredentials - LLMNR/NBT-NS Poisoning Analysis

**Environment:** CyberDefenders (Blue Team CTF) | **Category:** Network Forensics | **Difficulty:** [add] | **Date completed:** [add your date, YYYY-MM-DD]
**Tags:** `network-forensics` `wireshark` `llmnr` `nbt-ns` `ntlm` `smb` `credential-access` `active-directory` `mitre-attack`

> Educational lab exercise from CyberDefenders. Challenge-specific answer values (the mistyped name, the rogue host's IP, the second victim, the captured username and hostname) are redacted or masked in line with the platform's terms. The focus is the analysis methodology and the Wireshark filters used.

---

## Scenario & objective

A simulated internal network incident involving poisoned credentials. The attacker abused **LLMNR and NBT-NS** - legacy name-resolution protocols that rely on unauthenticated broadcast queries - to run a man-in-the-middle attack, redirect traffic, and harvest credentials over SMB/NTLM. The task was to analyse the packet capture in Wireshark: find the query that opened the door, identify the rogue machine, find every victim, and recover the compromised account and the host the attacker reached.

The attack abuses a normal failure mode. When a Windows host cannot resolve a name through DNS (for example because of a typo), it falls back to broadcasting the lookup over LLMNR and NBT-NS to the whole subnet. Any machine can answer. The attacker simply replies "that's me", poisoning the resolution, and the victim then authenticates to the attacker over SMB - handing its NTLM credentials to a machine it was tricked into trusting.

## Environment & data sources

- **Evidence:** a single PCAP of internal subnet traffic
- **Protocols of interest:** LLMNR, NBT-NS (NBNS), SMB2, and NTLMSSP authentication

## Tools used

- **Wireshark** - the entire investigation: protocol-aware display filters and packet inspection

## Investigation & methodology

The hunt followed the attack's own logic: find the broadcast that triggered it, confirm and locate the rogue responder, map every victim, then read the credential material out of the SMB/NTLM exchange. A note on direction matters throughout. In NTLM-over-SMB the **username** sits in the type-3 AUTH message, sent by whichever machine is acting as the *client* in that exchange, while the target **hostname/domain** sits in the type-2 CHALLENGE, sent by the *server* being authenticated to. The rogue plays both roles here: it harvests the victim's credential as a server, then reuses it as a client against the real target - so the username shows up in traffic both arriving at and leaving the rogue, and choosing source vs destination decides which half of the story you see.

**1. Find the query that triggered it (Q1).** A legitimate host at `192.168.232.162` tried to reach a share whose name was mistyped. With DNS resolution failing, it broadcast the lookup over LLMNR (and NBT-NS). I isolated it with:

```
(ip.src==192.168.232.162) && (llmnr)
```

This surfaced the mistyped name query (`<mistyped-name>`) - the benign mistake the attacker was waiting for. The same mistyped name is also visible in the host's NBNS broadcast to the subnet broadcast address.

**2. Identify the rogue machine (Q2).** A mistyped, non-existent name should go unanswered on a healthy network. I switched to NBT-NS and looked for a **response** to that query:

```
nbns
```

A machine answered the broadcast, claiming to resolve the non-existent name - the poisoning itself, and the rogue host's IP (`<rogue-ip>`).

**3. Map the other victims (Q3).** I isolated all traffic involving the rogue host to see who else it had answered:

```
ip.addr == <rogue-ip>
```

Alongside the first host, a second machine (`<victim-2-ip>`) had received poisoned responses - a second victim drawn in by the same rogue.

**4. Recover the compromised username (Q4).** I filtered for the NTLMSSP AUTH message with the rogue as the **source**, to catch the rogue machine building its own connection onward with the harvested credential:

```
ip.src==<rogue-ip> and ntlmssp.auth.username
```

This returned an SMB2 session-setup **request sent by the rogue** - the rogue acting as a client and reusing the stolen credential against the real target - whose decoded NTLMSSP data exposed the compromised username (`<redacted>`), along with its domain and workstation. (The same username also appears with `ip.dst==<rogue-ip> and ntlmssp.auth.username`, which catches the victim's original authentication *to* the rogue; the destination view shows the theft, the source view shows the reuse.)

**5. Identify the host the attacker reached (Q5).** The target's hostname is carried the other way - in the NTLMSSP **CHALLENGE** that the real target server sends back toward the rogue - so I examined SMB2 traffic arriving at the rogue:

```
ip.dst==<rogue-ip> and smb2
```

The challenge message's Target Info field revealed the DNS computer name of the host the attacker reached over SMB (`<redacted-host>` in the `<domain>` domain).

## Key findings

- **Trigger:** a legitimate host (`192.168.232.162`) broadcast a lookup for a mistyped share name after DNS failed.
- **Rogue machine:** `<rogue-ip>` answered the broadcast via NBT-NS, claiming the non-existent name - classic LLMNR/NBT-NS poisoning.
- **Scope:** a second victim (`<victim-2-ip>`) also received poisoned responses from the same rogue.
- **Credential harvest:** a victim authenticated to the rogue over SMB, exposing the account username (`<redacted>`) in the NTLMSSP AUTH message.
- **Credential reuse / relay:** the rogue then authenticated onward with the stolen credential, reaching the target host (`<redacted-host>`) over SMB - the harvested account appearing again in auth leaving the rogue.

## Indicators of compromise (IOCs)

*Answer-specific values masked in line with platform terms.*

| Type | Indicator | Notes |
|---|---|---|
| Host | `192.168.232.162` | Legitimate host that made the mistyped query (given in scenario) |
| Network | `<rogue-ip>` | Rogue machine answering LLMNR/NBT-NS broadcasts |
| Host | `<victim-2-ip>` | Second machine that received poisoned responses |
| Name | `<mistyped-name>` | Mistyped share name the attacker poisoned |
| Credential | `<redacted>` (username) | Exposed in NTLMSSP AUTH to the rogue host |
| Host | `<redacted-host>` | Target reached over SMB (from NTLMSSP challenge) |

## MITRE ATT&CK mapping

| Tactic | Technique | Observed as |
|---|---|---|
| Credential Access / Collection | T1557.001 - Adversary-in-the-Middle: LLMNR/NBT-NS Poisoning and SMB Relay | Rogue response to a broadcast name query |
| Credential Access | T1187 - Forced Authentication | Victim coerced into authenticating to the rogue host |
| Lateral Movement | T1021.002 - SMB/Windows Admin Shares | Rogue reused the harvested credential to reach the target over SMB |
| Collection | T1040 - Network Sniffing | Capture of broadcast name-resolution traffic |

## Remediation & recommendations

- **Disable the vulnerable protocols:** turn off LLMNR (via Group Policy) and NBT-NS (via DHCP option or adapter settings) across the estate - the single most effective control, since the attack depends entirely on them.
- **Harden authentication:** enforce SMB signing to blunt relay, and require strong, unique credentials so a captured NTLMv2 hash is harder to crack offline.
- **Segment and monitor:** limit broadcast domains, and alert on hosts answering name queries for names that do not exist - a reliable signal of poisoning.

## Lessons learned

- **Attacks hide inside normal failures.** The whole intrusion started from an ordinary typo; the attacker just abused the broadcast fallback that follows a failed DNS lookup. Knowing the protocol's normal behaviour is what makes the malicious behaviour obvious.
- **A response is the tell.** On a healthy network nobody answers a mistyped, non-existent name. Looking for the *response*, not the query, is what confirms poisoning.
- **Direction tells a story.** The rogue sits on both sides of the NTLM exchange: it harvests the victim's credential as a server (auth arriving at the rogue), then reuses it as a client against the real target (auth leaving the rogue). Filtering on the rogue as source vs destination surfaces different halves of that story - the theft and the reuse - so choosing direction deliberately is how you follow a credential from capture to use.
- **Legacy protocols are a standing liability.** LLMNR and NBT-NS add little in a modern AD environment but hand an attacker credentials cheaply - a concrete case for disabling them.

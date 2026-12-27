<div align="center">

**English** · [ภาษาไทย](README.th.md)

# aeterna-rongroi (ร่องรอย)

**A free, offline PC check for FiveM. It shows evidence, and a person decides.**

<a href="https://aeterna.github.io/aeterna-rongroi/en/">
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/trace-slabs-en-dark.svg">
  <img alt="Animated picture with example data. Five Windows sources lie side by side as slabs, each as long as the days it still reaches back. A pane moves from today to 30 days ago and marks what it finds. The program file then disappears, and its traces in the USN Journal, Prefetch and UserAssist stay." src="docs/assets/trace-slabs-en-light.svg" width="100%">
</picture>
</a>

### [Download the desktop app (Windows, 0.20.0)](https://github.com/aeterna/aeterna-rongroi/releases/download/v2026.12.25-0.20.0/aeterna-rongroi-0.20.0-windows-x64.exe)

One portable file · no install · no network · [all files and SHA256SUMS](https://github.com/aeterna/aeterna-rongroi/releases/tag/v2026.12.25-0.20.0)

**[Try it on the website](https://aeterna.github.io/aeterna-rongroi/en/) · [Screenshare guide](docs/screenshare-guide.md) · [Rules](docs/rules-reference.md) · [Test results](docs/test-results.md) · [Privacy](PRIVACY.md) · [Supporters](docs/supporters.md) · [Discord](https://discord.gg/eZ8CNrGe2b)**

[![Release](https://img.shields.io/badge/Release-0.20.0-0869b0?style=flat-square&logo=windows)](https://github.com/aeterna/aeterna-rongroi/releases)
[![Rules](https://img.shields.io/badge/Rules-85-6a4fe0?style=flat-square)](docs/rules-reference.md)
[![License](https://img.shields.io/badge/License-GPL--3.0-4f5d77?style=flat-square)](LICENSE)

[Quick start](#quick-start) · [With your server's reports](#use-it-with-your-servers-reports) · [What it inspects](#what-it-inspects-85-rules-across-27-collectors) · [Verify a download](#verifying-a-download) · [Architecture](#forensic-architecture)

</div>

> [!WARNING]
> **Pre-alpha.** The scanner currently implements 85 rules across 27 collectors. Most rules are experimental and calibrated for research and testing. Never ban a player solely based on these results, and never proclaim a machine is "clean".

**Latest release: [0.20.0](https://github.com/aeterna/aeterna-rongroi/releases/tag/v2026.12.25-0.20.0)**, 25 December 2026.

**An offline, open-source PC-check tool for FiveM communities.** It looks for traces that cheats leave on a Windows PC and for machine settings that make cheating easier, then presents the evidence with full technical provenance. **It never gives a "clean" verdict.**

Players can run it to inspect their own machines, or server staff can review findings over a screenshare (SS) with the player's explicit, informed consent.

*rongroi* (ร่องรอย) is Thai for "traces".

## Quick Start

### Graphical Desktop App (Recommended)
1. Download `aeterna-rongroi-0.20.0-windows-x64.exe` from [Official Releases](https://github.com/aeterna/aeterna-rongroi/releases).
2. Run the application (portable single-file, 100% offline, zero network dependencies).
3. Choose **Self Check** to inspect your own machine or **SS Mode** for staff review.
4. Easily switch between the **Overview Summary** (plain-language breakdown with AI export) and the **Detailed Report** (forensic technical facts).

### Standalone CLI (Zero-GUI / Minimal Environment)
Open Command Prompt (`cmd`) and run:
```bat
.\aeterna-rongroi-cli-0.20.0-windows-x64.exe scan --mode self
```
For screenshare review with user path redaction:
```bat
.\aeterna-rongroi-cli-0.20.0-windows-x64.exe scan --mode ss
```

## Use it with your server's reports

Rongroi sees what is left on a player's PC. Your server sees what happened in the game. Put the times of both side by side and let your staff decide. Never ban anyone on one of them alone.

If your server records nothing yet, [Nakara Guard](https://aeterna.github.io/nakara-oss/en/guard/) is our free (MIT) option. It checks the events you register with it before your code runs, and records each stop with a reason and a code. It is [not an anti-cheat](https://github.com/aeterna/nakara-oss/blob/main/docs/guard-is-not-an-anticheat.md), and the two programs do not exchange data: a person compares them.

## What It Is — And What It Is Not

| It is | It is not |
|---|---|
| An evidence aid for a player checking their own PC, or for staff reviewing with the player's consent | Proof that someone is innocent or guilty |
| A user-mode program that only **reads** local forensic artifacts | A kernel driver, a service, or anything that runs in the background |
| Open: every rule, heuristic, and fixture is public in this repository | Able to see hardware (DMA) cheats or menus hidden from screen capture |
| Offline: our code sends nothing anywhere (CI-enforced) | An online service, a telemetry agent, or a ban list |

## Privacy Guarantee

- **Zero Network Code:** Our code contains no networking dependencies. Continuous-integration checks (`cargo-deny` and network scanners) strictly fail the build if network code is introduced.
- **No Intrusive Surveillance:** No screenshots, no browser history, no remote access, and no memory dumping.
- **SS Mode Consent:** Screenshare (SS) mode asks for informed consent before reading, masks Windows usernames in paths, and allows players to refuse. A player's refusal produces zero inspection.
- **Desktop GUI:** Built with Microsoft WebView2 (the standard Windows component). For zero-WebView environments, the standalone CLI binary (`aeterna-rongroi-cli`) operates purely in user terminal with no GUI components.

Details: [PRIVACY.md](PRIVACY.md).

## What It Inspects (85 Rules across 27 Collectors)

| Inspection Area | Technical Scope & Forensic Depth |
|---|---|
| **FiveM Integrity** | Authenticode digital signatures of FiveM binaries, add-on `plugins`, `asi` folders, root proxy DLLs (`version.dll`, `dxgi.dll`), and per-server cache structures. |
| **Execution Traces** | Windows Prefetch, BAM (Background Activity Moderator), and PCA (Program Compatibility Assistant). Inspects ephemeral execution (programs run from Temp/Downloads missing on disk). |
| **Anti-Forensics & Log Wiping** | NTFS USN Journal reset / truncation anomalies, digital entitlement wiping, event log clearing, and event file tamper states. |
| **System Security Posture** | Microsoft Defender real-time status, tamper protection, exclusions, UEFI Secure Boot, TPM 2.0, HVCI memory integrity, and test-signing mode. |
| **Vulnerable Drivers** | Compares all registered Windows kernel drivers against **1,847 verified LOLDrivers hashes** (Bring Your Own Vulnerable Driver / BYOVD attacks). |
| **Code Integrity** | Microsoft-Windows-CodeIntegrity Event ID 3033 (blocked driver) and 3077 (revoked driver load) telemetry. |
| **Hardware & Devices** | The PCI devices Windows remembers, with bus class and link facts; which PCI positions Windows started at each start its PCI log holds; bug check 0xE6; mice and keyboards. A full scan adds USB devices, displays and Bluetooth devices. Model numbers, type and set-up, arrival and removal times only, never a serial number, name or address. It shows traces a device leaves, such as a card Windows set up that is gone now, not the cheat itself. |
| **Before the Scan** | Between the latest game session and the scan: how many devices Windows recorded as removed and how many times Windows started. Counts only. |
| **Modified Windows Builds** | Detection of stripped/tweaked Windows distributions (AtlasOS, ReviOS) with disabled security subsystems. |
| **Temporal Look-Back Horizon** | Maps trace horizon bounds so "not found" is never confused with "never occurred". |

## Verifying a Download

Official release binaries are published with cryptographically verifiable `SHA256SUMS`. To check that your downloaded file is authentic, open Command Prompt (`cmd`) in your download folder:

```bat
for %f in (aeterna-rongroi-*-windows-x64.exe) do @certutil -hashfile %f SHA256
```

Compare the output hash against the `SHA256SUMS` manifest published on the [GitHub Releases](https://github.com/aeterna/aeterna-rongroi/releases) page.

Builds compiled outside the official release pipeline will prominently display an **UNOFFICIAL BUILD** banner in the header.

## Forensic Architecture

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/architecture-en-dark.svg">
  <img alt="Six Windows sources (USN Journal, Prefetch/BAM/PCA, Authenticode, LOLDrivers, event logs, devices: PCI, USB, HID, displays and Bluetooth) feed traces into the offline Rust core and its rules, which produce a three-layer report; a file vanishes but its trace still reaches the report; the wire to the internet is cut." src="docs/assets/architecture-en-light.svg" width="960">
</picture>

<details>
<summary>The same flow as a Mermaid diagram</summary>

```mermaid
flowchart TD
    subgraph Sources["Windows Artifacts (Local Read-Only)"]
        direction TB
        USN["NTFS USN Journal (Anti-Forensics & Deletion)"]
        EXEC["Execution Traces (Prefetch / BAM / PCA)"]
        AUTH["Authenticode Verification (FiveM Root DLLs)"]
        LOLD["1,847 Vulnerable Drivers (LOLDrivers Hashes)"]
        EVTX["Windows Event Logs (System / Security / CI)"]
        PERIPH["Device Store (PCI, HID, USB, Display, Bluetooth)"]
    end

    subgraph Core["Rongroi Core Engine (Offline Rust Core)"]
        COLLECT["Local Collectors (Read-only)"]
        RULES["85 Deterministic Rules Engine"]
        TIME["Trace Horizon & Session Timeline"]
    end

    subgraph Presentation["User-Controlled Presentation (ADR 0045)"]
        L1["Layer 1: Evidence Row + Strength Badges"]
        L2["Layer 2: Plain Meaning & False Positives"]
        L3["Layer 3: Raw JSON & Repository Line Links"]
    end

    Sources --> COLLECT
    COLLECT --> RULES
    COLLECT --> TIME
    RULES --> Presentation
    TIME --> Presentation

    classDef src fill:#f0f7ff,stroke:#0869b0,stroke-width:1.5px;
    classDef core fill:#f5f3ff,stroke:#6a4fe0,stroke-width:1.5px;
    classDef pres fill:#ecfdf5,stroke:#059669,stroke-width:1.5px;
    class USN,EXEC,AUTH,LOLD,EVTX,PERIPH src;
    class COLLECT,RULES,TIME core;
    class L1,L2,L3 pres;
```

</details>

## The 3-Layer Evidence Model (ADR 0045)

Every finding is presented in three distinct layers to ensure transparency for both non-technical reviewers and forensic specialists:

1. **Layer 1: The Row Head**
   - Result state: **Found**, **Not found**, or **Not measured** (with reason code).
   - **Strength Badges**: Classifies the weight of evidence based on artifact permanence:
     - `TAMPER` — Evidence of record wiping or anti-forensic disruption.
     - `PRESENCE` — Direct file existence or registry artifact.
     - `EXECUTION` — Evidence that a binary actually ran.
     - `POSTURE` — Machine security setting or hypervisor feature.
     - `CONTEXT` — Informational baseline or temporal marker.

2. **Layer 2: Meaning & Reassurance (False Positives)**
   - What the finding means in plain words.
   - **Ordinary things that produce this**: Legitimate software and system behaviors that trigger the exact same trace, preventing false accusations.
   - Look-back retention horizon for not-found entries.

3. **Layer 3: Technical Details & Code Provenance**
   - Raw key-value observation fields with one-click **Copy raw JSON**.
   - Rule status, collector provenance, and direct clickable links to the exact lines in the open-source repository.

## Intended Use & Ethics

This project is built to foster fair, transparent, and respectful cheat verification. Contributions designed to evade detection, clean or forge traces, or generate misleading reports are strictly out of scope. See [AGENTS.md](AGENTS.md).

## Need Something Built for Your Server?

Rongroi is free and stays free. If your server needs its own system (tickets, launcher, admin tools, a custom resource), the same team takes paid work at a fixed rate through [AETERNA Works](https://aeterna.github.io/works/). Free FiveM scripts you can check before installing are in [nakara-oss](https://github.com/aeterna/nakara-oss).

## License

- Code: **GPL-3.0-or-later** with GPL Section 7 additional terms (attribution, unofficial build marking). See [NOTICE](NOTICE).
- Rules, translations, and fixtures: **CC-BY-SA-4.0**.

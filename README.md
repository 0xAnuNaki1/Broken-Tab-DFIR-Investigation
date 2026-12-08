# Broken Tab — DFIR Case 

> This is an evidence-led portfolio case study, not an answer dump. Sensitive payment data, the malware's embedded cryptographic key, raw evidence, and challenge flags are excluded.

## Case summary
A Chromium renderer access violation occurred while the browser was advancing a CSS font-feature-values map iterator. This crash was temporally associated with a visit to a crafted web page, although the available minidump alone does not establish the page as the direct cause. Subsequent browser history, Sysmon events, and network traffic document staged downloads, an extension with broad browser permissions, and an encrypted WebSocket command channel. Static analysis identified an installed Native Messaging host. Authenticated decryption of a captured C2 response revealed a `payment_info` browser cookie; its value is redacted from this portfolio.

The evidence supports a multi-stage browser compromise and collection of browser data. It does **not** independently establish that a real bank transaction occurred or that a card issuer processed a charge.

## Investigation reports

- [Executive incident report](Incident-Report.md)
- [Browser forensics](Evidence-Analysis/Browser-Forensics.md)
- [Crash dump analysis](Evidence-Analysis/Crash-Dump-Analysis.md)
- [Download analysis](Evidence-Analysis/Downloads-Analysis.md)
- [Network forensics](Evidence-Analysis/Network-Forensics.md)
- [Malware analysis](Evidence-Analysis/Malware-Analysis.md)
- [Methodology and tools](Evidence-Analysis/Methodology-and-Tools.md)
- [Detection opportunities](Evidence-Analysis/Detection-Opportunities.md)
- [Correlated timeline](Timeline/Incident-Timeline.md)
- [Indicators of compromise](IOCs/Indicators-of-Compromise.md)
- [Evidence hash manifest](Evidence-Manifest.md)
- [Screenshot catalog](Screenshots/README.md)

## Skills demonstrated

- Preserving browser artifacts and validating copies with SHA-256.
- Querying Chromium SQLite history and interpreting Crashpad timestamps.
- Using WinDbg exception context, registers, disassembly, symbols, and stack frames.
- Correlating Sysmon file and process events with browser and PCAP evidence.
- Identifying HTTP and WebSocket activity in Wireshark/tshark.
- Statically reviewing a browser extension, its permissions, and Native Messaging setup.
- Verifying message integrity and decrypting a captured C2 message without executing malware.
- Writing findings with source, confidence, limitations, and privacy controls.

## My Contributions

I performed the technical examination and cross-artifact correlation documented in this case study.

My work included:

- Examining Chromium browser artifacts and reconstructing browsing activity using SQLite.
- Investigating a Chromium minidump with WinDbg, including exception analysis, register inspection, disassembly, and call-stack reconstruction.
- Analyzing Windows Sysmon events and correlating file and process activity.
- Inspecting HTTP and WebSocket communications using Wireshark and tshark.
- Performing static analysis of a browser extension and its Native Messaging components.
- Implementing authenticated C2 message verification and decryption.
- Reconstructing the incident timeline, documenting IOCs, and producing an evidence-based incident report.

The analysis was conducted on supplied challenge artifacts. Original evidence and sensitive data are excluded from this repository.

## Tools

Kali Linux, SQLite, `sha256sum`, `file`, `strings`, `xxd`, `tshark`, Wireshark, Python 3, Python `cryptography`, Windows Event Viewer/Sysmon, and WinDbg.

## Evidence handling

The original archive, PCAP, EVTX files, browser database, minidumps, downloaded payloads, ciphertext, decryption key, and full payment data are not included. Screenshots are selected supporting evidence; selected user and machine identifiers and cryptographic material have been redacted. See [Evidence-Manifest.md](Evidence-Manifest.md) for hashes recorded from the local working evidence set.

.

## CVE Reference

The crash investigation identified a fault in Chromium's CSS font-feature-values map iteration path. This behavior was correlated with **CVE-2026-2441**, a CSS use-after-free vulnerability documented in Google's official [Chrome Security Release – February 13, 2026](https://chromereleases.googleblog.com/2026/02/stable-channel-update-for-desktop_13.html).

The CVE association is supported by the crash call stack, Chromium build information, and the referenced vulnerability documentation. However, the minidump alone does not establish the complete root cause or prove that the observed crash was directly triggered by exploitation of this vulnerability.

## Learning Objectives & Investigation Methodology

This investigation demonstrates a structured DFIR workflow, covering evidence acquisition, artifact examination, technical analysis, event correlation, and evidence-based conclusions.

Each finding is documented using the following approach:

**Artifact → Observation → Analysis → Conclusion → Confidence Level**

The investigation emphasizes evidence integrity, reproducibility, responsible handling of sensitive information, and safe static analysis.





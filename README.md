# Broken Tab — DFIR Case 

> This is an evidence-led portfolio case study, not an answer dump. Sensitive payment data, the malware's embedded cryptographic key, raw evidence, and challenge flags are excluded.

## Case summary

A crafted web page triggered a Chromium renderer access violation while the browser was advancing a CSS font-feature-values map iterator. The browser then visited a staged-download page. Sysmon and browser profile artifacts identify a downloaded extension archive, while the PCAP records an HTTP second-stage download and an encrypted WebSocket command channel. Static inspection of the extension shows broad permissions and an installed Native Messaging host. Authenticated decryption of a captured C2 response revealed a `payment_info` browser cookie; its value is redacted from this portfolio.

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

## Tools

Kali Linux, SQLite, `sha256sum`, `file`, `strings`, `xxd`, `tshark`, Wireshark, Python 3, Python `cryptography`, Windows Event Viewer/Sysmon, and WinDbg.

## Evidence handling

The original archive, PCAP, EVTX files, browser database, minidumps, downloaded payloads, ciphertext, decryption key, and full payment data are not included. Screenshots are selected supporting evidence; selected user and machine identifiers and cryptographic material have been redacted. See [Evidence-Manifest.md](Evidence-Manifest.md) for hashes recorded from the local working evidence set.

## Publication Status & Responsible Disclosure

This case study is based on an HTB Sherlock challenge. According to [HTB's publication guidelines](https://help.hackthebox.com/en/articles/5188925-streaming-writeups-walkthrough-guidelines), publishing challenge solutions is permitted only after the content has been officially retired.

As the retirement status of this Sherlock has not yet been officially confirmed, this investigation is maintained as a private draft and will not be publicly released until publication is permitted under HTB's guidelines.

## CVE Reference

The vulnerability identification is based on the forensic evidence recovered during crash analysis and correlated with Google's official [Chrome Security Release – February 13, 2026](https://chromereleases.googleblog.com/2026/02/stable-channel-update-for-desktop_13.html), which documents **CVE-2026-2441**, a use-after-free vulnerability in CSS.

## Learning Objectives & Investigation Methodology

This investigation demonstrates a structured DFIR workflow, covering evidence acquisition, artifact examination, technical analysis, event correlation, and evidence-based conclusions.

Each finding is documented using the following approach:

**Artifact → Observation → Analysis → Conclusion → Confidence Level**

The investigation emphasizes evidence integrity, reproducibility, responsible handling of sensitive information, and safe static analysis.





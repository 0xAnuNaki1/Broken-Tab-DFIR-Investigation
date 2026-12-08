# Incident Report — Broken Tab

## Executive summary

This case study reconstructs a browser-led security incident from a Chromium profile, Crashpad minidump, Windows Sysmon events, extension files, and a PCAP. The renderer crashed at an instruction in `chrome.dll` while the call stack was advancing Blink's `FontFeatureValuesMapIterationSource`. The observed Chrome build was `144.0.7559.133`; the crash path and challenge reference align with CVE-2026-2441, a Chromium CSS use-after-free issue.

Shortly after the crash-time page visit, the profile and Sysmon evidence show the browser reaching an attacker-controlled download page and creating `Course-Downloader.zip`. The extension has broad permissions, including cookies, history, downloads, web requests, Native Messaging, and all-host access. The PCAP records a WebSocket session to `192.168.1.12:8081` and a later HTTP request for `invoice.bat` from `192.168.1.12:8000`. Sysmon process/file artifacts show the second-stage installer and native host registration activity.

Static analysis of the extension and authenticated decryption of a captured C2 response recovered a browser cookie named `payment_info` for `web-exploitation.lab.ru`. The cookie's full value is intentionally redacted. This demonstrates collection/exfiltration of stored payment-form data in the lab. The supplied artifacts do not prove that a real payment was authorized or settled.

## Scope

### In scope

- Chromium History and Crashpad artifacts.
- The relevant renderer minidump and symbolized WinDbg context.
- Sysmon telemetry and downloaded-file metadata.
- The installed `Course Downloader` extension and Native Messaging host.
- PCAP HTTP/WebSocket traffic and one authenticated, decrypted C2 response.

### Out of scope

- Attribution of an actor or organization.
- Proving the exploit achieved code execution beyond the observed crash.
- Confirming a real-world transaction with a bank or card network.
- Executing the extension, batch file, Python host, or native launcher.

## Incident chain

1. The browser visited `web-exploitation.html`; the matching Crashpad report records a renderer access violation.
2. Browser history shows a subsequent visit to `binary.html`; Sysmon Event ID 15 records `Course-Downloader.zip:Zone.Identifier` with that referrer and the CDN host.
3. The extension `mgalffcjmefjcdknieemjkkjdadillhh` (`Course Downloader`, version `2.6.7`) appears in the browser profile.
4. The extension communicates with `192.168.1.12:8081` over WebSocket. The traffic is encrypted and authenticated by application-level AES-CBC/HMAC.
5. The victim requests `invoice.bat` from `192.168.1.12:8000`; Sysmon records its zone metadata and execution chain.
6. `install.py` writes a Native Messaging manifest. The manifest selects `util_bridge.exe`; `launcher.cfg` points to `chrome_agent.py` via Python.
7. A C2 response contains a cookies collection including the `payment_info` cookie. The value is redacted in this report.

## Findings and confidence

| Finding | Evidence | Confidence |
|---|---|---|
| Renderer write access violation inside `chrome.dll` during CSS font-feature iterator advancement | Minidump exception record, `.ecxr`, disassembly, symbols, and `kv` | High |
| Crash path associated with CVE-2026-2441 | Matching Chromium functionality, Chrome build evidence, challenge issue screenshot, and Google release advisory | High for association; dump alone does not prove root cause |
| `Course-Downloader.zip` was saved after the `/binary.html` visit | Sysmon Event ID 15 Zone.Identifier and matching referrer/host; profile visit record | High |
| Extension had broad browser and host access | Extension manifest | High |
| WebSocket C2 used `192.168.1.12:8081` | HTTP Upgrade/101 handshake and extension configuration | High |
| Second-stage `invoice.bat` was requested from `192.168.1.12:8000` | PCAP HTTP request and Sysmon zone/process evidence | High |
| Native Messaging launcher is `util_bridge.exe`; host script is `chrome_agent.py` | Native-host manifest and `launcher.cfg` | High |
| `payment_info` cookie data was included in a C2 response | Decrypted response with valid HMAC, cross-checked against extension cookie permissions and the payment page | High for cookie collection in the lab |
| A card issuer processed a fraudulent transaction | Not shown in the supplied artifacts | Not established |

## Business impact

If this behavior occurred on an enterprise endpoint, the extension could expose browser history, cookies, tabs, and other data accessible through its permissions. The Native Messaging component adds an operating-system bridge capable of file operations, TCP relay, and command execution as implemented in the supplied host code. Stored payment-form data was present in a cookie and returned through the C2 channel.

The case does not establish persistence beyond the native-host registration, successful command execution beyond the observed installer flow, or an actual financial loss.

## Recommended response

1. Isolate the endpoint and preserve volatile and disk evidence.
2. Disable/remove the extension and its Native Messaging registration after collecting artifacts.
3. Block the lab indicators in the appropriate controlled environment; do not treat the private RFC1918 address as a public block indicator.
4. Review browser cookies, saved credentials, extension inventory, and browser policy across potentially affected endpoints.
5. Rotate affected session tokens and payment credentials through the appropriate service providers; monitor account activity.
6. Update Chromium-based browsers to a vendor-fixed release and verify patch status.
7. Hunt for the extension ID, `Course-Downloader.zip`, `invoice.bat`, `util_bridge.exe`, `chrome_agent.py`, and the network indicators listed in the IOC report.

## Limitations

- Findings rely on the supplied training artifacts; the source archive and all raw evidence are excluded from this portfolio.
- The minidump is a user minidump with partial memory. It identifies the fault and call path but not the full lifetime history of the invalid object.
- The download archive and `invoice.bat` were not available as standalone files in the local evidence directory; download/execution conclusions rely on Sysmon and network metadata.
- One decrypted response demonstrates cookie collection; it does not prove every available cookie was exfiltrated.
- The story's transaction notifications are scenario context, not independent evidence of a bank transaction.

## Related reports

[Browser](Evidence-Analysis/Browser-Forensics.md) · [Crash dump](Evidence-Analysis/Crash-Dump-Analysis.md) · [Downloads](Evidence-Analysis/Downloads-Analysis.md) · [Network](Evidence-Analysis/Network-Forensics.md) · [Malware](Evidence-Analysis/Malware-Analysis.md) · [Timeline](Timeline/Incident-Timeline.md)

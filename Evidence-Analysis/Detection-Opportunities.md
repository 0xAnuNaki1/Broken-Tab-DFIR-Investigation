# Detection Opportunities

These are hunt ideas derived from the supplied lab artifacts. They are starting points, not production-ready rules. Validate against the organization's telemetry, browser management policy, and approved extension inventory before alerting.

## 1. Browser extension inventory

**Signal:** Extension ID `mgalffcjmefjcdknieemjkkjdadillhh`, unexpected unpacked/development extension, or an extension combining broad host access with cookies, history, downloads, web requests, and Native Messaging.

**Data sources:** Chromium profile inventory, enterprise browser extension reporting, software inventory.

**Triage:** Confirm extension ID, install source, version, manifest permissions, service worker, content scripts, and any Native Messaging registration. An unusual permission set alone is not proof of malware.

## 2. Download metadata from an unexpected source

**Signal:** Sysmon Event ID 15 records a `Zone.Identifier` stream for an archive or script downloaded from an unapproved host, especially when the referrer is a browser warning or fake update page.

**Data sources:** Sysmon Event IDs 11 and 15, browser History, proxy/DNS logs.

**Triage:** Correlate file path, host URL, referrer URL, hash, browser process, and file creation time. Do not rely only on the visible filename or page title.

## 3. Scripted installer chain

**Signal:** A browser-downloaded `.bat` launches `cmd.exe`, then Python executes an installer from an extension directory and registers a Native Messaging host.

**Data sources:** Sysmon Event ID 1 process creation, Event ID 11 file creation, registry telemetry, browser extension inventory.

**Triage:** Preserve the complete parent/child process chain and command lines. Review created manifest/config files and the exact registered host path. Compare against approved software and managed browser configuration.

## 4. Nonstandard WebSocket and staged HTTP transfer

**Signal:** A browser extension opens WebSocket traffic to an unfamiliar endpoint on port 8081, followed by a script download from port 8000.

**Data sources:** Firewall, DNS, proxy, and PCAP telemetry.

Example Wireshark filters:

```text
tcp.port == 8081
http.request.uri contains "invoice.bat"
http.request.uri contains "/socket"
```

**Triage:** Validate the HTTP Upgrade/101 handshake, correlate the destination with extension configuration, and inspect application payloads. If the application layer is encrypted, verify message authentication before drawing conclusions from decrypted data.

## 5. Native Messaging host changes

**Signal:** A new file appears under a user's Downloads or extension directory and a Native Messaging manifest points to it; the manifest is registered for a browser extension ID not in the approved inventory.

**Data sources:** Sysmon Event IDs 11 and 13, registry auditing, endpoint file inventory, Chrome Native Messaging host directories.

**Triage:** Record manifest name, executable path, allowed extension origins, launcher configuration, and associated process tree. Treat an approved vendor name or executable filename as untrusted until its signer, hash, and provenance are verified.

## 6. Browser-cookie access and exfiltration

**Signal:** An extension with cookie permissions reads cookies and sends a response over an unapproved C2 channel.

**Data sources:** Browser extension telemetry, endpoint/network monitoring, proxy logs, PCAP when available.

**Triage:** Minimize collection of cookie values in incident notes. Record affected domains and cookie names; redact tokens and values in tickets, screenshots, and reports. Rotate affected sessions through normal incident response procedures.

## False-positive considerations

- WebSocket is used by legitimate applications; alert on context and extension provenance, not protocol alone.
- Enterprise extensions may require broad permissions. Compare against policy and approved IDs.
- `192.168.1.12` is a private lab address in this case and must not be copied into a production blocklist as a public threat indicator.
- A browser crash or a `.bat` download alone does not prove exploitation or execution.

## Case-specific supporting reports

See [Downloads Analysis](Downloads-Analysis.md), [Network Forensics](Network-Forensics.md), and [Malware Analysis](Malware-Analysis.md) for the underlying artifacts and limitations.

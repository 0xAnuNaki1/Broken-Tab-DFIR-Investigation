# Methodology and Tools

## Workflow

1. Preserve the supplied artifacts and work from copies.
2. Inventory files, sizes, timestamps, and SHA-256 values.
3. Normalize timestamps to UTC and record source timezone offsets.
4. Query the Chromium History database read-only.
5. Correlate the crash-time visit with Crashpad minidump metadata.
6. Analyze the exception context and call stack in WinDbg.
7. Correlate Sysmon file/process events with HTTP requests in the PCAP.
8. Inspect the extension and Native Messaging host statically.
9. Verify message authentication before decrypting captured C2 data.
10. Write each conclusion as observation → evidence → interpretation → confidence, and record limitations.

## Tools and what they were used for

| Tool | Use |
|---|---|
| Kali Linux shell | Evidence inventory and reproducible command-line workflow |
| `find`, `file`, `strings`, `xxd` | Artifact discovery and format identification |
| `sha256sum` / PowerShell `Get-FileHash` | Integrity fingerprints |
| SQLite 3 | Read-only inspection of Chromium History and schema |
| `tshark` / Wireshark | HTTP, TCP stream, and WebSocket analysis |
| Python 3 + `cryptography` | HMAC verification and AES-CBC decryption of a captured message |
| Windows Event Viewer / Sysmon | File creation, Zone.Identifier, and process-chain review |
| WinDbg | Minidump exception context, registers, symbols, disassembly, and stack |

## Evidence integrity commands

```bash
find Chrome/Data/profile/Crashpad -maxdepth 3 -type f -printf '%p | %s bytes\n'
sha256sum Chrome/Data/profile/Default/History*
sha256sum PCAP/incident.pcap EVTX/Incident-Sysmon.evtx
file Chrome/Data/profile/Crashpad/reports/*.dmp
```

Use read-only SQLite access:

```bash
sqlite3 -readonly Chrome/Data/profile/Default/History
```

## Analysis commands

Browser History query and WinDbg commands are recorded in the dedicated [browser](Browser-Forensics.md) and [crash dump](Crash-Dump-Analysis.md) reports. Download and network commands are in the [download](Downloads-Analysis.md) and [network](Network-Forensics.md) reports. The PCAP decryption key and raw payment data are intentionally not reproduced here.

## Reporting discipline

- Keep raw evidence separate from the portfolio repository.
- Use hashes to identify the exact evidence copy reviewed.
- Distinguish direct observations from hypotheses.
- Do not infer a completed transaction from a cookie alone.
- Redact payment data, account names, host-specific paths, keys, tokens, and unrelated personal data.
- Do not execute suspicious files on the evidence workstation.
- Preserve original timestamps and state every conversion to UTC.

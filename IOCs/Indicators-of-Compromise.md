# Indicators of Compromise

## Scope and handling

These indicators are derived from the supplied training artifacts. Lab-private IP addresses are not public routable infrastructure. Confirm indicators against local telemetry before using them in production detections. File hashes of evidence artifacts are listed separately in [Evidence-Manifest.md](../Evidence-Manifest.md).

## Network indicators

| Type | Indicator | Context | Confidence |
|---|---|---|---|
| Domain | `cdn-research.lab.ru` | Staged download host in Chromium History and Sysmon Zone.Identifier | High |
| URL | `http://cdn-research.lab.ru:8000/web-exploitation.html` | Page visit associated in time with Crashpad report | High for visit; temporal association only |
| URL | `http://cdn-research.lab.ru:8000/binary.html` | Download landing page/referrer | High |
| URL | `http://cdn-research.lab.ru:8000/invoice.bat` | Second-stage request observed in PCAP | High |
| IPv4:port | `192.168.1.12:8000` | Lab server for HTTP download requests | High |
| IPv4:port | `192.168.1.12:8081` | WebSocket C2 endpoint configured in extension and observed in PCAP | High |
| URI | `/socket` | WebSocket upgrade path | High |

## Host and browser indicators

| Type | Indicator | Context | Confidence |
|---|---|---|---|
| Extension ID | `mgalffcjmefjcdknieemjkkjdadillhh` | `Course Downloader` extension | High |
| Extension version | `2.6.7` | Manifest in the browser profile | High |
| Downloaded archive | `Course-Downloader.zip` | Sysmon Zone.Identifier stream | High |
| Second-stage filename | `invoice.bat` | PCAP request and Sysmon artifacts | High |
| Native Messaging host | `com.adobe.chrome.agent` | Host name in JSON manifest | High |
| Native launcher | `util_bridge.exe` | Manifest `path` value; account-specific path redacted | High |
| Host script | `chrome_agent.py` | `launcher.cfg` and installed native host | High |

## Hashes

SHA-256 values for the local evidence copies and extension components are in [Evidence-Manifest.md](../Evidence-Manifest.md). No hash is listed for `Course-Downloader.zip` or `invoice.bat` because standalone files were not present in the analyzed workspace.

## Sensitive items deliberately omitted

- Full card number, cardholder name, and expiry.
- The extension's embedded cryptographic key.
- Raw ciphertext and full decrypted cookie collection.
- Victim-specific usernames and absolute profile paths.

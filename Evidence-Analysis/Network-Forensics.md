# Network Forensics

## Status

**Completed for the supplied PCAP and selected encrypted C2 messages.** Raw packet data and decrypted message content are excluded.

## Evidence

- `PCAP/incident.pcap` — 339,909-byte Ethernet PCAP; SHA-256 is recorded in [Evidence-Manifest.md](../Evidence-Manifest.md).
- Browser extension configuration — contains a WebSocket endpoint and fallback HTTP endpoint.
- Extension Native Messaging source — documents the application-level encryption format used by the extension.
- Decrypted message — one C2 response passed HMAC verification and contained a cookie collection with a `payment_info` entry. Values are redacted.

## Network findings

| Time (UTC) | Source | Destination | Protocol / request | Finding |
|---|---|---|---|---|
| 2026-10-23 10:05:03.476 | `192.168.1.9:57928` | `192.168.1.12:8081` | HTTP Upgrade `GET /socket`; server returns `101 Switching Protocols` | WebSocket C2 session |
| 2026-10-23 10:06:45.219 | `192.168.1.9:52247` | `192.168.1.12:8000` | HTTP `GET /invoice.bat` | Second-stage payload request |

The client address is a private lab address. The server address is likewise RFC1918 and should not be represented as a public Internet IOC. In the challenge's lab context, `cdn-research.lab.ru:8000` is the download host.

The extension source contains the same WebSocket endpoint, providing independent correlation between the installed extension and the captured handshake.

## Reproduction

### List HTTP requests

```bash
tshark -r PCAP/incident.pcap \
  -Y 'http.request' \
  -T fields \
  -e frame.time -e ip.src -e tcp.srcport \
  -e ip.dst -e tcp.dstport -e http.request.method -e http.request.uri
```

### Follow the WebSocket handshake and stream

```bash
tshark -r PCAP/incident.pcap -q -z follow,tcp,ascii,2
```

The stream shows the HTTP Upgrade request, the `101 Switching Protocols` response, and subsequent frames. The JSON `data` field is application-encrypted; readable wrapper JSON is not the decrypted message.

### Decode safely

Static analysis of `core_nbag.js` and `chrome_agent.py` identified the message layout and algorithms:

```text
Base64 decode
[36-byte message tag][16-byte IV][AES-CBC ciphertext][32-byte HMAC]
```

The extension uses AES-CBC and HMAC-SHA256 with key material embedded in its obfuscated JavaScript. The captured HMAC was verified before decryption. The key, raw encrypted blob, and complete cleartext response are deliberately omitted from this repository.

After decryption, a C2 `post_response` contains a cookie list. One record is named `payment_info` and belongs to `web-exploitation.lab.ru`. Its value is URL-encoded JSON. The portfolio reports the finding without the card number, cardholder name, or expiry value.

## Interpretation

- The HTTP Upgrade and matching extension endpoint make the WebSocket flow strongly attributable to the extension.
- The encrypted frames include periodic tasking and response messages. A valid HMAC supports that the decoded response has not been altered in the captured message.
- The cookie record demonstrates collection of payment-form data from the browser. It does not establish that the form was submitted to a legitimate merchant or that a transaction was completed.
- The `invoice.bat` request aligns with browser download/endpoint events and the later installer chain.

## Screenshot

![PCAP HTTP request summary with unrelated query data redacted](../Screenshots/Network-Forensics/01-pcap-http-requests.png)

## Limitations

- This report covers the supplied PCAP only; absence of other traffic in the capture does not prove that no other C2 or exfiltration occurred.
- The server and victim IPs are lab-private addresses, not indicators for blocking on a production network.
- No raw decrypted response, encryption key, or payment values are published.

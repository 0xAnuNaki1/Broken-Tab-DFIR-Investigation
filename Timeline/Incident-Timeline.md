# Incident Timeline

Times below are normalized to UTC. Windows Event Viewer displayed local time as UTC+03:00; Sysmon event content and PCAP timestamps were converted accordingly. Times are approximate where the artifact records only second-level precision.

| Time (UTC) | Event | Evidence | Confidence |
|---|---|---|---|
| 2026-10-23 09:54:22 | Browser visits `http://web-exploitation.lab.ru:8000/payment.html` | Chromium History visit 44 | High |
| 2026-10-23 10:04:07 | Browser visits `http://cdn-research.lab.ru:8000/web-exploitation.html`; Crashpad report `099e48ce-0778-4b92-acb4-8754f2c18ba4.dmp` has matching timestamp | Chromium History visit 48; Crashpad metadata; minidump | High for temporal match |
| 2026-10-23 10:04:07 | Renderer access violation in `chrome.dll` during Blink CSS font feature values map iteration | WinDbg exception context, instruction, and stack | High |
| 2026-10-23 10:04:18 | Browser visits `/binary.html`, titled “Downloading Security Update...” | Chromium History visit 49 | High |
| 2026-10-23 10:04:18 | Chrome creates a temporary download file | Sysmon Event ID 11 | High |
| 2026-10-23 10:04:22 | Sysmon records `Course-Downloader.zip:Zone.Identifier`; referrer is `/binary.html`, host is `cdn-research.lab.ru:8000` | Sysmon Event ID 15 | High |
| 2026-10-23 10:05:03 | Victim `192.168.1.9:57928` establishes WebSocket to `192.168.1.12:8081/socket` | PCAP TCP stream 2, HTTP Upgrade and 101 response | High |
| 2026-10-23 10:06:45 | Victim requests `/invoice.bat` from `192.168.1.12:8000` | PCAP HTTP request | High |
| 2026-10-23 10:06:48 | Sysmon records Zone.Identifier metadata and execution activity associated with `invoice.bat` | Sysmon Events 11/15/1 | High |
| 2026-10-23 10:07:05 | Python runs `native_host/install.py` with the extension ID and interpreter path; launcher configuration and Native Messaging manifest are created | Sysmon process/file events and extension files | High |
| 2026-10-23 10:07 onward | Extension C2 responses include browser state/cookies; one authenticated response contains `payment_info` | Decrypted and HMAC-verified PCAP message; extension permissions | High for cookie collection |
| After observed collection | Scenario states the victim receives transaction notifications | Sherlock narrative only; no bank/issuer artifact supplied | Not independently verified |

## Notes

- The matching browser and Crashpad timestamps establish a strong temporal association, not sole causation by themselves.
- The observed crash stack and CVE association are discussed in [Crash-Dump-Analysis.md](../Evidence-Analysis/Crash-Dump-Analysis.md).
- Raw payment values and cryptographic key material are omitted.

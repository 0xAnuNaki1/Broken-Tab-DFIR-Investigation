# Downloads Analysis

## Status

**Completed from browser, Sysmon, and PCAP metadata.** The original downloaded ZIP and second-stage batch file are not included in the local case workspace, so their content hashes could not be calculated here.

## Questions answered

- First file: `Course-Downloader.zip`.
- Referrer: `http://cdn-research.lab.ru:8000/binary.html`.
- Second-stage file: `invoice.bat`, requested from `http://cdn-research.lab.ru:8000/invoice.bat` (resolved in the lab capture to `192.168.1.12:8000`).
- Chrome's History `downloads` and `downloads_url_chains` tables and the available Download Service `EntryDB` logs did not yield records in this evidence copy. The filename finding comes from Sysmon's Zone.Identifier data, not from guessing from the browser page title.

## Artifacts and observations

| Artifact | Observation | What it supports |
|---|---|---|
| Chromium History, visit 49 | `/binary.html`, title `Downloading Security Update...`, 2026-10-23 10:04:18 UTC | Browser visited the download landing page |
| Sysmon Event ID 11 | Chrome created temporary file `faa8a6e2-f34e-4a13-b40e-9717605c1ef8.tmp` under the user's Downloads directory | Browser-created download staging artifact |
| Sysmon Event ID 15 | `Course-Downloader.zip:Zone.Identifier`; `HostUrl=http://cdn-research.lab.ru:8000/`; `ReferrerUrl=http://cdn-research.lab.ru:8000/binary.html` | Identifies the archive filename and its source/referrer |
| Sysmon Event ID 15 | `invoice.bat:Zone.Identifier`; host URL points to the attacker-controlled lab server | Second-stage download metadata |
| PCAP TCP stream | HTTP `GET /invoice.bat`, destination port 8000; response length 563 bytes | Network retrieval of the second-stage payload |
| Sysmon process events | `invoice.bat` invokes a command shell and Python `install.py` with the extension ID and interpreter path | Installer execution and Native Messaging setup |

The Event Viewer screenshot displays local time as UTC+03:00; event payload fields and the packet capture are normalized to UTC in the correlated timeline.

## Why the LevelDB log did not help

The examined `Chrome/Data/profile/Default/Download Service/EntryDB/` directory contained only `LOCK`, `LOG`, and `LOG.old`; both log files were zero bytes. `Download Service/Files` was empty. Searching those files with `strings` therefore returned no download record. Empty files are absence of evidence from that source, not evidence that no download occurred.

## Reproduction workflow

### 1. Check Chromium download tables read-only

```bash
sqlite3 -readonly Chrome/Data/profile/Default/History
```

Then:

```sql
.tables
.schema downloads
.schema downloads_url_chains
SELECT * FROM downloads;
SELECT * FROM downloads_url_chains;
```

In this supplied copy, both download queries returned no rows.

### 2. Inspect Sysmon Event ID 15

On Kali with `python-evtx` installed:

```bash
evtx_dump.py EVTX/Incident-Sysmon.evtx |
grep -i -B 8 -A 12 'Course-Downloader.zip\|invoice.bat\|ZoneTransfer'
```

Event ID 15 is Sysmon's FileCreateStreamHash event. Review the stream name, hashes, and Zone.Identifier contents in the full event. The supplied Event Viewer screenshot captures the ZIP's Zone.Identifier and source/referrer values.

### 3. Inspect the HTTP request in the PCAP

```bash
tshark -r PCAP/incident.pcap \
  -Y 'http.request' \
  -T fields \
  -e frame.time -e ip.src -e tcp.srcport \
  -e ip.dst -e tcp.dstport -e http.request.method -e http.request.uri
```

To inspect the response body and headers, use Wireshark's **Follow TCP Stream** on the request flow. Do not execute extracted payloads.

### 4. Correlate the filename and execution chain

Search Sysmon Event IDs 1, 11, and 15 for the filename and extension directory. Compare event UTC time with the PCAP request and browser history. Preserve exact command lines in private working notes; redact user profile paths in public screenshots.

## Finding

The reliable filename for the first download is **`Course-Downloader.zip`**. The later network request identifies **`invoice.bat`** as the second-stage payload. The empty Chrome Download Service logs do not contradict these findings because Sysmon's Zone.Identifier stream and the PCAP provide independent evidence.

## Screenshot

![Redacted Sysmon Zone.Identifier evidence for Course-Downloader.zip](../Screenshots/Downloads-Analysis/01-sysmon-zone-identifier-redacted.png)

## Limitations

- Standalone copies of `Course-Downloader.zip` and `invoice.bat` were not present in the local extracted workspace when this report was prepared.
- The PCAP response size is metadata, not a substitute for a verified payload file hash.
- `Course-Downloader.zip` is identified by Sysmon's alternate data stream, not by a populated Chrome download record.

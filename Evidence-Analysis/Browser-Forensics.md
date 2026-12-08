# Browser Forensics: History and Crashpad Discovery

## Investigation status

**Status:** Completed. Chromium History and Crashpad were correlated with Sysmon download metadata, the staged extension, and later C2 activity.

This stage examines the Chromium profile supplied with the **Broken Tab** Sherlock. The goal is to preserve and inspect the History database, reconstruct the browsing sequence around the renderer crash, and identify the related Crashpad artifacts. The original evidence archive and raw browser database are not included in this repository.

## Evidence examined

| Artifact | Location in extracted evidence | Notes |
|---|---|---|
| Chromium History database | `Chrome/Data/profile/Default/History` | SQLite database containing URL records and individual visit records |
| History journal | `Chrome/Data/profile/Default/History-journal` | Zero-byte journal in the supplied copy |
| Crashpad metadata | `Chrome/Data/profile/Crashpad/metadata` | Contains references to report files |
| Crashpad settings | `Chrome/Data/profile/Crashpad/settings.dat` | Crashpad configuration artifact |
| Crash reports | `Chrome/Data/profile/Crashpad/reports/*.dmp` | Three MiniDump reports; one has a timestamp matching the relevant browser visit |

## Evidence preservation and inventory

The analysis was performed in Kali Linux. The History database was located with:

```bash
find . -type f -name 'History'
```

Observed path:

```text
./Chrome/Data/profile/Default/History
```

A separate working directory was created and the database plus its journal were copied before examination:

```bash
mkdir -p ~/DFIR-Work/Task1
cp -a Chrome/Data/profile/Default/History* ~/DFIR-Work/Task1/
```

The following commands were used to calculate hashes for the source and working copies:

```bash
sha256sum Chrome/Data/profile/Default/History*
sha256sum ~/DFIR-Work/Task1/History*
```

The captured output reports matching source and working-copy hashes:

| File | Size in supplied workspace | SHA-256 |
|---|---:|---|
| `History` | 262,144 bytes | `5522af1e6cb281bfd2134e78c6715e0a2a7387962ec6457bba0afd6822d829fb` |
| `History-journal` | 0 bytes | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |

The History hash was independently recalculated against the local extracted artifact and matched the value above. A zero-byte journal has the SHA-256 digest of the empty file. Hash agreement supports that the working copy matched the source at the time of acquisition; it does not by itself prove the source was unchanged before acquisition.

## SQLite examination

The working copy was opened read-only with SQLite:

```bash
sqlite3 --version
sqlite3 -readonly ~/DFIR-Work/Task1/History
```

The supplied screenshot records SQLite version `3.46.1`. The database tables were enumerated with:

```sql
.tables
```

Relevant tables identified were `urls`, `visits`, `downloads`, `downloads_url_chains`, and `visit_source`. The schemas of the principal tables were inspected with:

```sql
.schema visits
.schema urls
.schema downloads
```

The `urls` table stores URL and page-title metadata; `visits` stores individual visit events and links to `urls` through its URL identifier. The `downloads` table is the appropriate source for validating a downloaded file's path, byte counts, state, and associated URL chain. A visit title that says “Downloading Security Update...” is not, by itself, proof that a completed download exists.

## Browser timeline query

The supplied analysis joined `visits` to `urls` and converted Chromium's visit time from microseconds since the Windows epoch (1601-01-01) to UTC:

```sql
.headers on
.mode column

SELECT
    v.id AS visit_id,
    u.url,
    u.title,
    datetime(
        (v.visit_time / 1000000) - 11644473600,
        'unixepoch'
    ) AS visit_time_utc,
    v.from_visit,
    v.transition
FROM visits AS v
JOIN urls AS u ON v.url = u.id
ORDER BY v.visit_time DESC
LIMIT 30;
```

Selected records from the captured output:

| Visit ID | URL | Page title | Visit time (UTC) |
|---:|---|---|---|
| 44 | `http://web-exploitation.lab.ru:8000/payment.html` | Payment Form | 2026-10-23 09:54:22 |
| 45 | `http://cdn-research.lab.ru:8000/` | Research CDN | 2026-10-23 09:56:39 |
| 46 | `http://cdn-research.lab.ru:8000/research.html` | Browser Research | 2026-10-23 10:03:25 |
| 47 | `http://cdn-research.lab.ru:8000/` | Research CDN | 2026-10-23 10:03:44 |
| 48 | `http://cdn-research.lab.ru:8000/web-exploitation.html` | Web Exploitation Course | 2026-10-23 10:04:07 |
| 49 | `http://cdn-research.lab.ru:8000/binary.html` | Downloading Security Update... | 2026-10-23 10:04:18 |

The public report intentionally records only the payment-page URL and title shown in the artifact; it does not include any financial form values.

## Crashpad artifact discovery

Crash-related profile artifacts were found under:

```text
Chrome/Data/profile/Crashpad/
```

The following commands were used to inventory the directory and identify the reports:

```bash
find Chrome/Data/profile/Crashpad -maxdepth 3 -type f -printf '%p | %s bytes\n'
file Chrome/Data/profile/Crashpad/reports/*.dmp
TZ=UTC file Chrome/Data/profile/Crashpad/reports/*.dmp
strings -a Chrome/Data/profile/Crashpad/metadata
xxd -l 64 Chrome/Data/profile/Crashpad/reports/e84a326d-6fe3-42d3-b7be-d5acd2e8bbf8.dmp
```

The inventory and screenshots show three MiniDump reports:

| Minidump | Size | Report timestamp (UTC) |
|---|---:|---|
| `099e48ce-0778-4b92-acb4-8754f2c18ba4.dmp` | 441,552 bytes | 2026-10-23 10:04:07 |
| `e84a326d-6fe3-42d3-b7be-d5acd2e8bbf8.dmp` | 687,136 bytes | 2026-10-23 07:49:47 |
| `fc2d7df5-290e-49f2-bd4c-2bf267b1eb5c.dmp` | 710,992 bytes | 2026-10-23 07:50:06 |

The `strings` output associates the report names with Crashpad metadata. The `xxd` output for the second report begins with the `MDMP` signature, identifying the Windows MiniDump format; this header alone does not reveal the exception or crash cause.

## Correlation and finding

**Observation:** The browser visited the Web Exploitation Course URL at `2026-10-23 10:04:07 UTC`. A Crashpad report has the same UTC timestamp. The next captured visit, `/binary.html`, is at `10:04:18 UTC`.

**Evidence:** History visit ID 48 and the `099e48ce-0778-4b92-acb4-8754f2c18ba4.dmp` report share the `10:04:07 UTC` timestamp. WinDbg later displayed the dump session as `13:04:07 UTC+03:00`, which is the same instant.

**Analysis:** The matching timestamps strongly correlate the browser visit and the crash report in time. The `/binary.html` visit occurs 11 seconds later, so it should not be described as the page immediately preceding the crash based on these records. The next visit is independently correlated with the `Course-Downloader.zip` Zone.Identifier recorded by Sysmon Event ID 15; see [Downloads-Analysis.md](Downloads-Analysis.md).

**Conclusion:** The URL associated with the crash-time visit is:

```text
http://cdn-research.lab.ru:8000/web-exploitation.html
```

This is a temporal finding. Browser history and Crashpad timestamps alone do not establish that the page caused the crash.

## Supporting screenshots

The screenshots below preserve the submitted workflow and selected output. They are analysis captures, not substitutes for the original database or a reproducible query.

### Archive extraction and file inventory

![Archive extraction and evidence folder](../Screenshots/Browser-Forensics/00-archive-extraction.png)

### History artifact discovery, sizes, hashes, and working copy

![History artifact discovery, hashing, and working-copy commands](../Screenshots/Browser-Forensics/01-history-artifact-discovery.png)

### SQLite table and schema inspection

![Chromium SQLite tables and schema](../Screenshots/Browser-Forensics/02-chromium-database-schema.png)

### Reconstructed browser-history timeline

![Browser history timeline query output](../Screenshots/Browser-Forensics/03-browser-history-timeline.png)

### Crashpad file discovery

![Crashpad artifact discovery](../Screenshots/Browser-Forensics/04-crashpad-artifact-discovery.png)

### Minidump sizes and format identification

![Minidump inventory and format identification](../Screenshots/Browser-Forensics/05-minidump-identification.png)

## Limitations

- Browser history records visits; it does not independently prove malicious activity or causation.
- The visit titled “Downloading Security Update...” is not a verified completed download until the `downloads` and `downloads_url_chains` records are examined.
- The timestamp match is strong correlation, but precise event ordering may require more granular browser, Crashpad, and Windows event timestamps.
- The minidumps were subsequently examined in [Crash-Dump-Analysis.md](Crash-Dump-Analysis.md); that report contains the exception, instruction, call stack, and iterator-object analysis.
- The download tables and Download Service EntryDB did not provide records in this evidence copy; Sysmon and PCAP were used to corroborate the file names and transfer chain.

## Publication note

The original evidence archive, browser database, raw minidumps, and financial form values are intentionally excluded. HTB's publication rules should be checked before making any challenge-specific solution material public; this report does not include flags or financial details.




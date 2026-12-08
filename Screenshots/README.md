# Screenshot Catalog

Screenshots are supporting evidence for the written analysis; they do not replace the underlying artifact or reproducible commands. Original evidence data and unredacted screenshots remain outside this repository.

## Browser forensics

See [Browser-Forensics](Browser-Forensics/). Captures show archive extraction, History discovery and hash, SQLite schema, visit timeline, Crashpad discovery, and minidump format identification.

## Crash dump

See [Crash-Dump-Analysis](Crash-Dump-Analysis/). Captures show WinDbg exception/module details, thread listing, and the Chromium issue reference. The absolute addresses are specific to the supplied dump.

## Downloads

See [Downloads-Analysis](Downloads-Analysis/). The Event Viewer screenshot has account-specific paths redacted while retaining the Zone.Identifier filename, timestamps, and referrer.

## Network

See [Network-Forensics](Network-Forensics/). The request summary keeps the `/socket` and `/invoice.bat` observations; an unrelated query was redacted. The decryption-workflow screenshot has its embedded key redacted.

## Malware

The user-supplied Native Messaging screenshot is kept outside this folder because it exposes victim-specific Windows account paths. The manifest and launcher values are documented with those paths removed in the analysis report.

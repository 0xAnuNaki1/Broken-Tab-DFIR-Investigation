# Evidence Manifest

## Handling note

This is a hash manifest for the local evidence copies inspected during this case study. Original evidence files, minidumps, event logs, databases, PCAP, payloads, and the encrypted message are intentionally excluded from the portfolio. A hash identifies the reviewed copy; it does not prove the acquisition source was authentic or that the source was unchanged before acquisition.

## SHA-256

| Local evidence item | SHA-256 |
|---|---|
| Chromium History database | `5522af1e6cb281bfd2134e78c6715e0a2a7387962ec6457bba0afd6822d829fb` |
| Relevant Crashpad minidump | `180f0c231fbb85110969e2a607720aa93a9ddad197b0fe39d3a2bc95a5f06a6e` |
| Sysmon EVTX | `7b62a99e9955b31d86774dcfebc48b7fec60f4db069d833e6663bdc66bb9e296` |
| PCAP | `c48dcfb5ee3692a5c6624290509c133ed58b68755fcef6d26803a6c211ada0e5` |
| Extension manifest | `2e2af3435234e72f3b6816eb72286c8c96828051bc6ffc565fe16b0049ef020d` |
| Extension background worker (`core_nbag.js`) | `f74fd50d2f71f44edf67449866538e70b596023104d3a29d9cf95e122a152dd7` |
| Extension content script (`pyhlg7.js`) | `f136da41ab509b8a24d78678fffa65d790c6cdb524292cd35223f2edb352cb6b` |
| Extension content script (`xwrapwif12q.js`) | `326a57c74b3023a74a29d0096bd02dfe83e47977c16526d92322e82282cbab89` |
| Native host source (`chrome_agent.py`) | `2dc291275f8f7cc1c83856c3a9b99c64a37d62dbdd2fe4bd1dca93a13429b87d` |
| Installer (`install.py`) | `7a5278cdb0d816274824d16639d470ce2dc1fa3447f4dd43cc67d1953350caa6` |
| Native launcher (`util_bridge.exe`) | `6e4e12624320bef78c884ca0d64caf5f94ee2d7596fe350351d3a7fc5532d51a` |

## Recalculate locally

From the evidence root:

```bash
sha256sum \
  Chrome/Data/profile/Default/History \
  Chrome/Data/profile/Crashpad/reports/099e48ce-0778-4b92-acb4-8754f2c18ba4.dmp \
  EVTX/Incident-Sysmon.evtx \
  PCAP/incident.pcap
```

The ZIP and batch file do not have hashes here because standalone files were not found in the evidence workspace. Their names and source are supported by Sysmon and PCAP records.

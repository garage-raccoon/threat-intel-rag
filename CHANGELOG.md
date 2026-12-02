# Changelog

One entry per pipeline run (newest first), written by `scripts/run_pipeline.py`.

## 2026-12-02 run (00:32 UTC)
- **KEV** (catalog 2026.11.30, 1810 entries): 24 added, 1 changed, 0 removed
  - CVE-2023-25914: Danfoss AK-SM 800A Series Path Traversal Vulnerability (added 2026-11-25)
  - CVE-2023-25915: Danfoss AK-SM 800A Series Improper Input Validation Vulnerability (added 2026-11-25)
  - CVE-2025-41450: Danfoss AK-SM 800A Series Improper Authentication Vulnerability (added 2026-11-25)
  - CVE-2025-42884: SAP NetWeaver Improper Neutralization of Special Elements in Data Query Logic Vulnerability (added 2026-11-20)
  - CVE-2026-103406: Hewlett Packard Enterprise (HPE) Juniper Session Smart Conductor and Session Smart Router OS Command Injection Vulnerability (added 2026-11-25)
  - CVE-2026-120705: OSGeo GeoServer XML Injection Vulnerability (added 2026-11-27)
  - CVE-2026-123890: VMWare vCenter Authentication Bypass Using an Alternate Path or Channel Vulnerability (added 2026-11-20)
  - CVE-2026-125160: TYPO3 CMS Information Disclosure Vulnerability (added 2026-11-30)
  - CVE-2026-129243: OSGeo GeoServer Incorrect Authorization Vulnerability (added 2026-11-27)
  - CVE-2026-129448: Apache Roller Deserialization of Untrusted Data Vulnerability (added 2026-11-20)
  - CVE-2026-131914: Idunno AntiCsrf Deserialization of Untrusted Data Vulnerability (added 2026-11-24)
  - CVE-2026-132165: Drupal Core Remote Code Execution Vulnerability (added 2026-11-24)
  - … and 12 more (see `data/history/kev_history.jsonl`)
- **ATT&CK:** no new release (latest 20.1; 43 releases in history)
- **dbt:** 8 models built, 41/41 data tests passed
- **Embeddings:** 2086 passages + 616 markers: embedded 2702 new/changed, reused 0 from cache
- **Search eval** (free, no API): approved set: top-5 31/33, unanswerable stopped 7/9, answerable wrongly stopped 2/33; held-out set: top-5 47/50, unanswerable stopped 37/50, answerable wrongly stopped 2/50

## 2026-11-19 run (10:20 UTC)
- **KEV** (catalog 2026.11.18, 1786 entries): 4 added, 0 changed, 0 removed
  - CVE-2024-10441: Synology DiskStation Manager (DSM) Improper Encoding or Escaping of Output Vulnerability (added 2026-11-18)
  - CVE-2026-40217: BerriAI LiteLLM Unprotected Alternate Channel Vulnerability (added 2026-11-18)
  - CVE-2026-90436: Apache Axis Unsafe Reflection Vulnerability (added 2026-11-18)
  - CVE-2026-90817: Vanderbilt University Research Electronic Data Capture (REDCap) Code Injection Vulnerability (added 2026-11-18)
- **ATT&CK:** no new release (latest 20.1; 43 releases in history)
- **dbt:** 8 models built, 41/41 data tests passed
- **Embeddings:** 2062 passages + 616 markers: embedded 2678 new/changed, reused 0 from cache
- **Search eval** (free, no API): approved set: top-5 31/33, unanswerable stopped 7/9, answerable wrongly stopped 2/33; held-out set: top-5 47/50, unanswerable stopped 37/50, answerable wrongly stopped 2/50

## 2026-11-18 run (03:31 UTC)
- **KEV:** not modified since the last fetch (ETag unchanged); 1782 entries
- **ATT&CK:** no new release (latest 20.1; 43 releases in history)
- **dbt:** 8 models built, 22/22 data tests passed
- **Embeddings:** 2058 passages + 616 markers: embedded 0 new/changed, reused 2674 from cache
- **Search eval** (free, no API): approved set: top-5 31/33, unanswerable stopped 7/9, answerable wrongly stopped 2/33; held-out set: top-5 47/50, unanswerable stopped 39/50, answerable wrongly stopped 2/50

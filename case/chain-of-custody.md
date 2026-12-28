# Chain of Custody

> **Synthetic record for training and portfolio use.** The people, evidence and storage locations are fictional.

| | |
|---|---|
| **Case ID** | IR-2026-1117 |
| **Host** | `web01.example.test` (10.20.30.15) |
| **Lead investigator** | Analyst A (fictional) |
| **Evidence custodian** | Custodian B (fictional) |
| **Time standard** | UTC. Host clock compared with NTP at 10:38, offset under 1 second |

## Evidence register

All items were collected on 17 November 2026 by Analyst A.

| ID | Item | Source | Collected (UTC) | Method | Storage |
|---|---|---|---|---|---|
| E-001 | `sample_web_access.log`, 10,603 bytes | Apache access log | 10:52 | Read-only copy | EV-VAULT/IR-2026-1117/logs |
| E-002 | `web01-sda.dd`, 40 GiB | Full disk | 11:05 to 12:20 | `dc3dd` over write blocker | EV-VAULT/IR-2026-1117/disk, encrypted |
| E-003 | `web01-mem.lime`, 8 GiB | System memory | 10:40 | LiME kernel module | EV-VAULT/IR-2026-1117/memory, encrypted |
| E-004 | `avatar_7731.phtml` | `/var/www/html/uploads/avatars/` | 13:10 | Extracted from E-002 | Malware locker, password-protected archive |
| E-005 | `www-data` crontab, 27 bytes | `/var/spool/cron/crontabs/` | 13:18 | Extracted from E-002 | EV-VAULT/IR-2026-1117/host |
| E-006 | `.cache-u`, 4,182 bytes | `/tmp/` | 13:25 | Extracted from E-002 | Malware locker, password-protected archive |
| E-007 | `auth.log` and `syslog` | `/var/log/` | 13:32 | Extracted from E-002 | EV-VAULT/IR-2026-1117/logs |
| E-008 | `p.tgz`, 6,144 bytes | `/var/www/html/uploads/avatars/` | 13:40 | Extracted from E-002 | EV-VAULT/IR-2026-1117/host, restricted (credentials) |

Memory was captured first because it is the most volatile. The host was isolated from the network at 10:31 and left powered on until the memory capture finished. It was then shut down and the disk removed for imaging.

## SHA-256 hashes

| ID | SHA-256 | Type |
|---|---|---|
| E-001 | `3fd9c514281dc9ecdd6e2218232142fbd67b6aec885b8ebb81188642924abca3` | **Real**, matches the file in this repository |
| E-002 | `397db25bc0202eb6bff9f1e97804cc786bd4bd3913d81609c45a30be3b25bb86` | Synthetic |
| E-003 | `1dd865c0d51c5b33443fd7c7d75e59744a32395e63d20e9133722fd97a73d956` | Synthetic |
| E-004 | `784a56e6d94c06e7a2d1119f968a88044be0f20c0d749caa6db6851b85089112` | Synthetic |
| E-005 | `9f2d946da91cd20f89cb0c98f6cfce1642e38d9b6b0460ecd59f570ac95d7471` | Synthetic |
| E-006 | `b60665ea154cba2bee844de55b2042a06ffbdb11403b8d8fb1a316c796d405c8` | Synthetic |
| E-007 | `e934c9bca48eda445879613edb49fc673094e370b99e5a7588f2d5ec07e0d8eb` | Synthetic |
| E-008 | `15ce56ddfdb7af1690cac84516dbb95fb74a785779c8f0c08fb45a2fbe30ecfc` | Synthetic |

Synthetic values are hashes of a label, not of a file, so **do not load them into detection tools**. To reproduce one:

```bash
printf 'SYNTHETIC|IR-2026-1117|E-002' | sha256sum
```

## Transfer log

| Date and time (UTC) | Items | From | To | Purpose | Hash check |
|---|---|---|---|---|---|
| 2026-11-17 12:45 | E-001 to E-003 | Analyst A | Custodian B | Initial intake | Match |
| 2026-11-17 12:55 | E-002 (working copy) | Custodian B | Analyst A | Artifact extraction | Match |
| 2026-11-17 14:05 | E-004 to E-008 | Analyst A | Custodian B | Intake of extracted items | Match |
| 2026-11-17 14:20 | E-001 (working copy) | Custodian B | Analyst A | Timeline analysis | Match |
| 2026-11-18 16:30 | Working copies | Analyst A | Custodian B | Analysis complete | Match |

## Handling notes

- Originals stay sealed. All analysis uses working copies whose hashes were checked first.
- Loading LiME changes a small amount of memory on the live host. This was accepted in order to preserve volatile evidence.
- E-004 and E-006 must not be run or uploaded to public scanning services without approval from the case lead.
- E-008 contains application credentials. Access is limited to the investigation team.

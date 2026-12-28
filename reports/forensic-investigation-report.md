# Forensic Investigation Report

**Suspected web shell compromise of `web01.example.test`**

| | |
|---|---|
| **Case ID** | IR-2026-1117 |
| **Report date** | 18 November 2026 |
| **Severity** | High |
| **Status** | Contained, eradication pending |
| **Classification** | Synthetic case for training and portfolio use |

## 1. Executive findings

An attacker uploaded a web shell to `web01` through the portal's avatar upload form on 17 November 2026. They used it to run commands, install a scheduled task and download the application's configuration files.

- **Entry:** the upload form rejected two files, then accepted one with a `.phtml` extension. The server ran it as PHP.
- **Data loss:** a 6,144-byte archive of the portal's configuration directory was downloaded. It includes the database credentials, which must be treated as stolen.
- **Persistence:** a cron job ran a downloaded file every 15 minutes. It ran four times before isolation.
- **Privileges:** activity stayed within the `www-data` web account. No evidence of root access was found.
- **Exposure:** 1 hour 15 minutes from first web shell access (09:16:20) to isolation (10:31).

**Decision needed:** approve rebuilding the server from a trusted image, and rotate the database credentials now rather than after the rebuild.

## 2. Evidence and method

The evidence is listed in the [chain of custody](../case/chain-of-custody.md). The web log (E-001) was hashed, parsed with [`build_timeline.py`](../scripts/build_timeline.py) and reviewed by hand. The script parsed 65 events and flagged 41.

**What can be checked:** findings that cite E-001 can be reproduced from this repository, by line number. Findings that cite E-002 to E-008 are scenario facts, because those items are fictional and not included.

| Confidence | Meaning |
|---|---|
| Confirmed | Supported directly by evidence, or by two independent sources |
| Likely | Best explanation, but a gap remains |
| Not established | Attempted or possible, with no evidence of success |

## 3. Attack timeline

All times are UTC on 17 November 2026. See the [full generated timeline](../output/timeline.md).

| Time | Source | Event | Evidence |
|---|---|---|---|
| 09:02:11 | 203.0.113.45 | Scan with an Nmap user agent | E-001, lines 8 to 11 |
| 09:03:30 | 203.0.113.45 | Directory brute force. Finds `/uploads/` | E-001, lines 12 to 22 |
| 09:08:15 | 203.0.113.45 | Path traversal (400) and SQL injection (500) attempts | E-001, lines 28 to 29 |
| 09:13:05 | 203.0.113.45 | Two uploads rejected (415) | E-001, lines 33 to 34 |
| 09:16:02 | 203.0.113.45 | Upload accepted (200) | E-001, line 36 |
| 09:16:20 | 203.0.113.45 | **First web shell access**, 18 seconds later | E-001, line 37 |
| 09:17:01 | 203.0.113.45 | First command, `id`. Discovery continues to 09:22:30 | E-001, lines 38 to 45 |
| 09:34:07 | 198.51.100.77 | A second IP starts using the web shell | E-001, line 48 |
| 09:34:39 | 198.51.100.77 | Reads the database config (356 bytes returned) | E-001, line 49 |
| 09:38:02 | 198.51.100.77 | Downloads `u.sh` to `/tmp/.cache-u` | E-001, lines 51 to 52; E-006 |
| 09:41:33 | 198.51.100.77 | POST to the web shell, body not logged | E-001, line 54 |
| 09:42:05 | 198.51.100.77 | **Cron job now present** | E-001, line 55; E-005 |
| 09:45 | web01 | First cron run, then 10:00, 10:15 and 10:30 | E-007 |
| 09:47:18 | 198.51.100.77 | Archives the portal config directory | E-001, line 58; E-008 |
| 09:47:51 | 198.51.100.77 | **Downloads the archive** (6,144 bytes) | E-001, line 59 |
| 09:58:26 | 198.51.100.77 | `sudo -l` returns HTTP 500. Last attacker request | E-001, line 61 |
| 10:08 | SOC | Endpoint alert: `www-data` cron job runs a hidden file | Scenario |
| 10:31 | SOC | Host isolated from the network | Scenario |

## 4. Analysis

### 4.1 Initial access (likely)

The accepted upload and the first web shell request are 18 seconds apart and come from the same IP. The file recovered from disk (E-004) matches the requested path. The log does not record the uploaded file's name, so this link is a strong inference rather than direct proof.

The earlier path traversal and SQL injection attempts returned errors. Nothing shows that they succeeded.

### 4.2 Command execution (confirmed)

A 200 status alone does not prove that a command ran, so response sizes were compared with the expected output.

| Command | Bytes returned | Expected output |
|---|---|---|
| `id` | 54 | `uid=33(www-data) gid=33(www-data) groups=33(www-data)` plus newline = 54 |
| `whoami` | 9 | `www-data` plus newline = 9 |
| `crontab -l` (09:42:05) | 27 | `*/15 * * * * /tmp/.cache-u` plus newline = 27 |

Exact matches on three commands, together with the recovered files, confirm execution as `www-data`. This test works because the server logs body size (`%b`) and the web shell adds no wrapper text.

### 4.3 Persistence (confirmed)

`crontab -l` returned 0 bytes at 09:36:15 and 27 bytes at 09:42:05. The only logged request in between that could have made the change is the POST at 09:41:33. Its contents are unknown, but the recovered crontab (E-005) matches the 27-byte result.

### 4.4 Data theft (confirmed)

The archive was created at 09:47:18 and downloaded 33 seconds later. The logged size matches the file on disk (E-008). It holds the portal's `config` directory, including `db.php`.

### 4.5 Privilege escalation (not established)

- `cat /etc/shadow` returned 0 bytes, which is consistent with access denied.
- `sudo -l` returned HTTP 500 with no output.
- `auth.log` (E-007) shows no successful privilege change.

### 4.6 The two source IPs

The second IP went straight to the web shell with no scanning first, so it already knew the path. This could be one operator changing address or two people sharing access. The evidence does not settle which, and no attribution is made.

## 5. Persistence checks

| Location checked | Result | Evidence |
|---|---|---|
| Web root and upload directories | **Found:** one web shell, `avatar_7731.phtml` | E-002, E-004 |
| User crontabs | **Found:** `www-data` entry running `/tmp/.cache-u` | E-005 |
| `/tmp`, `/var/tmp`, `/dev/shm` | **Found:** `/tmp/.cache-u`, mode 0755 | E-006 |
| System cron (`/etc/crontab`, `/etc/cron.*`) | No unauthorised change | E-002 |
| systemd services and timers | No unauthorised change | E-002 |
| SSH `authorized_keys` | No unauthorised key | E-002 |
| Local accounts and `sudoers` | No unauthorised change | E-002, E-007 |
| Shell profiles and `ld.so.preload` | No unauthorised change | E-002 |
| Apache modules, `.htaccess`, PHP `auto_prepend_file` | No unauthorised change | E-002 |

A clean result here means nothing was found in that location. It does not prove the host is clean, which is one reason to rebuild it.

## 6. Indicators of compromise

Network indicators are defanged.

| Type | Indicator | Context | Confidence |
|---|---|---|---|
| IPv4 | `203.0.113[.]45` | Scanning, upload, first commands | High |
| IPv4 | `198.51.100[.]77` | Web shell use, payload hosting, data download | High |
| URL | `hxxp://198.51.100[.]77/u.sh` | Payload source | High |
| URI | `/uploads/avatars/avatar_7731.phtml` | Web shell | High |
| File | `/tmp/.cache-u` (4,182 bytes) | Downloaded payload | High |
| Cron | `*/15 * * * * /tmp/.cache-u` | Persistence as `www-data` | High |
| File | `/uploads/avatars/p.tgz` (6,144 bytes) | Staged archive | High |
| SHA-256 | See E-004 and E-006 in the chain of custody | Synthetic, do not deploy | - |
| User agent | `gobuster/3.6`, Nmap Scripting Engine | Scanning | Low, widely used |
| User agent | `python-requests/2.32.3` | Web shell client | Low, widely used |

**Behaviour to hunt for**, which outlasts any IP address:

- A script extension requested under an upload directory
- The web server process starting `sh`, `curl`, `crontab` or `tar`
- New crontab entries owned by a service account

## 7. MITRE ATT&CK mapping

| Tactic | Technique | Status |
|---|---|---|
| Reconnaissance | T1595.002 Vulnerability Scanning, T1595.003 Wordlist Scanning | Observed |
| Initial Access | T1190 Exploit Public-Facing Application | Observed |
| Execution | T1059.004 Unix Shell | Observed |
| Persistence | T1505.003 Web Shell, T1053.003 Cron | Observed |
| Credential Access | T1552.001 Credentials In Files | Observed |
| Credential Access | T1003.008 /etc/passwd and /etc/shadow | Attempted |
| Discovery | T1033, T1049, T1057, T1082, T1083, T1087.001 | Observed |
| Discovery | T1069.001 Local Groups (`sudo -l`) | Attempted |
| Command and Control | T1105 Ingress Tool Transfer | Observed |
| Collection | T1560.001 Archive via Utility | Observed |
| Exfiltration | T1041 Exfiltration Over C2 Channel | Observed, closest fit for a download through the same web server |

## 8. Containment and recovery

| Priority | Action | Owner | Status |
|---|---|---|---|
| Immediate | Isolate `web01` | SOC | Done, 10:31 |
| Immediate | Rotate the database credentials and every secret in the `config` directory | Application, DBA | **Open** |
| Immediate | Review database logs from 09:34 for use of the stolen credentials | DBA | **Open** |
| Immediate | Block both IPs and search other hosts for the IOCs | SOC | **Open** |
| 24 hours | Disable the upload feature until it is fixed | Application | Open |
| 24 hours | End active portal sessions | Application | Open |
| 72 hours | Rebuild from a trusted image. Do not clean in place | Infrastructure | Open |
| 72 hours | Check content restored from backup for the web shell | Infrastructure | Open |

### Prevent a repeat

1. **Fix the upload form.** Allow only known image types, check the content, re-encode images and generate random file names with a fixed extension.
2. **Stop uploads being executed.** Store them outside the web root and disable PHP for that path.
3. **Restrict outbound traffic** from web servers to approved destinations.
4. **Mount `/tmp` with `noexec`** and restrict crontab use with `/etc/cron.allow`.
5. **Alert on web server child processes**, and on scripts requested from upload directories.
6. **Turn off directory listing**, which exposed the contents of `/uploads/`.
7. **Log request bodies for upload paths** with ModSecurity or similar, and mask sensitive fields.

## 9. Gaps and open questions

| Gap | Effect | Next step |
|---|---|---|
| POST bodies were not logged | The uploaded file's name and the 09:41:33 command are unknown | Search memory (E-003) for request fragments |
| `/tmp/.cache-u` has not been analysed | What its four runs did is unknown | Static review, then an isolated sandbox |
| No outbound network records | Payload traffic and any further data theft cannot be ruled out | Obtain firewall and DNS logs from 09:38 |
| Database logs not reviewed | Use of the stolen credentials is unknown | DBA review from 09:34 |

## 10. Conclusion

The evidence supports a compromise through unrestricted file upload, followed by command execution, cron persistence and theft of configuration data. Root access was not established. The incident should stay open until the payload, network and database reviews are complete.

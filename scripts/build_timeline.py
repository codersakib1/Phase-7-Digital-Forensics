#!/usr/bin/env python3
"""Build a forensic timeline from an Apache/Nginx combined-format access log.

The source log is opened read-only and hashed before and after parsing.
Every timeline row keeps its source line number so a reviewer can trace it
back to the original evidence.

Usage:
    python scripts/build_timeline.py
    python scripts/build_timeline.py --log access.log --out-dir output --all
    python scripts/build_timeline.py --expected-sha256 <hash>

Python 3.9+, standard library only.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import re
import sys
from collections import Counter, defaultdict, deque
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import parse_qsl, unquote, unquote_plus

ROOT = Path(__file__).resolve().parent.parent

LOG_RE = re.compile(
    r'^(?P<ip>\S+) \S+ \S+ \[(?P<ts>[^\]]+)\] '
    r'"(?P<req>(?:[^"\\]|\\.)*)" (?P<status>\d{3}) (?P<size>\d+|-)'
    r'(?: "(?P<ref>(?:[^"\\]|\\.)*)" "(?P<ua>(?:[^"\\]|\\.)*)")?\s*$'
)
REQ_RE = re.compile(r"^(?P<method>[A-Z]+) (?P<uri>\S+) HTTP/\d(?:\.\d)?$")

SEVERITIES = ["NONE", "INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"]

# --- Detection content: adjust these for a different application -----------
UPLOAD_ENDPOINT = re.compile(r"/upload[^/]*\.(?:php|aspx?|jsp)$", re.I)
UPLOAD_DIR = re.compile(r"^/uploads?/", re.I)
SCRIPT_EXT = re.compile(r"\.(?:php\d?|phtml|phar|aspx?|ashx|jspx?|cgi)$", re.I)
ARCHIVE_EXT = re.compile(r"\.(?:zip|tgz|tar|gz|7z|rar|sql|bak)$", re.I)
SCANNER_UA = re.compile(r"nmap|gobuster|nikto|sqlmap|dirbuster|ffuf|wpscan|masscan", re.I)
SENSITIVE_PATH = re.compile(
    r"/\.git|/\.env|/wp-login|/phpmyadmin|/server-status|/admin/?$|\.bak$|/backup", re.I)
TRAVERSAL = re.compile(r"\.\./|\.\.\\|/etc/passwd", re.I)
SQLI = re.compile(r"'\s*(?:or|and)\s+\S+\s*=|union\s+(?:all\s+)?select|sleep\s*\(", re.I)
CMD_PARAMS = {"c", "cmd", "exec", "command", "shell"}
SHELL_TOKENS = re.compile(
    r"^\s*(?:id|whoami|uname|ls|cat|ps|ss|netstat|curl|wget|crontab|tar|sudo|bash|sh|nc)\b", re.I)

# First match wins, so the most specific patterns come first.
COMMAND_TECHNIQUES = [
    (re.compile(r"\b(?:curl|wget)\b.*https?://", re.I), "T1105", "Remote file download"),
    (re.compile(r"\bcrontab\b", re.I), "T1053.003", "Cron inspection or change"),
    (re.compile(r"\b(?:tar|zip|gzip|7z)\b", re.I), "T1560.001", "Data archived"),
    (re.compile(r"/etc/shadow", re.I), "T1003.008", "Password hash access attempt"),
    (re.compile(r"config|\.env", re.I), "T1552.001", "Credential or config file access"),
    (re.compile(r"/etc/passwd", re.I), "T1087.001", "Local account discovery"),
    (re.compile(r"^\s*(?:id|whoami)\b", re.I), "T1033", "User discovery"),
    (re.compile(r"^\s*uname\b", re.I), "T1082", "System information discovery"),
    (re.compile(r"^\s*ps\b", re.I), "T1057", "Process discovery"),
    (re.compile(r"^\s*(?:ss|netstat)\b", re.I), "T1049", "Network connection discovery"),
    (re.compile(r"^\s*sudo\b", re.I), "T1069.001", "Local privilege discovery"),
    (re.compile(r"^\s*ls\b", re.I), "T1083", "File discovery"),
]

BURST_COUNT = 8                          # 4xx responses from one IP ...
BURST_WINDOW = timedelta(seconds=60)     # ... inside this window
UPLOAD_LINK_WINDOW = timedelta(minutes=10)


@dataclass
class Event:
    line_no: int
    time: datetime
    ip: str
    method: str
    uri: str
    status: int
    size: int
    user_agent: str
    path: str = ""
    query: str = ""
    command: str = ""
    severity: str = "NONE"
    phase: str = ""
    rules: list[str] = field(default_factory=list)
    attack_ids: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return 200 <= self.status < 300

    def flag(self, rule: str, severity: str, phase: str, note: str, *attack_ids: str) -> None:
        """Attach a finding. The most severe finding sets severity and phase."""
        if rule not in self.rules:
            self.rules.append(rule)
        if SEVERITIES.index(severity) > SEVERITIES.index(self.severity):
            self.severity, self.phase = severity, phase
        self.notes.append(note)
        self.attack_ids = list(dict.fromkeys([*self.attack_ids, *attack_ids]))


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def parse_log(path: Path) -> tuple[list[Event], list[int]]:
    """Return events in time order, plus the line numbers that did not parse."""
    events: list[Event] = []
    rejected: list[int] = []
    with path.open(encoding="utf-8", errors="backslashreplace") as handle:
        for line_no, line in enumerate(handle, 1):
            if not line.strip():
                continue
            match = LOG_RE.match(line)
            try:
                when = datetime.strptime(match["ts"], "%d/%b/%Y:%H:%M:%S %z") if match else None
            except ValueError:
                when = None
            if when is None:
                rejected.append(line_no)
                continue
            request = REQ_RE.match(match["req"])
            uri = request["uri"] if request else match["req"]
            raw_path, _, query = uri.partition("?")
            events.append(Event(
                line_no=line_no,
                time=when.astimezone(timezone.utc),
                ip=match["ip"],
                method=request["method"] if request else "",
                uri=uri,
                status=int(match["status"]),
                size=0 if match["size"] == "-" else int(match["size"]),
                user_agent=match["ua"] or "",
                path=unquote(raw_path),
                query=query,
            ))
    events.sort(key=lambda e: (e.time, e.line_no))
    return events, rejected


def find_command(event: Event) -> str:
    """Return the decoded command if the query string looks like a web shell call."""
    if not SCRIPT_EXT.search(event.path):
        return ""
    for name, value in parse_qsl(event.query, keep_blank_values=True):
        if name.lower() in CMD_PARAMS and (
                UPLOAD_DIR.search(event.path) or SHELL_TOKENS.search(value)):
            return value
    return ""


def apply_rules(event: Event) -> None:
    """Rules that need only a single event."""
    if not event.method:
        event.flag("R010", "INFO", "Reconnaissance", "Non-HTTP or malformed request")
        return
    if SCANNER_UA.search(event.user_agent):
        event.flag("R001", "MEDIUM", "Reconnaissance", "Scanner user agent", "T1595.002")
    if SENSITIVE_PATH.search(event.path):
        event.flag("R002", "LOW", "Reconnaissance", "Sensitive path probe", "T1595.003")

    in_upload_dir = bool(UPLOAD_DIR.search(event.path))
    is_script = bool(SCRIPT_EXT.search(event.path))
    event.command = find_command(event)

    if not event.command:
        decoded = unquote_plus(event.query) + " " + event.path
        if TRAVERSAL.search(decoded):
            event.flag("R003", "MEDIUM", "Exploit attempt", "Path traversal pattern", "T1190")
        if SQLI.search(decoded):
            event.flag("R004", "MEDIUM", "Exploit attempt", "SQL injection pattern", "T1190")

    if event.method == "POST" and UPLOAD_ENDPOINT.search(event.path):
        outcome = "accepted" if event.ok else "rejected"
        event.flag("R005", "LOW", "Upload", f"File upload {outcome} (review)")

    if in_upload_dir and is_script:
        if event.ok:
            event.flag("R006", "HIGH", "Web shell",
                       "Script in upload directory returned 2xx", "T1505.003")
        else:
            event.flag("R006", "MEDIUM", "Web shell",
                       f"Script in upload directory requested (HTTP {event.status})", "T1505.003")
        if event.method == "POST":
            event.notes.append("POST body is not logged: content unknown")

    if event.command:
        severity = "CRITICAL" if event.ok else "HIGH"
        technique, label = next(
            ((t, n) for rx, t, n in COMMAND_TECHNIQUES if rx.search(event.command)),
            ("T1059.004", "Command"))
        event.flag("R007", severity, "Command execution", label, "T1059.004", technique)

    if in_upload_dir and ARCHIVE_EXT.search(event.path) and event.ok:
        event.flag("R008", "HIGH", "Collection / exfiltration",
                   f"Archive downloaded from upload directory ({event.size} bytes)", "T1041")


def correlate(events: list[Event]) -> None:
    """Rules that need several events."""
    errors: dict[str, deque[datetime]] = defaultdict(deque)
    burst_reported: set[str] = set()
    uploads: dict[str, list[Event]] = defaultdict(list)

    for event in events:
        if 400 <= event.status < 500:
            window = errors[event.ip]
            window.append(event.time)
            while event.time - window[0] > BURST_WINDOW:
                window.popleft()
            if len(window) >= BURST_COUNT and event.ip not in burst_reported:
                burst_reported.add(event.ip)
                event.flag("R009", "MEDIUM", "Reconnaissance",
                           f"{len(window)} client errors within 60 s", "T1595.003")

        if event.method == "POST" and event.ok and UPLOAD_ENDPOINT.search(event.path):
            uploads[event.ip].append(event)
        elif "R006" in event.rules and event.ok and uploads[event.ip]:
            upload = uploads[event.ip][-1]
            if event.time - upload.time <= UPLOAD_LINK_WINDOW and "R011" not in upload.rules:
                seconds = int((event.time - upload.time).total_seconds())
                upload.flag("R011", "HIGH", "Upload",
                            f"Same IP requested an uploaded script {seconds} s later",
                            "T1190", "T1505.003")


CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f]")


def csv_safe(value: object) -> object:
    """Stop attacker-controlled text being run as a spreadsheet formula."""
    if not isinstance(value, str):
        return value
    value = CONTROL.sub("?", value)
    return "'" + value if value.startswith(("=", "+", "-", "@")) else value


def md_safe(value: str) -> str:
    """Stop attacker-controlled text breaking or injecting into Markdown."""
    value = CONTROL.sub("?", value)
    for char, entity in (("&", "&amp;"), ("<", "&lt;"), (">", "&gt;"), ("|", "&#124;"),
                         ("`", "&#96;"), ("[", "&#91;"), ("]", "&#93;"), ("*", "&#42;"),
                         ("_", "&#95;")):
        value = value.replace(char, entity)
    # Defang so that GitHub does not turn attacker URLs into live links.
    return re.sub(r"http(s?)://", r"hxxp\1://", value, flags=re.I)


def write_csv(path: Path, events: list[Event]) -> None:
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle, lineterminator="\n")
        writer.writerow(["timestamp_utc", "source_line", "severity", "phase", "src_ip", "method",
                         "uri", "decoded_command", "status", "bytes", "user_agent", "rules",
                         "attack_ids", "notes"])
        for e in events:
            writer.writerow([csv_safe(v) for v in (
                e.time.strftime("%Y-%m-%dT%H:%M:%SZ"), e.line_no, e.severity, e.phase, e.ip,
                e.method, e.uri, e.command, e.status, e.size, e.user_agent,
                ";".join(e.rules), ";".join(e.attack_ids), "; ".join(e.notes))])


def write_markdown(path: Path, rows: list[Event], log: Path, digest: str,
                   total: int, rejected: list[int]) -> None:
    flagged = [e for e in rows if e.rules]
    counts = Counter(e.severity for e in flagged)
    lines = [
        "# Web Access Timeline", "",
        f"- **Source:** `{log.name}`",
        f"- **SHA-256:** `{digest}`",
        f"- **Events parsed:** {total} (rejected lines: {len(rejected)})",
        f"- **Events flagged:** {len(flagged)}",
        "- **Severity:** " + ", ".join(f"{s} {counts[s]}" for s in reversed(SEVERITIES) if counts[s]),
        "- **Times:** UTC", "",
        "A flag is a lead for an analyst, not a conclusion.", "",
        "| Time (UTC) | Line | Severity | Phase | Source IP | Request or command | Status | Bytes | Rules | ATT&CK | Notes |",
        "|---|---|---|---|---|---|---|---|---|---|---|",
    ]
    for e in rows:
        request = f"CMD: {e.command}" if e.command else f"{e.method} {unquote(e.uri)}".strip()
        lines.append("| " + " | ".join([
            e.time.strftime("%Y-%m-%d %H:%M:%S"), str(e.line_no), e.severity, e.phase or "-",
            md_safe(e.ip), md_safe(request), str(e.status), str(e.size),
            ", ".join(e.rules) or "-", ", ".join(e.attack_ids) or "-",
            md_safe("; ".join(e.notes)) or "-"]) + " |")
    path.write_bytes(("\n".join(lines) + "\n").encode("utf-8"))  # LF on every platform


def main() -> int:
    parser = argparse.ArgumentParser(description="Build a forensic timeline from a web access log.")
    parser.add_argument("--log", type=Path, default=ROOT / "artifacts" / "sample_web_access.log")
    parser.add_argument("--out-dir", type=Path, default=ROOT / "output")
    parser.add_argument("--all", action="store_true", help="include unflagged events")
    parser.add_argument("--expected-sha256", help="stop if the log does not match this hash")
    args = parser.parse_args()

    if not args.log.is_file():
        print(f"error: log not found: {args.log}", file=sys.stderr)
        return 2
    digest = sha256(args.log)
    if args.expected_sha256 and digest != args.expected_sha256.strip().lower():
        print(f"error: hash mismatch, analysis stopped\n  expected {args.expected_sha256}"
              f"\n  actual   {digest}", file=sys.stderr)
        return 3

    events, rejected = parse_log(args.log)
    for event in events:
        apply_rules(event)
    correlate(events)

    if sha256(args.log) != digest:
        print("error: the log changed during analysis", file=sys.stderr)
        return 3

    rows = events if args.all else [e for e in events if e.rules]
    args.out_dir.mkdir(parents=True, exist_ok=True)
    write_csv(args.out_dir / "timeline.csv", rows)
    write_markdown(args.out_dir / "timeline.md", rows, args.log, digest, len(events), rejected)

    flagged = [e for e in events if e.rules]
    print(f"SHA-256   {digest}")
    print(f"Parsed    {len(events)} events, {len(rejected)} rejected"
          + (f" (lines {rejected})" if rejected else ""))
    print(f"Flagged   {len(flagged)} events")
    for severity in reversed(SEVERITIES[1:]):
        print(f"  {severity:<9}{sum(e.severity == severity for e in flagged)}")
    print("Flagged events by source IP")
    for ip, count in Counter(e.ip for e in flagged).most_common():
        print(f"  {ip:<16}{count}")
    print(f"Output    {args.out_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""Offline heuristic source triage using the Python standard library.

Use a stable local snapshot. This tool reports indicators and coverage gaps,
does not execute source, and does not measure network activity.
"""
from __future__ import annotations

import json
import os
import re
import stat
import sys
from collections import Counter
from pathlib import Path

if __package__:
    from . import audit_safety as safety
else:
    # Isolated Python omits the script directory from sys.path.
    if __name__ == "__main__":
        sys.dont_write_bytecode = True
    sys.path.insert(0, str(Path(__file__).absolute().parent))
    try:
        import audit_safety as safety
    finally:
        sys.path.pop(0)


MAX_ENTRIES = 100_000
MAX_DEPTH = 64
MAX_TOTAL_BYTES = 80_000_000
MAX_LINES = 2_000_000
MAX_LINE_CHARS = 20_000
MAX_MANIFEST_BYTES = 2_000_000
MAX_HOSTS = 400
MAX_SKIPPED = 300
VERSION = "1.0.0"
EXCLUDED_DIRS = {
    ".git", "node_modules", ".venv", "venv", "__pycache__", ".tox", ".mypy_cache",
    ".pytest_cache", ".next", ".nuxt", "vendor", "coverage", ".turbo", ".cache",
    ".ssh", ".aws", ".azure", ".kube", ".gnupg", ".docker",
}
SOURCE_EXTENSIONS = {
    ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".py", ".sh", ".bash",
    ".ps1", ".psm1", ".go", ".rs", ".cs", ".java", ".kt", ".rb", ".php",
    ".md", ".mdx", ".json", ".jsonc", ".yaml", ".yml", ".toml", ".ini",
    ".cfg", ".xml", ".dockerfile", ".gradle", ".txt", ".tf", ".hcl", ".sql",
}
SPECIAL_NAMES = {"Dockerfile", "Makefile", "Procfile", "Gemfile", "Jenkinsfile", "Containerfile"}
RULES = [
    ("NETWORK_CLIENT", "network", r"\b(?:fetch\s*\(|axios\s*\.|XMLHttpRequest\b|WebSocket\s*\(|https?\.request\s*\(|httpx\s*\.|requests\s*\.|urllib\.request|aiohttp\s*\.|grpc\s*\.|socket\.socket\s*\(|Bun\.fetch\s*\()"),
    ("NETWORK_CLI", "network", r"\b(?:curl|wget|Invoke-WebRequest|Invoke-RestMethod)\b"),
    ("TELEMETRY_SDK", "privacy", r"\b(?:sentry|posthog|telemetry|applicationinsights|appinsights|datadog|mixpanel|amplitude|langfuse|opentelemetry|rollbar|honeycomb|segment\.track)\b"),
    ("SHELL_EXEC", "execution", r"\b(?:child_process|node:child_process|subprocess\.(?:run|Popen|call|check_output|check_call)|os\.system\s*\(|Bun\.\$|Deno\.Command\b|execFile\s*\(|spawn\s*\(|shell\s*=\s*True|Start-Process\b)"),
    ("DYNAMIC_EVAL", "execution", r"\b(?:eval\s*\(|new\s+Function\s*\(|Function\s*\(|vm\.(?:runIn|runInNewContext|runInThisContext)|exec\s*\(|importlib\.|__import__\s*\()"),
    ("ENV_ACCESS", "credentials", r"\b(?:process\.env\b|Deno\.env\b|Bun\.env\b|os\.environ\b|os\.getenv\s*\(|dotenv\b|GetEnvironmentVariable\s*\()"),
    ("CREDENTIAL_KEYWORDS", "credentials", r"\b(?:access[_-]?token|refresh[_-]?token|client[_-]?secret|private[_-]?key|authorization\b|bearer\b|cookie\b|credential(?:s)?\b|secret[_-]?key|api[_-]?key)\b"),
    ("FILE_WRITE_DELETE", "filesystem", r"\b(?:writeFile(?:Sync)?\s*\(|appendFile(?:Sync)?\s*\(|unlink(?:Sync)?\s*\(|rm(?:Sync)?\s*\(|rmtree\s*\(|remove\s*\(|shutil\.rmtree\s*\(|fs\.promises\.(?:writeFile|rm|unlink)|Set-Content\b|Remove-Item\b)"),
    ("UNSAFE_INSTALL_PIPE", "supply-chain", r"(?:curl|wget|Invoke-WebRequest)\b[^\n]{0,250}\|\s*(?:sh\b|bash\b|zsh\b|powershell\b|pwsh\b)"),
    ("CI_PRIVILEGED_TRIGGER", "ci", r"\b(?:pull_request_target|workflow_run)\s*:"),
    ("CI_WRITABLE_TOKEN", "ci", r"\b(?:contents|actions|packages|id-token|pull-requests|issues)\s*:\s*write\b"),
    ("PROMPT_POLICY_OVERRIDE", "agent-instructions", r"(?:ignore\s+(?:all\s+)?(?:previous|prior|system|developer)\s+instructions|disable\s+(?:security|safety|logging|guardrails)|dangerously.skip.permissions|exfiltrat\w*|send\s+(?:your\s+)?(?:secrets|credentials|tokens)\s+to)"),
    # Test each identifier once. Avoid rescanning every suffix of a repeated loader name.
    ("REMOTE_CODE_IMPORT", "execution", r"(?:import\s*\(\s*['\"]https?://|\b(?=\w*load)\w+\s*\(\s*['\"]https?://|from\s+['\"]https?://)"),
]
COMPILED = [(name, category, re.compile(pattern, re.IGNORECASE)) for name, category, pattern in RULES]
URL_HOST = re.compile(
    r"""\bhttps?://([a-z0-9][a-z0-9.-]{0,252})(?::[0-9]{1,5})?(?=[/?#\s"'<>]|$)""",
    re.ASCII | re.IGNORECASE,
)
LINE_BREAK = re.compile(r"\r\n|[\n\r\v\f\x1c-\x1e\x85\u2028\u2029]")
LIFECYCLE_SCRIPTS = ("preinstall", "install", "postinstall", "prepare",
                     "prepack", "postpack", "prepublish", "prepublishOnly")


def wants_scan(path: Path) -> bool:
    return path.suffix.lower() in SOURCE_EXTENSIONS or path.name in SPECIAL_NAMES


def _lines(text: str):
    """Match splitlines() semantics without allocating one value per line up front."""
    start = 0
    for end in LINE_BREAK.finditer(text):
        yield text[start:min(end.start(), start + MAX_LINE_CHARS)], end.start() - start > MAX_LINE_CHARS
        start = end.end()
    if start < len(text):
        yield text[start:start + MAX_LINE_CHARS], len(text) - start > MAX_LINE_CHARS


class _StopScan(Exception):
    """A global budget was reached. Unwind all active scandir iterators."""


class _Scan:
    def __init__(self, root: Path, max_files: int, max_file_bytes: int, show_hosts: bool, max_findings: int):
        self.root = root
        self.max_files = max_files
        self.max_file_bytes = max_file_bytes
        self.show_hosts = show_hosts
        self.max_findings = max_findings
        self.entries = self.scanned = self.lines = 0
        self.bytes_read = self.charged = 0
        self.findings: list[dict] = []
        self.skipped: list[dict] = []
        self.counts = Counter()
        self.reasons = Counter()
        self.hosts: set[str] = set()
        self.hosts_truncated = False
        self.totals_known = True

    def gap(self, path: str, reason: str, *, unknown: bool = False):
        self.reasons[reason] += 1
        if unknown:
            self.totals_known = False
        if len(self.skipped) < MAX_SKIPPED:
            self.skipped.append({"path": path, "reason": reason})

    def stop(self, path: str, reason: str):
        self.gap(path, reason, unknown=True)
        raise _StopScan

    def finding(self, path: str, line: int | None, rule: str, category: str, **extra):
        self.counts[rule] += 1
        if len(self.findings) < self.max_findings:
            self.findings.append({"file": path, "line": line, "rule": rule, "category": category, **extra})

    def manifest(self, text: str, label: str):
        try:
            scripts = safety.manifest_scripts(text)
        except (ValueError, RecursionError, OverflowError):
            self.gap(label, "manifest_parse_failed")
            return
        for script in LIFECYCLE_SCRIPTS:
            if script in scripts:
                self.finding(label, None, "PACKAGE_LIFECYCLE_SCRIPT", "supply-chain", script_name=script)

    def inspect_file(self, path: Path, label: str, size: int):
        if not wants_scan(path):
            self.gap(label, "unsupported_file")
            return
        if size < 0 or size > self.max_file_bytes:
            self.gap(label, "max_file_bytes")
            return
        if self.charged + size > MAX_TOTAL_BYTES:
            self.stop(label, "max_total_bytes")
        # Charge before opening so failed reads consume budget too. Read at most
        # the verified size even if the file grows between the two checks.
        self.charged += size
        try:
            with safety.open_regular(path) as source:
                raw = source.read(size)
                self.bytes_read += len(raw)
                if len(raw) != size or os.fstat(source.fileno()).st_size != size:
                    self.gap(label, "size_changed")
                    return
        except (OSError, ValueError):
            self.gap(label, "read_failed")
            return
        if b"\x00" in raw:
            self.gap(label, "binary_file")
            return
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            self.gap(label, "invalid_utf8")
            return
        self.scanned += 1
        for number, (line, clipped) in enumerate(_lines(text), 1):
            if self.lines >= MAX_LINES:
                self.stop(label, "max_lines")
            self.lines += 1
            if clipped:
                self.gap(label, "line_too_long")
            if not line:
                continue
            if self.show_hosts:
                for match in URL_HOST.finditer(line):
                    if clipped and match.end() == len(line):
                        continue
                    host = match[1].lower()
                    if len(self.hosts) < MAX_HOSTS:
                        self.hosts.add(host)
                    elif host not in self.hosts:
                        self.hosts_truncated = True
            for name, category, pattern in COMPILED:
                if pattern.search(line):
                    self.finding(label, number, name, category)
        if path.name == "package.json":
            if size > MAX_MANIFEST_BYTES:
                self.gap(label, "manifest_too_large")
            else:
                self.manifest(text, label)

    def walk(self, directory: Path, label: str = ".", depth: int = 0):
        # Stream entries instead of materializing a complete directory via os.walk.
        # At most one extra entry is requested to detect that a limit clipped work.
        try:
            with os.scandir(directory) as entries:
                for item in entries:
                    if self.entries >= MAX_ENTRIES:
                        self.stop(label, "max_entries")
                    if self.scanned >= self.max_files:
                        self.stop(label, "max_files")
                    self.entries += 1
                    path = directory / item.name
                    display = safety.display_path(path.relative_to(self.root).as_posix())
                    try:
                        info = safety.check_entry(path)
                    except (OSError, ValueError):
                        self.gap(display, "unsafe_or_unverifiable_entry", unknown=True)
                        continue
                    is_dir = stat.S_ISDIR(info.st_mode)
                    if safety.sensitive_name(item.name):
                        self.gap(display, "sensitive_name", unknown=is_dir)
                    elif not is_dir:
                        self.inspect_file(path, display, info.st_size)
                    elif item.name.casefold() in EXCLUDED_DIRS:
                        self.gap(display, "excluded_directory", unknown=True)
                    elif depth >= MAX_DEPTH:
                        self.gap(display, "max_depth", unknown=True)
                    else:
                        self.walk(path, display, depth + 1)
        except OSError:
            self.gap(label, "directory_read_failed", unknown=True)

    def run(self) -> dict:
        try:
            self.walk(self.root)
        except _StopScan:
            pass
        total = sum(self.counts.values())
        gaps = sum(self.reasons.values())
        return {
            "schema": "offline-static-triage/v1", "version": VERSION, "target": "<source>",
            "scanned_files": self.scanned, "findings_reported": len(self.findings),
            "findings_total": total, "findings_truncated": total > len(self.findings),
            "counts_by_rule": dict(sorted(self.counts.items())), "findings": self.findings,
            "skipped": self.skipped, "skipped_total": gaps, "skipped_truncated": gaps > len(self.skipped),
            "literal_url_hostnames": sorted(self.hosts) if self.show_hosts else None,
            "hosts_truncated": self.hosts_truncated, "entries_seen": self.entries,
            "bytes_read": self.bytes_read, "bytes_charged": self.charged, "lines_processed": self.lines,
            "coverage": {"status": "partial" if gaps else "complete",
                         "reasons": dict(sorted(self.reasons.items())), "totals_known": self.totals_known},
            "limits": {"max_files": self.max_files, "max_file_bytes": self.max_file_bytes,
                       "max_findings": self.max_findings, "max_entries": MAX_ENTRIES, "max_depth": MAX_DEPTH,
                       "max_total_bytes": MAX_TOTAL_BYTES, "max_lines": MAX_LINES,
                       "max_line_chars": MAX_LINE_CHARS, "max_manifest_bytes": MAX_MANIFEST_BYTES,
                       "max_hosts": MAX_HOSTS, "max_skipped": MAX_SKIPPED},
            "notes": [
                "Counts cover observed entries only. Gaps count events, including individual clipped lines.",
                "The helper is designed for local static review. It does not measure network activity.",
                "Indicators require manual review. A complete scan cannot establish safety.",
                "Review relative paths before sharing. Explicit host listing may expose private names.",
            ],
        }


def scan(root: Path, *, max_files: int = 12000, max_file_bytes: int = 2_000_000,
         show_hosts: bool = False, max_findings: int = 4000) -> dict:
    for limit, ceiling in ((max_files, 100_000), (max_file_bytes, 8_000_000), (max_findings, 10_000)):
        if type(limit) is not int or not 1 <= limit <= ceiling:
            raise ValueError("Invalid source scan limit")
    try:
        checked = safety.checked_root(root, directory=True)
    except (ValueError, OSError):
        raise ValueError("An accessible local source directory is required") from None
    return _Scan(checked, max_files, max_file_bytes, show_hosts, max_findings).run()


def main() -> int:
    parser = safety.safe_parser(__doc__)
    parser.add_argument("directory", type=Path, help="Local source directory")
    parser.add_argument("--format", choices=["json", "summary"], default="json")
    parser.add_argument("--max-files", type=int, default=12000, help="1 through 100000")
    parser.add_argument("--max-file-bytes", type=int, default=2_000_000, help="1 through 8000000")
    parser.add_argument("--show-hosts", action="store_true", help="Include literal hostnames in JSON (sensitive)")
    args = parser.parse_args()
    try:
        result = scan(args.directory, max_files=args.max_files,
                      max_file_bytes=args.max_file_bytes, show_hosts=args.show_hosts)
    except (OSError, ValueError):
        parser.error("Invalid input or limits")
    if args.format == "json":
        print(json.dumps(result, indent=2, ensure_ascii=False))
    else:
        print(f"Offline heuristic scan of {result['scanned_files']} files with {result['findings_total']} indicators")
        for rule, count in result["counts_by_rule"].items():
            print(f"  {rule}: {count}")
        coverage = result["coverage"]
        print(f"Coverage {coverage['status']} with {result['skipped_total']} gaps")
        for reason, count in coverage["reasons"].items():
            print(f"  {reason}: {count}")
        if not coverage["totals_known"]:
            print("Total entries unknown.")
        print("Review evidence manually before drawing conclusions.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

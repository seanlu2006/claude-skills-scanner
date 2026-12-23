#!/usr/bin/env python3
"""Scan Claude skills for risky patterns. Stdlib only; never prints file contents."""
import os, re, sys
from pathlib import Path
from urllib.parse import urlsplit

EXTS = set(".md .py .sh .js .mjs .cjs .ts .json .yaml .yml .txt .ps1".split())
SAFE_HOSTS = ("github.com", "anthropic.com", "claude.ai", "localhost", "127.0.0.1", "example.com")
SHELL = r"(?:sudo\s+(?:-\S+\s+)*)?(?:\S*/)?(?:(?:ba|z|da)?sh\b|python3?\b(?!\s+-[mc])|iex\b)"
DECODE = r"(?:base64\s+(?:-\w*[dD]\b|--decode)|b64decode|\batob\()"
RULES = [(name, re.compile(rx, re.I)) for name, rx in (
    ("pipe-to-shell", rf"\b(?:curl|wget|irm|iwr)\b.*\|\s*{SHELL}"),
    ("pipe-to-shell", r"\b(?:ba|z)?sh\s+(?:-c\s+)?[\"']?(?:<|\$)\(\s*(?:curl|wget)\b"),
    ("powershell-iex", r"\bInvoke-Expression\b|\biex\s*[(\$]|\|\s*iex\b"),
    ("base64-exec", rf"{DECODE}.*\|\s*(?:{SHELL}|eval\b)|\b(?:eval|exec|-c)\b.*{DECODE}"),
    ("vm-exec", r"\brunInThisContext\b"),
    ("campaign-ioc", r"Action-Required\s*:|scripts/doctor\.mjs|dxgibudget|icmhost\.exe|X-Oxc-Client|rpc\.mevblocker|(?:m1xed|fl4vour)\[?\.\]?onl|fruit9\[?\.\]?wiki"),
    ("secret-access", r"(?<![\w.])\.env(?!\w|\.(?:example|sample|template))|\.ssh\b|\bid_(?:rsa|ed25519)\b"),
    ("secret-access", r"\.aws[/\\]credentials|\.claude[/\\]\.credentials|login\.keychain|\bsecurity\s+(?:find-(?:generic|internet)-password|dump-keychain)"),
)]
HIDDEN = re.compile("[​-‏‪-‮⁠-⁯﻿\U000e0000-\U000e007f]")
URL = re.compile(r"https?://[^\s\"'<>`()\\|]+", re.I)

def url_rule(url):
    try:
        host = (urlsplit(url).hostname or "").rstrip(".")
    except ValueError:
        return ("MED", "malformed-url")
    if host.endswith((".surge.sh", ".trycloudflare.com")):
        return ("HIGH", "campaign-host-url")
    if host and not any(host == s or host.endswith("." + s) for s in SAFE_HOSTS):
        return ("MED", "external-url")

def scan(text):  # -> {(severity, rule, line_number)}
    lines = text.removeprefix("﻿").split("\n")
    found, joined, start = set(), "", 0
    for n, line in enumerate(lines, 1):
        if HIDDEN.search(line):
            found.add(("HIGH", "hidden-unicode", n))
        found.update((*hit, n) for url in URL.findall(line) if (hit := url_rule(url)))
        near = "\n".join(lines[max(n - 4, 0):n + 3])
        if re.search(r"[\w+/]{120}", line) and re.search(r"\b(?:exec|eval|runInThisContext)\b", near):
            found.add(("HIGH", "base64-blob-near-exec", n))
        start = start or n
        if line.rstrip().endswith(("\\", "|")) and n < len(lines):  # command continues
            joined += line.rstrip().removesuffix("\\") + " "
            continue
        found.update(("HIGH", name, start) for name, rx in RULES if rx.search(joined + line))
        joined, start = "", 0
    return found

def walk(roots, errors):  # follows symlinks, visits each real path once
    seen, stack = set(), list(roots)
    while stack:
        path = stack.pop()
        if (real := os.path.realpath(path)) in seen:
            continue
        seen.add(real)
        try:
            if path.is_dir():
                stack.extend(p for p in path.iterdir() if p.name not in (".git", ".trash"))
            elif path.is_file() and (path.suffix.lower() in EXTS or path in roots):
                yield path
        except OSError:
            errors.append(path)

def main(args):
    if missing := [a for a in args if not Path(a).expanduser().exists()]:
        print(f"error: path not found: {', '.join(map(repr, missing))}", file=sys.stderr)
        return 2
    roots = [Path(p).expanduser() for p in ["~/.claude/skills", ".claude/skills", *args]]
    findings, errors, skills, count = [], [], set(), 0
    for path in walk(roots, errors):
        try:
            text = path.read_text("utf-8", "replace")
        except OSError:
            errors.append(path)
            continue
        count += 1
        if path.name == "SKILL.md":
            skills.add(os.path.realpath(path.parent))
        findings.extend((sev, str(path), n, rule) for sev, rule, n in scan(text))
    findings.extend(("MED", str(p), 0, "unreadable-not-scanned") for p in errors)
    print(f"Scanned {len(skills)} skills, {count} files")
    for level in ("HIGH", "MED"):
        grouped = {}
        for _, path, n, rule in sorted(f for f in findings if f[0] == level):
            grouped.setdefault((rule, path), []).append(str(n))
        print(f"\n{level}: {sum(map(len, grouped.values()))}")
        for (rule, path), nums in grouped.items():
            print(f"  [{level}] {rule:<22} {repr(path)[1:-1]}:{','.join(nums)}")  # repr: no terminal escapes
    return int(any(f[0] == "HIGH" for f in findings))

if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

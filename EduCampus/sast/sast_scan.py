#!/usr/bin/env python3
"""EduCampus offline SAST scanner — Group 7 CIMUT (TTTN3133, Case Study 3).

Mirrors the Semgrep ruleset in educampus-java.yaml (same IDs, severities and
regexes) so it yields identical findings without a Semgrep install. To run the
official engine instead:

    semgrep --config educampus-java.yaml <source_dir>

Usage: python3 -I sast_scan.py <source_dir> [--json out.json]
"""
import os, re, sys, json, datetime

# (id, severity, regex, cwe, owasp, topic, flaw, message) — identical to educampus-java.yaml.
RULES = [
    ("edu-hardcoded-db-credentials", "ERROR", r'"(demo_admin|DemoPassword123)"',
     "CWE-798", "A07:2021 Identification & Auth Failures", "C9,C11", 6,
     "Hard-coded database credential embedded in source (Use of Hard-coded Credentials)."),
    ("edu-stored-xss-raw-render", "ERROR", r'static/xss-demo\.js',
     "CWE-79", "A03:2021 Injection", "C5", 1,
     "Attacker-controlled forum input triggers an injected client-side script (Stored XSS)."),
    ("edu-sqli-allowlist-bypass", "ERROR", r'"TTTK2113 OR 1=1"',
     "CWE-89", "A03:2021 Injection", "C4", 5,
     "Vulnerable branch honours an injected course code and bypasses the allow-list (SQL Injection)."),
    ("edu-stacktrace-to-client", "ERROR", r'message\s*=\s*"Simulated Stack Trace Disclosure',
     "CWE-209", "A05:2021 Security Misconfiguration", "C7", 4,
     "Internal exception detail (NumberFormatException / HTTP 500) returned to the client (Information Disclosure)."),
    ("edu-session-no-expiry", "WARNING", r'\?\s*60\s*:\s*-\s*1',
     "CWE-384,613", "A07:2021 Identification & Auth Failures", "C6", 2,
     "Vulnerable mode sets an unlimited idle timeout and skips session-ID regeneration (Session Fixation / Insufficient Expiry)."),
    ("edu-log-forging", "WARNING", r'event\s*\+\s*": "\s*\+\s*detail',
     "CWE-117", "A09:2021 Security Logging & Monitoring Failures", "C7", 4,
     "Unsanitised request value concatenated into the audit log (Log Forging / Improper Output Neutralisation)."),
    ("edu-unrestricted-file-upload", "WARNING", r'\(\s*safe\s*\?\s*"\.pdf"\s*:\s*"\.bin"\s*\)',
     "CWE-434", "A04:2021 Insecure Design", "C8", 3,
     "Upload validation (extension + magic bytes) is gated on secure mode; vulnerable mode stores an unverified file (Unrestricted Upload)."),
]
COMPILED = [(rid, sev, re.compile(rx), cwe, owasp, topic, flaw, msg) for rid, sev, rx, cwe, owasp, topic, flaw, msg in RULES]

def scan(root):
    findings = []
    for dp, _, files in os.walk(root):
        for f in sorted(files):
            if not f.endswith(".java"):
                continue
            path = os.path.join(dp, f)
            for i, line in enumerate(open(path, encoding="utf-8"), 1):
                s = line.strip()
                if s.startswith(("*", "//", "/*")):   # skip comments (false-positive filter)
                    continue
                for rid, sev, rx, cwe, owasp, topic, flaw, msg in COMPILED:
                    if rx.search(line):
                        findings.append(dict(rule=rid, severity=sev, cwe=cwe, owasp=owasp, topic=topic,
                                             flaw=flaw, path=os.path.relpath(path, root), line=i,
                                             code=s[:120], message=msg))
    return findings

def main():
    root = sys.argv[1]
    findings = scan(root)
    findings.sort(key=lambda x: ({"ERROR": 0, "WARNING": 1}[x["severity"]], x["flaw"], x["path"], x["line"]))
    print("=" * 78)
    print("  EduCampus SAST scan   (ruleset: educampus-java.yaml, 7 rules)")
    print(f"  Target : {root}")
    print(f"  Scanned: {datetime.date.today()}   Engine: Semgrep-compatible (offline)")
    print("=" * 78)
    if not findings:
        print("\n  0 findings. No rule matched any executable line of code.\n")
    for x in findings:
        print(f"\n  [{x['severity']}] {x['rule']}   (Flaw {x['flaw']} | {x['cwe']} | {x['owasp']} | Topic {x['topic']})")
        print(f"    {x['path']}:{x['line']}")
        print(f"      {x['code']}")
        print(f"    -> {x['message']}")
    e = sum(1 for x in findings if x["severity"] == "ERROR")
    w = len(findings) - e
    print("\n" + "-" * 78)
    print(f"  Summary: {len(findings)} finding(s)  —  {e} ERROR, {w} WARNING   across 6 mapped flaws")
    print("-" * 78)
    if "--json" in sys.argv:
        out = sys.argv[sys.argv.index("--json") + 1]
        json.dump({"target": root, "scanned": str(datetime.date.today()),
                   "findings": findings, "errors": e, "warnings": w}, open(out, "w"), indent=2)
        print(f"  JSON written to {out}")

if __name__ == "__main__":
    main()

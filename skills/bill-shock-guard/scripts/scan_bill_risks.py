#!/usr/bin/env python3
"""
bill-shock-guard: Zero-dependency static scanner for cloud, database,
and AI API bill-shock risks.

Rules (12):
  1.  unbounded-firestore-getdocs     HIGH      getDocs without limit()
  2.  unbounded-supabase-select       HIGH      Supabase select without bounds
  3.  useeffect-missing-deps-network  CRITICAL  useEffect network call, no deps
  4.  aggressive-polling-interval     HIGH      sub-5s network polling
  5.  missing-llm-max-tokens          HIGH      LLM call without output cap
  6.  unprotected-paid-api-route      CRITICAL  paid SDK route, no auth/limit
  7.  infinite-loop-network-call      CRITICAL  while-true loop w/ network call
  8.  recursive-trigger-self-write    CRITICAL  Firestore trigger writing back
                                                with no idempotency guard
  9.  unsubscribed-realtime-listener  HIGH      onSnapshot / channel never
                                                unsubscribed
  10. retry-storm-no-backoff          HIGH      catch-and-continue retry loop
                                                with no backoff or cap
  11. missing-cache-control           MEDIUM    GET route serving responses
                                                with no Cache-Control header
  12. unbounded-upload-size           MEDIUM    upload handler with no size cap

The scanner is a heuristic first pass. Auth enforced by a project-level
middleware file (middleware.ts / middleware.js with auth or rate-limit
checks) suppresses rule 6, because that protection is real even though it
is not visible inside the route file itself.
"""

import argparse
import json
import os
import re
import sys
from pathlib import Path

IGNORED_DIRS = {
    ".git", "node_modules", ".next", "dist", "build", "out",
    "__pycache__", ".venv", "venv", ".vercel", ".firebase", "coverage"
}

CODE_EXTENSIONS = {
    ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs",
    ".py", ".go", ".rb", ".php", ".vue", ".svelte"
}

PAID_SDK_RE = re.compile(
    r"(openai|anthropic|@google/genai|google\.generativeai|replicate|"
    r"fal\.ai|@fal-ai|elevenlabs|twilio|resend|sendgrid|stripe|"
    r"chat\.completions\.create|messages\.create|generateContent|"
    r"generate_content|generateVideos)",
    re.IGNORECASE,
)

AUTH_OR_LIMIT_RE = re.compile(
    r"(ratelimit|rate_limit|rateLimiter|limiter|upstash|arcjet|"
    r"getServerSession|getSession|verifyIdToken|requireAuth|auth\(\)|"
    r"currentUser|checkAuth|Authorization)",
    re.IGNORECASE,
)

HANDLER_EXPORT_RE = re.compile(
    r"export\s+(?:async\s+)?function\s+(GET|POST|PUT|PATCH|DELETE)\b|"
    r"export\s+const\s+(GET|POST|PUT|PATCH|DELETE)\b"
)

GET_HANDLER_RE = re.compile(
    r"export\s+(?:async\s+)?function\s+GET\b|export\s+const\s+GET\b"
)


def strip_line_comments(line: str, is_python: bool = False) -> str:
    """Remove single-line comments so comment text does not mask real risks."""
    if is_python:
        in_single = False
        in_double = False
        escape = False
        for i, ch in enumerate(line):
            if escape:
                escape = False
                continue
            if ch == "\\":
                escape = True
                continue
            if ch == "'" and not in_double:
                in_single = not in_single
            elif ch == '"' and not in_single:
                in_double = not in_double
            elif ch == "#" and not in_single and not in_double:
                return line[:i]
        return line
    # Remove // comments not preceded by : (avoids stripping https://)
    return re.sub(r"(?<!:)//.*$", "", line)


def extract_balanced_call(text: str, open_paren_idx: int) -> str:
    """Extract a balanced (...) call expression starting at open_paren_idx."""
    depth = 0
    in_single = False
    in_double = False
    in_backtick = False
    escape = False

    for idx in range(open_paren_idx, min(len(text), open_paren_idx + 4000)):
        ch = text[idx]
        if escape:
            escape = False
            continue
        if ch == "\\":
            escape = True
            continue
        if in_single:
            if ch == "'":
                in_single = False
            continue
        if in_double:
            if ch == '"':
                in_double = False
            continue
        if in_backtick:
            if ch == "`":
                in_backtick = False
            continue

        if ch == "'":
            in_single = True
        elif ch == '"':
            in_double = True
        elif ch == "`":
            in_backtick = True
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return text[open_paren_idx:idx + 1]
    return text[open_paren_idx:open_paren_idx + 1200]


def iter_source_files(root: Path, extra_ignores: set[str]):
    for dirpath, dirnames, filenames in os.walk(root):
        rel_dir = Path(dirpath).relative_to(root).as_posix()
        kept = []
        for d in dirnames:
            if d in IGNORED_DIRS:
                continue
            cand = f"{rel_dir}/{d}" if rel_dir != "." else d
            if any(cand == ig or cand.startswith(ig + "/") for ig in extra_ignores):
                continue
            kept.append(d)
        dirnames[:] = kept

        for fname in filenames:
            fpath = Path(dirpath) / fname
            if fpath.suffix.lower() in CODE_EXTENSIONS:
                rel_file = fpath.relative_to(root).as_posix()
                if any(rel_file == ig or rel_file.startswith(ig + "/") for ig in extra_ignores):
                    continue
                yield fpath


def scan_file(fpath: Path, root: Path, text: str, project_guards: dict):
    findings = []

    is_python = fpath.suffix.lower() == ".py"
    raw_lines = text.splitlines()
    code_lines = [strip_line_comments(line, is_python=is_python) for line in raw_lines]
    code_text = "\n".join(code_lines)
    rel_path = fpath.relative_to(root).as_posix()

    def add(severity, layer, rule, line_no, reason):
        findings.append({
            "severity": severity,
            "layer": layer,
            "rule": rule,
            "file": rel_path,
            "line": line_no,
            "snippet": raw_lines[line_no - 1].strip() if 0 < line_no <= len(raw_lines) else rel_path,
            "reason": reason,
        })

    # Route detection: by path, by route.* filename, or by exported HTTP
    # handlers, so the result does not depend on which folder was scanned.
    norm_path = rel_path.lower()
    is_api_route = (
        any(seg in norm_path for seg in ("/api/", "api/", "/routes/", "functions/"))
        or fpath.name.lower().startswith("route.")
        or bool(HANDLER_EXPORT_RE.search(code_text))
    )

    # 1. Unbounded Firestore getDocs without limit()
    for match in re.finditer(r"\bgetDocs\s*\(", code_text):
        call = extract_balanced_call(code_text, match.end() - 1)
        if "limit(" in call:
            continue
        inner = call[1:-1].strip() if call.startswith("(") and call.endswith(")") else call
        # getDocs(queryVariable) where the query is built elsewhere in the
        # file with limit() is bounded, even if the limit() call sits many
        # lines above the getDocs call.
        if re.fullmatch(r"[A-Za-z_$][\w$]*", inner) and "limit(" in code_text:
            continue
        line_no = code_text[:match.start()].count("\n") + 1
        add("HIGH", "Database Read Amplifier", "unbounded-firestore-getdocs",
            line_no, "getDocs() called without a visible limit() constraint.")

    # 2. Supabase select without .limit() / .range() / .single()
    # Only real Supabase query chains count: a .from(...).select(...) chain,
    # or a .select( call in a file that actually uses Supabase. A bare
    # .select('*') from an unrelated library (D3, jQuery) is not a query.
    flagged_select_lines = set()
    for match in re.finditer(r"\.from\s*\([^)]*\)\s*\.select\s*\(", code_text):
        line_no = code_text[:match.start()].count("\n") + 1
        window = "\n".join(code_lines[line_no - 1:min(len(code_lines), line_no + 7)])
        if not re.search(r"\.(limit|range|single|maybeSingle)\s*\(", window):
            flagged_select_lines.add(line_no)
            add("HIGH", "Database Read Amplifier", "unbounded-supabase-select",
                line_no, "Supabase select() without .limit(), .range(), or .single().")
    if re.search(r"supabase", code_text, re.IGNORECASE):
        for i, line in enumerate(code_lines, start=1):
            if ".select(" in line and ".from(" not in line and i not in flagged_select_lines:
                window = "\n".join(code_lines[i - 1:min(len(code_lines), i + 6)])
                if not re.search(r"\.(limit|range|single|maybeSingle)\s*\(", window):
                    add("HIGH", "Database Read Amplifier", "unbounded-supabase-select",
                        i, "Supabase select() without .limit(), .range(), or .single().")

    # 3. React useEffect containing network/API call without dependency array
    for match in re.finditer(r"\buseEffect\s*\(", code_text):
        open_paren = match.end() - 1
        call_block = extract_balanced_call(code_text, open_paren)
        if re.search(r"\b(fetch|axios|getDocs|generateContent|completions\.create)\b", call_block):
            if not re.search(r"\}\s*,\s*\[", call_block):
                line_no = code_text[:match.start()].count("\n") + 1
                add("CRITICAL", "Client Loop Trap", "useeffect-missing-deps-network",
                    line_no, "useEffect with network/API call is missing a dependency array.")

    # 4. Aggressive setInterval polling (< 5000ms) with network calls
    for i, line in enumerate(code_lines, start=1):
        if "setInterval(" in line:
            window = "\n".join(code_lines[i - 1:min(len(code_lines), i + 12)])
            interval_match = re.search(r",\s*(\d+)\s*\)", window)
            has_network = re.search(r"\b(fetch|axios|getDocs|supabase|api)\b", window, re.IGNORECASE)
            if interval_match and has_network and int(interval_match.group(1)) < 5000:
                add("HIGH", "Client Loop Trap", "aggressive-polling-interval",
                    i, f"Network polling interval is {interval_match.group(1)}ms (< 5000ms).")

    # 5. LLM API calls missing max_tokens / maxOutputTokens
    for i, line in enumerate(code_lines, start=1):
        if re.search(r"(completions\.create|messages\.create|generateContent|generate_content)\s*\(", line):
            window = "\n".join(code_lines[max(0, i - 2):min(len(code_lines), i + 18)])
            if not re.search(r"(max_tokens|max_completion_tokens|maxOutputTokens|max_output_tokens)", window):
                add("HIGH", "AI Token Burn", "missing-llm-max-tokens",
                    i, "LLM generation call without explicit max_tokens / maxOutputTokens cap.")

    # 6. API route calling paid SDK without visible auth or rate limiting.
    # A project middleware file that itself performs auth or rate limiting
    # protects every route under it, so it suppresses this per-file finding.
    if (
        is_api_route
        and PAID_SDK_RE.search(code_text)
        and not AUTH_OR_LIMIT_RE.search(code_text)
        and not project_guards.get("middleware_guard")
    ):
        add("CRITICAL", "Unprotected Paid Endpoint", "unprotected-paid-api-route",
            1, "API/function file invokes a paid SDK with no visible auth or rate limiting.")

    # 7. Network/AI call inside while(true) / while True loop
    for i, line in enumerate(code_lines, start=1):
        if re.search(r"\bwhile\s*(\(\s*true\s*\)|True\s*:)", line):
            window = "\n".join(code_lines[i - 1:min(len(code_lines), i + 15)])
            if re.search(r"\b(fetch|axios|requests\.|httpx\.|completions\.create|generateContent)\b", window):
                add("CRITICAL", "Client/Server Loop Trap", "infinite-loop-network-call",
                    i, "Unbounded while-true loop containing network or paid API call.")

    # 8. Firestore trigger that writes back with no idempotency guard.
    # onDocumentUpdated/onDocumentWritten firing on its own write is the
    # classic recursive billing loop; a guard flag check is the standard fix.
    trigger_match = re.search(r"onDocument(Updated|Written|Created)", code_text)
    if trigger_match and re.search(
        r"(\.update\s*\(|\.set\s*\(|updateDoc\s*\(|setDoc\s*\(|\.add\s*\()", code_text
    ) and not re.search(r"(processed|idempot|already|guard)", code_text, re.IGNORECASE):
        line_no = code_text[:trigger_match.start()].count("\n") + 1
        add("CRITICAL", "Database Read/Write Amplifier", "recursive-trigger-self-write",
            line_no,
            "Firestore trigger performs writes with no visible idempotency guard; "
            "if it writes to the same document it re-triggers itself in an infinite billing loop.")

    # 9. Realtime listeners never unsubscribed
    if not re.search(r"(unsubscribe|unsub\b)", code_text, re.IGNORECASE):
        for i, line in enumerate(code_lines, start=1):
            if "onSnapshot(" in line:
                add("HIGH", "Database Read Amplifier", "unsubscribed-realtime-listener",
                    i, "Firestore onSnapshot listener with no unsubscribe anywhere in the file; "
                       "every mount adds another billed listener.")
    if not re.search(r"(removeChannel|unsubscribe)", code_text, re.IGNORECASE):
        for i, line in enumerate(code_lines, start=1):
            if ".channel(" in line:
                window = "\n".join(code_lines[i - 1:min(len(code_lines), i + 5)])
                if ".subscribe(" in window:
                    add("HIGH", "Database Read Amplifier", "unsubscribed-realtime-listener",
                        i, "Supabase realtime channel subscribed with no removeChannel/unsubscribe "
                           "anywhere in the file.")

    # 10. Retry storm: catch-and-continue loop with no backoff or sleep
    for i, line in enumerate(code_lines, start=1):
        if re.search(r"\bwhile\s*(\(\s*true\s*\)|\(\s*1\s*\)|True\s*:)|\bfor\s*\(\s*;\s*;\s*\)", line):
            window = "\n".join(code_lines[i - 1:min(len(code_lines), i + 15)])
            has_catch = re.search(r"\b(catch|except)\b", window)
            has_retry_signal = ("continue" in window) or re.search(r"retry", window, re.IGNORECASE)
            has_backoff = re.search(r"(setTimeout|sleep|backoff|delay|wait\s*\()", window, re.IGNORECASE)
            if has_catch and has_retry_signal and not has_backoff:
                add("HIGH", "Retry Storm", "retry-storm-no-backoff",
                    i, "Infinite retry loop (catch and continue) with no backoff, sleep, or attempt cap; "
                       "a failing paid call is retried at full speed forever.")

    # 11. GET API route serving responses with no Cache-Control header
    if is_api_route and GET_HANDLER_RE.search(code_text) and re.search(r"(NextResponse|Response)", code_text):
        if not re.search(r"Cache-Control", code_text, re.IGNORECASE):
            line_no = code_text[:GET_HANDLER_RE.search(code_text).start()].count("\n") + 1
            add("MEDIUM", "Storage & Egress Leak", "missing-cache-control",
                line_no, "GET route returns responses with no Cache-Control header anywhere in the file; "
                         "every request re-runs the function and re-bills egress instead of hitting a CDN cache.")

    # 12. Upload handler with no file size cap
    if is_api_route and re.search(r"(formData\s*\(|multipart|req\.file|upload)", code_text):
        if not re.search(r"(maxFileSize|MAX_FILE|fileSize|sizeLimit|content-length)", code_text, re.IGNORECASE):
            add("MEDIUM", "Storage & Egress Leak", "unbounded-upload-size",
                1, "Upload handler with no visible file size cap; oversized uploads bill storage and egress without limit.")

    return findings


def main():
    parser = argparse.ArgumentParser(description="Scan a codebase for bill-shock risks.")
    parser.add_argument("target", nargs="?", default=".", help="Directory to scan")
    parser.add_argument("--json", action="store_true", help="Output JSON format")
    parser.add_argument(
        "--ignore",
        action="append",
        default=[],
        help="Relative directory or file path to ignore (can be repeated)."
    )
    parser.add_argument(
        "--fail-on",
        choices=["CRITICAL", "HIGH", "MEDIUM", "NONE"],
        default="NONE",
        help="Exit with code 1 if findings at or above this severity exist (useful for CI/CD)."
    )
    args = parser.parse_args()

    root = Path(args.target).resolve()
    if not root.exists():
        print(f"Error: Path not found: {root}", file=sys.stderr)
        sys.exit(2)

    extra_ignores = {p.strip("/").replace("\\", "/") for p in args.ignore}

    items = []
    for fpath in iter_source_files(root, extra_ignores):
        try:
            text = fpath.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        items.append((fpath, text))

    # Project-level guard: a middleware file that performs auth or rate
    # limiting protects all routes under it (see rule 6).
    middleware_guard = any(
        fpath.name.lower().startswith("middleware.")
        and AUTH_OR_LIMIT_RE.search(text)
        for fpath, text in items
    )
    project_guards = {"middleware_guard": middleware_guard}

    all_findings = []
    for fpath, text in items:
        all_findings.extend(scan_file(fpath, root, text, project_guards))
    files_scanned = len(items)

    severity_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2}
    all_findings.sort(key=lambda x: (severity_order.get(x["severity"], 9), x["file"], x["line"]))

    if args.json:
        print(json.dumps({
            "scanned_files": files_scanned,
            "total_findings": len(all_findings),
            "findings": all_findings
        }, indent=2))
    else:
        print(f"# Bill-Shock Guard Scan ({files_scanned} files scanned)")
        if not all_findings:
            print("No obvious static bill-shock hotspots detected. Still verify middleware & provider caps.")
        else:
            for idx, f in enumerate(all_findings, start=1):
                print(f"\n{idx}. [{f['severity']}] {f['layer']} — `{f['rule']}`")
                print(f"   - File: `{f['file']}:{f['line']}`")
                print(f"   - Why: {f['reason']}")
                print(f"   - Code: `{f['snippet']}`")

    if args.fail_on != "NONE":
        threshold = severity_order[args.fail_on]
        if any(severity_order.get(f["severity"], 9) <= threshold for f in all_findings):
            sys.exit(1)


if __name__ == "__main__":
    main()

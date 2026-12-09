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
  11. missing-cache-control           MEDIUM    public GET route serving
                                                responses with no Cache-Control
  12. unbounded-upload-size           MEDIUM    upload handler with no size cap

Inline suppression: put a comment on the flagged line, or on the line
directly above it:

    // bill-shock-guard: ignore unprotected-paid-api-route
    /* bill-shock-guard: ignore */          (suppresses every rule there)

A project-level middleware file suppresses rule 6 only when, after
comments and strings are stripped, it really performs auth or rate
limiting AND its matcher (when one is configured) actually covers API
routes. An outgoing `Authorization` header on a fetch/SDK call is NOT
authentication: it never suppresses rule 6.
"""

from __future__ import annotations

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
    r"fal\.ai|@fal-ai|fal-ai/|fal\.run|elevenlabs|twilio|resend|sendgrid|stripe|"
    r"chat\.completions\.create|messages\.create|generateContent|"
    r"generate_content|generateVideos)",
    re.IGNORECASE,
)

# Generic container folders that break an `api` route chain: a
# library module under api/lib/ or api/utils/ is not a route handler
# just because an ancestor folder is named `api`.
NON_ROUTE_DIR_SEGMENTS = {"lib", "libs", "utils", "util", "helpers", "common"}


def _api_segment_forms_route(dir_segments) -> bool:
    """True when an `api` folder segment really routes to the file.

    Only the LAST `api` segment matters: it counts as a route segment
    only when every folder between it and the file is a plausible
    route folder. A generic container folder (see
    NON_ROUTE_DIR_SEGMENTS) in between breaks the chain. Shared by
    single-file and directory scans so both modes judge the same path
    the same way (round-5 maintenance).
    """
    if "api" not in dir_segments:
        return False
    last_api = len(dir_segments) - 1 - dir_segments[::-1].index("api")
    between = dir_segments[last_api + 1:]
    return not any(seg in NON_ROUTE_DIR_SEGMENTS for seg in between)

# Real server-side protection only. Deliberately absent: the bare word
# "Authorization". Sending an Authorization header to a paid provider is
# an outgoing credential, not an inbound auth check (audit finding F5).
# The bare token "limiter" needs a non-letter boundary: without one it
# matched ordinary words such as "delimiter" / "csvDelimiter" and
# silenced rule 6 on unprotected routes (round-2 audit finding M3).
AUTH_OR_LIMIT_RE = re.compile(
    r"(ratelimit|rate_limit|rateLimiter|(?<![A-Za-z])limiter\b|upstash|arcjet|"
    r"getServerSession|verifyIdToken|verifySessionToken|verifySession|"
    r"requireAuth|requireAuthentication|checkAuth|isAuthenticated|"
    r"currentUser|getSession\s*\(|auth\s*\(\s*\)|clerkMiddleware|"
    r"withAuth|verifyToken|authenticate\s*\()",
    re.IGNORECASE,
)

HANDLER_EXPORT_RE = re.compile(
    r"export\s+(?:async\s+)?function\s+(GET|POST|PUT|PATCH|DELETE)\b|"
    r"export\s+const\s+(GET|POST|PUT|PATCH|DELETE)\b"
)

FRAMEWORK_ROUTE_RE = re.compile(
    r"\b(?:app|router|server|fastify|hono|api)\.(?:get|post|put|patch|delete|all)\s*\(|"
    r"@(?:app|router|bp|blueprint)\.(?:get|post|put|patch|delete|route)\s*\(|"
    r"\bRoute::(?:get|post|put|patch|delete)\s*\("
)

GET_HANDLER_RE = re.compile(
    r"export\s+(?:async\s+)?function\s+GET\b|export\s+const\s+GET\b|"
    r"\b(?:app|router|server|fastify|hono)\.get\s*\(|"
    r"@(?:app|router|bp|blueprint)\.(?:get|route)\s*\("
)

SUPPRESS_RE = re.compile(
    r"bill-shock-guard:\s*ignore\b(?:\s+([A-Za-z0-9\-_,\s]+))?",
    re.IGNORECASE,
)


def strip_code(text: str, is_python: bool = False) -> str:
    """Blank out comments and string contents, preserving line numbers.

    Handles // and /* */ comments, Python # comments, single/double/
    backtick strings, and Python triple-quoted strings across lines, so
    commented-out code can neither trigger nor suppress a rule, and
    fixture text inside docstrings is never scanned as code.
    """
    out = []
    i, n = 0, len(text)
    state = None  # None | 'line' | 'block' | "'" | '"' | '`' | "'''" | '"""'
    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if state == "line":
            if ch == "\n":
                state = None
                out.append(ch)
            else:
                out.append(" ")
            i += 1
            continue
        if state == "block":
            if ch == "*" and nxt == "/":
                out.append("  ")
                i += 2
                state = None
            else:
                out.append("\n" if ch == "\n" else " ")
                i += 1
            continue
        if state in ("'''", '"""'):
            if ch == "\\":
                # An escaped newline (line continuation) is still a
                # line break: keep the newline itself so the reported
                # line numbers below the string do not shift by one
                # (round-4 maintenance; strip_comments_keep_strings
                # already preserves it).
                out.append(" \n" if nxt == "\n" else ("  " if nxt else " "))
                i += 2 if nxt else 1
                continue
            if text[i:i + 3] == state:
                out.append(state)
                i += 3
                state = None
            else:
                out.append("\n" if ch == "\n" else " ")
                i += 1
            continue
        if state in ("'", '"', "`"):
            if ch == "\\":
                # Same line-continuation rule as the triple-quote
                # branch above: preserve an escaped newline.
                out.append(" \n" if nxt == "\n" else ("  " if nxt else " "))
                i += 2 if nxt else 1
                continue
            if ch == state:
                out.append(ch)
                state = None
                i += 1
                continue
            if ch == "\n" and state != "`":
                # Unterminated single-line string: reset at the newline.
                state = None
                out.append(ch)
                i += 1
                continue
            out.append("\n" if ch == "\n" else " ")
            i += 1
            continue
        # Normal code.
        if is_python and ch == "#":
            state = "line"
            out.append(" ")
            i += 1
            continue
        if not is_python and ch == "/" and nxt == "/":
            state = "line"
            out.append("  ")
            i += 2
            continue
        if not is_python and ch == "/" and nxt == "*":
            state = "block"
            out.append("  ")
            i += 2
            continue
        if is_python and text[i:i + 3] in ("'''", '"""'):
            state = text[i:i + 3]
            out.append(state)
            i += 3
            continue
        if ch in ("'", '"') or (ch == "`" and not is_python):
            state = ch
            out.append(ch)
            i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def extract_balanced_call(text: str, open_paren_idx: int) -> str:
    """Extract a balanced (...) call expression starting at open_paren_idx.

    Assumes comments/strings were already blanked by strip_code, so
    parentheses inside literals cannot unbalance the scan.
    """
    depth = 0
    for idx in range(open_paren_idx, min(len(text), open_paren_idx + 4000)):
        ch = text[idx]
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return text[open_paren_idx:idx + 1]
    return text[open_paren_idx:open_paren_idx + 1200]


def split_top_level_args(call: str):
    """Split a balanced (...) call into its top-level comma arguments."""
    inner = call[1:-1] if call.startswith("(") and call.endswith(")") else call
    parts, depth, cur = [], 0, []
    for ch in inner:
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        if ch == "," and depth == 0:
            parts.append("".join(cur))
            cur = []
        else:
            cur.append(ch)
    parts.append("".join(cur))
    return parts


def parse_suppressions(raw_lines):
    """Map line number -> set of suppressed rules ('*' = all rules)."""
    suppressions = {}
    for idx, line in enumerate(raw_lines, start=1):
        m = SUPPRESS_RE.search(line)
        if not m:
            continue
        rules = {"*"}
        if m.group(1):
            named = {r.strip() for r in re.split(r"[,\s]+", m.group(1)) if r.strip()}
            if named:
                rules = named
        for target in (idx, idx + 1):  # same line, or the line below
            suppressions.setdefault(target, set()).update(rules)
    return suppressions


def iter_source_files(root: Path, extra_ignores):
    if root.is_file():
        if root.suffix.lower() in CODE_EXTENSIONS:
            rel = root.name
            if not any(rel == ig or rel.startswith(ig + "/") for ig in extra_ignores):
                yield root
        return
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


def strip_comments_keep_strings(text: str, is_python: bool = False) -> str:
    """Remove comments only (string contents kept), preserving lines."""
    out = []
    i, n = 0, len(text)
    state = None  # None | 'line' | 'block' | quote char | triple quote
    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if state == "line":
            out.append("\n" if ch == "\n" else " ")
            if ch == "\n":
                state = None
            i += 1
            continue
        if state == "block":
            if ch == "*" and nxt == "/":
                out.append("  ")
                i += 2
                state = None
            else:
                out.append("\n" if ch == "\n" else " ")
                i += 1
            continue
        if state in ("'''", '"""'):
            # Mirror strip_code's triple-quote handling: an escaped
            # character never takes part in the closing delimiter, and
            # the delimiter closes the string the moment it appears.
            # The previous branch gated closing on len(out) > 3 (which
            # counts list items, not characters) and advanced one char
            # at a time, so a short docstring at the top of a file never
            # closed and every later comment leaked into this view
            # (round-3 audit finding R3-M1).
            if ch == "\\" and nxt:
                out.append(ch)
                out.append(nxt)
                i += 2
                continue
            if text[i:i + 3] == state:
                out.append(state)
                i += 3
                state = None
                continue
            out.append(ch)
            i += 1
            continue
        if state in ("'", '"', "`"):
            out.append(ch)
            if ch == "\\" and nxt:
                out.append(nxt)
                i += 2
                continue
            if ch == state or (ch == "\n" and state != "`"):
                state = None
            i += 1
            continue
        if is_python and ch == "#":
            state = "line"
            out.append(" ")
            i += 1
            continue
        if not is_python and ch == "/" and nxt == "/":
            state = "line"
            out.append("  ")
            i += 2
            continue
        if not is_python and ch == "/" and nxt == "*":
            state = "block"
            out.append("  ")
            i += 2
            continue
        if is_python and text[i:i + 3] in ("'''", '"""'):
            state = text[i:i + 3]
            out.append(text[i:i + 3])
            i += 3
            continue
        if ch in ("'", '"') or (ch == "`" and not is_python):
            state = ch
            out.append(ch)
            i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _extract_matcher_entries(uncommented: str):
    """Return the string entries of a Next.js `matcher` config, or None.

    The matcher value may be a single string or an array of strings.
    The array is scanned with string awareness: a `]` inside a string
    literal (for example the `[^?]` character class in a Clerk
    matcher) must not end the array early, and a single-string matcher
    (`matcher: "/dashboard/:path*"`) has no brackets at all. The old
    `[^\\]]*` regex got both wrong (round-2 audit finding M2).
    """
    m = re.search(r"matcher\s*[:=]\s*", uncommented)
    if not m:
        return None
    i = m.end()
    while i < len(uncommented) and uncommented[i] in " \t\r\n":
        i += 1
    if i >= len(uncommented):
        return None
    if uncommented[i] in "\"'`":
        quote = uncommented[i]
        j = i + 1
        while j < len(uncommented):
            if uncommented[j] == "\\":
                j += 2
                continue
            if uncommented[j] == quote:
                break
            j += 1
        return [uncommented[i + 1:j]]
    if uncommented[i] != "[":
        return None
    depth = 0
    state = None
    j = i
    while j < len(uncommented):
        ch = uncommented[j]
        if state:
            if ch == "\\":
                j += 2
                continue
            if ch == state:
                state = None
        elif ch in "\"'`":
            state = ch
        elif ch == "[":
            depth += 1
        elif ch == "]":
            depth -= 1
            if depth == 0:
                break
        j += 1
    array_text = uncommented[i:j + 1]
    entries = []
    for sm in re.finditer(
            r'"((?:\\.|[^"\\])*)"|\'((?:\\.|[^\'\\])*)\'|`((?:\\.|[^`\\])*)`',
            array_text):
        entries.append(next(g for g in sm.groups() if g is not None))
    return entries


def _split_alternatives(group: str):
    """Split a regex alternation group on top-level `|` only."""
    parts, depth, cur = [], 0, []
    for ch in group:
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        if ch == "|" and depth == 0:
            parts.append("".join(cur))
            cur = []
        else:
            cur.append(ch)
    parts.append("".join(cur))
    return parts


def _matcher_entry_covers_api(entry: str) -> bool:
    e = entry.strip()
    if not e:
        return False
    # Negative-lookahead catch-all, e.g. Clerk's
    # "/((?!_next|[^?]*\\.(?:png|jpg)|api).*)": it covers everything
    # EXCEPT the alternatives inside the lookahead, so when `api` is
    # one of those alternatives the matcher does NOT protect /api.
    lookahead = re.match(r"^/\(\(\?!(.*)\)\.\*\)$", e, re.DOTALL)
    if lookahead:
        alternatives = _split_alternatives(lookahead.group(1))
        return not any(
            alt.strip() == "api" or alt.strip().startswith("api/")
            or alt.strip().startswith("api:")
            for alt in alternatives
        )
    # Root catch-alls ("/:path*", "/(.*)") cover /api too.
    if re.match(r"^/(:path\*|\(\.\*\)|\(\.\+\))", e):
        return True
    # An explicit api segment, or an alternation group containing api
    # such as "/(api|trpc)(.*)".
    return bool(re.search(r"(^|/|\()api(/|$|\||\)|:|\.)", e))


def middleware_protects_api_routes(text: str, is_python: bool) -> bool:
    """True only if a middleware file really guards API routes.

    The auth check runs on fully stripped code, so a comment such as
    `// TODO: add ratelimit` cannot fake protection. When a Next.js
    `matcher` config exists, at least one entry must cover API routes
    (an /api pattern or a catch-all); a matcher limited to pages does
    not protect /api/*. Matcher entries are read from comment-stripped
    text because the paths themselves live in string literals.
    """
    code = strip_code(text, is_python=is_python)
    if not AUTH_OR_LIMIT_RE.search(code):
        return False
    if "matcher" not in code:
        return True
    uncommented = strip_comments_keep_strings(text, is_python=is_python)
    entries = _extract_matcher_entries(uncommented)
    if entries is None:
        return True
    return any(_matcher_entry_covers_api(entry) for entry in entries)


def scan_file(fpath: Path, root: Path, text: str, project_guards: dict,
              disabled_rules=frozenset()):
    findings = []

    is_python = fpath.suffix.lower() == ".py"
    raw_lines = text.splitlines()
    code_text = strip_code(text, is_python=is_python)
    # Comments removed but string contents kept. A few signals live
    # only inside string literals (paid-SDK import specifiers and
    # endpoint URLs, the "content-length" / "Cache-Control" header
    # names); those rules consult this view as well. Comments are
    # removed here too, so commented-out code can neither trigger nor
    # suppress a rule through this view either.
    uncommented = strip_comments_keep_strings(text, is_python=is_python)
    code_lines = code_text.splitlines()
    while len(code_lines) < len(raw_lines):
        code_lines.append("")
    uncommented_lines = uncommented.splitlines()
    while len(uncommented_lines) < len(raw_lines):
        uncommented_lines.append("")
    scan_root = root if root.is_dir() else root.parent
    rel_path = fpath.relative_to(scan_root).as_posix()
    suppressions = parse_suppressions(raw_lines)

    def add(severity, layer, rule, line_no, reason):
        if rule in disabled_rules:
            return
        sup = suppressions.get(line_no, set())
        if "*" in sup or rule in sup:
            return
        findings.append({
            "severity": severity,
            "layer": layer,
            "rule": rule,
            "file": rel_path,
            "line": line_no,
            "snippet": raw_lines[line_no - 1].strip() if 0 < line_no <= len(raw_lines) else rel_path,
            "reason": reason,
        })

    def line_of(pos):
        return code_text[:pos].count("\n") + 1

    # Route detection: exact `api` path segment, route.* filename, an
    # exported Next.js handler, or a framework route registration
    # (Express / Fastify / Hono / FastAPI / Flask / Laravel). Substring
    # lookalikes such as helper_functions/ no longer count.
    norm_path = rel_path.lower()
    path_segments = [seg for seg in re.split(r"[/\\]", norm_path) if seg]
    if not root.is_dir():
        # Single-file scan: rel_path is just the file name, which drops
        # the `api` segment of e.g. pages/api/chat.ts and silently
        # disabled the route rules for Pages Router files whose only
        # route signal is their folder (round-2 audit finding M5).
        # Ancestor folders cannot be trusted wholesale, though: a
        # library module that merely sits somewhere under a folder
        # named `api` (e.g. /work/api/lib/client.ts) is not a route.
        # The shared chain check (_api_segment_forms_route) decides
        # whether the `api` segment counts. The reported file name
        # stays rel_path.
        dir_segments = [seg.lower() for seg in fpath.parent.parts
                        if seg not in ("", "/", "\\")]
        api_in_path = _api_segment_forms_route(dir_segments)
    else:
        # Directory scan: run the same chain check on the relative
        # path's folder segments, so api/lib/client.ts is a library
        # module here too. Before round 5 the chain break only
        # applied to single-file scans, and the two modes disagreed
        # on the same file.
        api_in_path = _api_segment_forms_route(path_segments[:-1])
    is_api_route = (
        api_in_path
        or fpath.name.lower().startswith("route.")
        or bool(HANDLER_EXPORT_RE.search(code_text))
        or bool(FRAMEWORK_ROUTE_RE.search(code_text))
    )

    # 1. Unbounded Firestore getDocs without limit()
    for match in re.finditer(r"\bgetDocs\s*\(", code_text):
        call = extract_balanced_call(code_text, match.end() - 1)
        if re.search(r"\blimit\s*\(", call):
            continue
        inner = call[1:-1].strip() if call.startswith("(") and call.endswith(")") else call
        # getDocs(queryVariable): bounded only if THAT variable's own
        # assignment is built with limit(). A limit() belonging to some
        # other query in the file no longer suppresses the finding, and
        # ratelimit( never counts (word boundary).
        if re.fullmatch(r"[A-Za-z_$][\w$]*", inner):
            assign = re.search(r"\b" + re.escape(inner) + r"\s*=\s*", code_text)
            if assign:
                built = code_text[assign.end():assign.end() + 800]
                if re.search(r"\blimit\s*\(", built):
                    continue
        add("HIGH", "Database Read Amplifier", "unbounded-firestore-getdocs",
            line_of(match.start()),
            "getDocs() called without a visible limit() constraint.")

    # 2. Supabase select without .limit() / .range() / .single()
    # One finding per chain, reported on the .select( line. Mutations
    # (.insert/.update/.delete/.upsert(...).select()) return the mutated
    # row; they are not unbounded table reads and are never flagged.
    flagged_select_lines = set()
    for match in re.finditer(r"\.from\s*\([^)]*\)\s*\.select\s*\(", code_text):
        select_pos = code_text.find(".select", match.start(), match.end())
        line_no = line_of(select_pos if select_pos >= 0 else match.start())
        window = "\n".join(code_lines[line_no - 1:min(len(code_lines), line_no + 7)])
        if not re.search(r"\.(limit|range|single|maybeSingle)\s*\(", window):
            flagged_select_lines.add(line_no)
            add("HIGH", "Database Read Amplifier", "unbounded-supabase-select",
                line_no, "Supabase select() without .limit(), .range(), or .single().")
    if re.search(r"supabase", code_text, re.IGNORECASE):
        for i, line in enumerate(code_lines, start=1):
            if ".select(" not in line or ".from(" in line or i in flagged_select_lines:
                continue
            window = "\n".join(code_lines[max(0, i - 4):min(len(code_lines), i + 6)])
            if re.search(r"\.(insert|update|delete|upsert)\s*\(", window):
                continue
            if not re.search(r"\.(limit|range|single|maybeSingle)\s*\(", window):
                add("HIGH", "Database Read Amplifier", "unbounded-supabase-select",
                    i, "Supabase select() without .limit(), .range(), or .single().")

    # 3. React useEffect containing network/API call without dependency array
    for match in re.finditer(r"\buseEffect\s*\(", code_text):
        open_paren = match.end() - 1
        call_block = extract_balanced_call(code_text, open_paren)
        if re.search(r"\b(fetch|axios|getDocs|generateContent|completions\.create)\b", call_block):
            args = split_top_level_args(call_block)
            has_deps = len(args) >= 2 and args[1].strip().startswith("[")
            if not has_deps:
                add("CRITICAL", "Client Loop Trap", "useeffect-missing-deps-network",
                    line_of(match.start()),
                    "useEffect with network/API call is missing a dependency array.")

    # 4. Aggressive setInterval polling (< 5000ms) with network calls.
    # The interval is read from setInterval's own second argument, so an
    # unrelated number (slice(0, 10), a nested setTimeout) cannot trigger
    # or mask the finding.
    for match in re.finditer(r"\bsetInterval\s*\(", code_text):
        call_block = extract_balanced_call(code_text, match.end() - 1)
        args = split_top_level_args(call_block)
        if len(args) < 2:
            continue
        interval_arg = args[1].strip().replace("_", "")
        if not re.fullmatch(r"\d+", interval_arg):
            continue
        if int(interval_arg) < 5000 and re.search(
                r"\b(fetch|axios|getDocs|supabase|api)\b", args[0], re.IGNORECASE):
            add("HIGH", "Client Loop Trap", "aggressive-polling-interval",
                line_of(match.start()),
                f"Network polling interval is {interval_arg}ms (< 5000ms).")

    # 5. LLM API calls missing max_tokens / maxOutputTokens
    for i, line in enumerate(code_lines, start=1):
        if re.search(r"(completions\.create|messages\.create|generateContent|generate_content)\s*\(", line):
            window = "\n".join(code_lines[max(0, i - 2):min(len(code_lines), i + 18)])
            if not re.search(r"(max_tokens|max_completion_tokens|maxOutputTokens|max_output_tokens)", window):
                add("HIGH", "AI Token Burn", "missing-llm-max-tokens",
                    i, "LLM generation call without explicit max_tokens / maxOutputTokens cap.")

    # 6. API route calling paid SDK without visible auth or rate limiting.
    # The SDK search also runs on the comment-stripped/strings-kept
    # view: import specifiers ("@fal-ai/client"), model ids
    # ("fal-ai/flux/dev") and endpoint URLs ("https://api.openai.com/…")
    # are string literals that strip_code blanks, which used to make
    # this rule blind to SDK-less raw-fetch routes and to providers
    # whose only trace is their import path (round-2 audit finding M1).
    # The auth/limit check stays on fully stripped code: protection
    # must be real code, never text inside a string.
    if (
        is_api_route
        and (PAID_SDK_RE.search(code_text) or PAID_SDK_RE.search(uncommented))
        and not AUTH_OR_LIMIT_RE.search(code_text)
        and not project_guards.get("middleware_guard")
    ):
        handler = HANDLER_EXPORT_RE.search(code_text) or FRAMEWORK_ROUTE_RE.search(code_text)
        line_no = line_of(handler.start()) if handler else 1
        add("CRITICAL", "Unprotected Paid Endpoint", "unprotected-paid-api-route",
            line_no, "API/function file invokes a paid SDK with no visible auth or rate limiting.")

    # 7. Network/AI call inside while(true) / while True loop.
    # A loop with a sleep/backoff/break or an attempt cap is a bounded
    # worker, not a bill-shock trap, and is not flagged.
    for i, line in enumerate(code_lines, start=1):
        if re.search(r"\bwhile\s*(\(\s*true\s*\)|True\s*:)", line):
            window = "\n".join(code_lines[i - 1:min(len(code_lines), i + 15)])
            if re.search(r"\b(fetch|axios|requests\.|httpx\.|completions\.create|generateContent)\b", window):
                if re.search(r"(sleep|setTimeout|backoff|delay|\bbreak\b|attempts?\s*[<>=]|max_?retries)",
                             window, re.IGNORECASE):
                    continue
                add("CRITICAL", "Client/Server Loop Trap", "infinite-loop-network-call",
                    i, "Unbounded while-true loop containing network or paid API call.")

    # 8. Firestore trigger that writes back with no idempotency guard.
    # Only onDocumentUpdated / onDocumentWritten can re-trigger
    # themselves by writing: an update inside onDocumentCreated does NOT
    # fire onDocumentCreated again, so Created is not flagged. A write to
    # a clearly different collection (e.g. an audit log) is not a
    # self-write either. Change-detection guards
    # (if (before.x === after.x) return;) count as guards.
    trigger_match = re.search(r"onDocument(Updated|Written)", code_text)
    if trigger_match:
        write_match = re.search(
            r"(\.update\s*\(|\.set\s*\(|updateDoc\s*\(|setDoc\s*\(|\.add\s*\()", code_text)
        has_guard = bool(re.search(r"(processed|idempot|already|guard)", code_text, re.IGNORECASE)) or (
            bool(re.search(r"\bbefore\b", code_text)) and bool(re.search(r"\bafter\b", code_text))
            and "return" in code_text
        )
        writes_other_collection = False
        if write_match:
            path_match = re.search(
                r"onDocument(?:Updated|Written)\s*\(\s*.", code_text)
            trigger_col = None
            if path_match:
                # Collection names are string literals, so they are
                # read from the strings-kept (uncommented) view, per
                # the two-view model — never from the raw line, where
                # a name mentioned inside a comment could shadow the
                # real call (round-5 maintenance). The line is taken
                # from path_match (the actual call), not from the
                # first `onDocument...` mention, which is usually the
                # import statement and carries no path at all.
                trigger_line = uncommented_lines[line_of(path_match.start()) - 1]
                pm = re.search(r"onDocument(?:Updated|Written)\s*\(\s*[\"']([^\"']+)", trigger_line)
                if pm:
                    trigger_col = pm.group(1).split("/")[0]
            write_window = code_text[max(0, write_match.start() - 200):write_match.start() + 200]
            other = re.findall(r"\.collection\s*\(\s*.", write_window)
            if trigger_col and other:
                write_line = uncommented_lines[line_of(write_match.start()) - 1]
                cm = re.search(r"\.collection\s*\(\s*[\"']([^\"']+)", write_line)
                if cm and cm.group(1) != trigger_col:
                    writes_other_collection = True
        if write_match and not has_guard and not writes_other_collection:
            add("CRITICAL", "Database Read/Write Amplifier", "recursive-trigger-self-write",
                line_of(trigger_match.start()),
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

    # 11. Public GET route serving responses with no Cache-Control header.
    # Authenticated routes are exempt: publicly caching a per-user
    # response would leak one user's data to others, so the safe fix
    # there is `Cache-Control: private, no-store`, never a CDN cache.
    # Next.js `export const revalidate = N` counts as caching.
    if is_api_route and GET_HANDLER_RE.search(code_text) and re.search(r"(NextResponse|Response)", code_text):
        # "Cache-Control" usually appears as a header-name string, so
        # it is looked up in the comment-stripped text that keeps
        # strings (the shared `uncommented` view).
        if (
            not re.search(r"Cache-Control", uncommented, re.IGNORECASE)
            and not re.search(r"\brevalidate\b", code_text)
            and not AUTH_OR_LIMIT_RE.search(code_text)
        ):
            line_no = line_of(GET_HANDLER_RE.search(code_text).start())
            add("MEDIUM", "Storage & Egress Leak", "missing-cache-control",
                line_no, "Public GET route returns responses with no Cache-Control header and no "
                         "Next.js revalidate export; every request re-runs the function. Add an "
                         "explicit Cache-Control for public data (or revalidate); never publicly "
                         "cache authenticated, per-user responses.")

    # 12. Upload handler with no file size cap. Only real upload
    # handling triggers the rule (formData(), req.file(s), multipart
    # parsers, upload middleware) — a bare word "upload" in a presigned
    # URL or status endpoint does not. Standard caps are recognised,
    # including the Web API check `file.size > N`.
    upload_match = re.search(
        r"(formData\s*\(|req\.files?\b|request\.files\b|multipart|"
        r"upload\.(?:single|array|fields)\s*\(|UploadFile|FileInterceptor)",
        code_text)
    if is_api_route and upload_match:
        # "content-length" is a header-name string literal, invisible
        # in stripped code, so it is looked up in the strings-kept view
        # (round-2 audit finding M4); the other cap signals are code
        # identifiers and stay on stripped code.
        has_cap = re.search(
            r"(maxFileSize|MAX_FILE|fileSize|sizeLimit|"
            r"\.size\s*[><]=?\s*\d|limits\s*:)",
            code_text, re.IGNORECASE) or re.search(
            r"content-length", uncommented, re.IGNORECASE)
        if not has_cap:
            add("MEDIUM", "Storage & Egress Leak", "unbounded-upload-size",
                line_of(upload_match.start()),
                "Upload handler with no visible file size cap; oversized uploads bill storage and egress without limit.")

    return findings


def _normalize_ignore_paths(ignore_args):
    """Normalise --ignore values to POSIX-style relative paths.

    Windows separators are converted BEFORE slashes are stripped, so
    a trailing backslash in `--ignore examples\\demo\\` cannot survive
    as a trailing "/" after conversion (round-3 audit minor). Both
    `examples/vulnerable-demo` and `examples\\vulnerable-demo\\`
    therefore normalise to the same directory path.
    """
    return {p.replace("\\", "/").strip("/") for p in ignore_args}


def main():
    parser = argparse.ArgumentParser(description="Scan a codebase for bill-shock risks.")
    parser.add_argument("target", nargs="?", default=".", help="Directory or single file to scan")
    parser.add_argument("--json", action="store_true", help="Output JSON format")
    parser.add_argument(
        "--ignore",
        action="append",
        default=[],
        help="Relative directory or file path to ignore (can be repeated)."
    )
    parser.add_argument(
        "--disable-rule",
        action="append",
        default=[],
        help="Rule id to disable for the whole scan (can be repeated). "
             "Prefer inline `bill-shock-guard: ignore <rule>` comments for single findings."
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

    extra_ignores = _normalize_ignore_paths(args.ignore)
    disabled_rules = frozenset(args.disable_rule)

    items = []
    for fpath in iter_source_files(root, extra_ignores):
        try:
            text = fpath.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        items.append((fpath, text))

    # Project-level guard: a middleware file protects routes only when
    # its stripped code really performs auth/rate limiting and its
    # matcher (if any) covers API routes.
    middleware_guard = any(
        fpath.name.lower().startswith("middleware.")
        and middleware_protects_api_routes(text, fpath.suffix.lower() == ".py")
        for fpath, text in items
    )
    project_guards = {"middleware_guard": middleware_guard}

    all_findings = []
    for fpath, text in items:
        all_findings.extend(scan_file(fpath, root, text, project_guards, disabled_rules))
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

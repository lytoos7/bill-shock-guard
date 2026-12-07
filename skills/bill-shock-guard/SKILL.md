---
name: bill-shock-guard
description: Audits codebases and pull requests for wallet-draining cloud, database, and AI API bugs before deployment. Detects infinite fetch loops, unprotected paid API routes, unbounded Firestore/Supabase/SQL reads, missing LLM token caps, retry storms, and serverless billing traps. Use when reviewing code before shipping, auditing API costs, checking Firebase/Supabase/Vercel/AWS/LLM integrations, or preventing unexpected cloud bill spikes.
---

# Bill-Shock Guard

Audit codebases specifically for **runaway financial risk**, not general code style. Every finding must explain *how* the bug multiplies cost, estimate the blast radius, and provide a drop-in safe fix.

## Workflow

1. **Run the deterministic scanner first (if shell access is available):**
   Execute `python3 "<this-skill-directory>/scripts/scan_bill_risks.py" <target_dir>` to collect candidate hotspots fast (the script lives in this skill's own `scripts/` folder; resolve that folder's actual path first instead of assuming the working directory, keep the path quoted so installs under directories with spaces work, and on Windows use `py -3` if `python3` is unavailable; Python 3.9+ required). A single file may be passed as `<target_dir>` as well. If shell access is unavailable, inspect files manually following `references/risk-patterns.md`.
2. **Audit across 5 Cost Layers:**
   - **Layer 1 — Client Loop Traps:** `useEffect` without dependency arrays, unstable object dependencies triggering re-fetches, aggressive `setInterval` polling, or retry loops without exponential backoff and max attempts.
   - **Layer 2 — Unprotected Paid Endpoints:** Public API routes (`/api/*`, Edge/Cloud Functions, webhooks) that invoke paid AI/SMS/Email/Maps APIs without authentication, rate limiting, or payload size limits.
   - **Layer 3 — Database Read/Write Amplifiers:** Unbounded `getDocs`, `SELECT *` without `LIMIT`, N+1 queries inside loops, realtime listeners (`onSnapshot` / channels) never unsubscribed, or recursive Cloud Function triggers (e.g., `onDocumentUpdated` writing back to the same document).
   - **Layer 4 — AI & Media Token Burn:** Missing `max_tokens` / `maxOutputTokens`, unbounded chat history passed on every turn, missing prompt/response caching for static queries, or unthrottled image/video generation calls.
   - **Layer 5 — Serverless, Storage & Bandwidth Leaks:** High-memory functions used for simple I/O, missing `Cache-Control` headers on large assets, unbounded file uploads, or hotlinking paid storage buckets without CDN caching.
3. **Eliminate False Positives:**
   Verify each flagged line in full file context. Discard findings that already have middleware auth, upstream rate limiting, pagination, or strict bounds.
4. **Produce the Bill-Shock Report:**
   Rank findings strictly by financial blast radius using the rubric below.

## Scanner Coverage: Automated vs Manual

The scanner automates 12 rules: unbounded `getDocs` and Supabase selects, `useEffect` network loops, sub-5s polling, missing LLM token caps, unprotected paid routes, while-true network loops, unguarded Firestore trigger writes, unsubscribed realtime listeners, retry storms without backoff, public GET routes without `Cache-Control`, and upload handlers without size caps. It also respects project middleware: a `middleware.ts` / `middleware.js` that really performs auth or rate limiting (in code, not in a comment, and with a `matcher` that covers API routes when one is configured) suppresses the unprotected-route rule. An outgoing `Authorization` header sent to a paid provider never counts as authentication. Route detection covers Next.js handlers and Express, Fastify, Hono, FastAPI, Flask, and Laravel route registrations.

A confirmed false positive can be silenced at exactly one line with a comment on the flagged line or the line above it — `// bill-shock-guard: ignore <rule-id>` (omit the rule id to suppress every rule on that line) — or for a whole scan with `--disable-rule <rule-id>`. Mention any suppression you rely on in the report.

Everything else in the 5 layers is a **manual** audit item for you, guided by `references/risk-patterns.md`: N+1 query loops, webhook signature verification, unbounded chat history growth, unstable `useEffect` dependencies, frontier models used for trivial batch work, and media generated per page load instead of cached. Never present a manual-layer pattern as scanner-detected, and never claim a clean scanner run means those patterns are absent.

## Severity Rubric

| Severity | Trigger Condition | Example |
|---|---|---|
| **CRITICAL** | Unbounded automated spend or public abuse vector (can burn $100+ overnight) | Unprotected `/api/chat` route, `onDocumentUpdated` self-write loop, `useEffect` infinite paid API loop |
| **HIGH** | Spend scales quadratically or linearly with traffic/history without caps | Full chat history sent without truncation, `getDocs(collection())` without `.limit()`, missing `max_tokens`, network polling under 5s instead of webhooks |
| **MEDIUM** | Inefficient spend that compounds gradually at scale | Missing `Cache-Control` headers on public GET routes, `SELECT *` fetching unused blobs, upload handlers without a size cap |

## Required Output Format

For each confirmed finding, output:

1. **Severity & Cost Layer** (e.g., `[CRITICAL] Layer 2 — Unprotected Paid Endpoint`)
2. **Location:** Exact file path and line numbers.
3. **How It Burns Money:** One concrete sentence describing the multiplication mechanism (e.g., "Any bot can POST 10,000 requests/min to this route, triggering 10,000 unauthenticated video-generation calls").
4. **Drop-In Fix:** Minimal, copy-pasteable patched code.

End the report with a **Pre-Deploy Hardening Checklist** listing only the top 3 highest-ROI guardrails (such as provider hard spend caps, rate-limit middleware, or query limits) tailored to the detected stack.

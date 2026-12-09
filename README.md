# 💸 Bill-Shock Guard (Agent Skill)

> Catch wallet-draining cloud, database, and AI API bugs **before** you deploy.

For local agent tools that load `SKILL.md` skills from a folder — **Claude Code**, **Gemini CLI**, and **Muse AI** — plus a zero-dependency Python scanner (Python 3.9 or newer) and a buyer-ready GitHub Actions workflow you copy into your own repository. Web chat interfaces such as Claude.ai do not load skills from a local folder; with those, paste `SKILL.md` and `references/risk-patterns.md` into the conversation as instructions and run the scanner yourself from a terminal (see Option 3).

---

## Why This Exists

Security scanners catch vulnerabilities. Linters catch syntax errors. Almost nothing catches the `useEffect` loop, unpaginated Firestore read, or unprotected `/api/chat` route that quietly burns $500 overnight.

**Bill-Shock Guard** audits 5 cost layers:

1. **Client Loop Traps** — missing `useEffect` dependency arrays, aggressive polling, unthrottled retries.
2. **Unprotected Paid Endpoints** — public API routes calling OpenAI, Gemini, Anthropic, Fal, Replicate, or Twilio without auth or rate limiting.
3. **Database Read/Write Amplifiers** — unbounded `getDocs` / `select('*')`, N+1 queries, recursive Cloud Function triggers.
4. **AI Token Burn** — missing `max_tokens` / `maxOutputTokens`, unbounded chat history, uncached media generation.
5. **Storage & Egress Leaks** — missing `Cache-Control` headers, serverless media proxying, unbounded uploads.

---

## Repository Structure

```text
bill-shock-guard/
├── README.md
├── CHANGELOG.md
├── LICENSE
├── .gitignore
├── .github/
│   └── workflows/
│       ├── bill-shock-guard.yml   (template: copy into your own repo)
│       └── self-test.yml          (product repository only — do NOT copy)
├── tests/
│   └── run_tests.py
├── examples/
│   └── vulnerable-demo/
│       ├── api/chat.ts
│       ├── components/Feed.tsx
│       └── worker/sync.py
└── skills/
    └── bill-shock-guard/
        ├── SKILL.md
        ├── references/
        │   └── risk-patterns.md
        └── scripts/
            └── scan_bill_risks.py
```

---

## Quick Install

Bill-Shock Guard is a paid product. Install it from the package you purchased — there is no public download command, and the purchased package is licensed to you under the terms in `LICENSE`.

### Option 1: Install from your purchased package
Unzip the package you received after purchase, then copy its `skills/bill-shock-guard/` folder into your agent's skills directory:

- **Claude Code:** `.claude/skills/bill-shock-guard/` (project) or `~/.claude/skills/bill-shock-guard/` (global)
- **Gemini CLI:** `.gemini/skills/bill-shock-guard/` (project) or `~/.gemini/skills/bill-shock-guard/` (global)
- **Muse AI / Open Agent Standard:** `.agents/skills/bill-shock-guard/`

### Option 2: Web chat interfaces (Claude.ai, Gemini web)
These interfaces cannot load a skill from a local folder. Open `skills/bill-shock-guard/SKILL.md` and `skills/bill-shock-guard/references/risk-patterns.md`, paste their contents into your conversation as instructions, and run the standalone scanner (Option 3) yourself for the deterministic checks.

### Option 3: Standalone CLI Scanner (Zero Dependencies)
Requires Python 3.9 or newer. On Windows, if `python3` opens the Microsoft Store or is not recognised, use `py -3` (or `python`) in place of `python3`, and quote any path that contains spaces.

Test it immediately on the included vulnerable demo folder (run from the unzipped package root):

```bash
python3 "skills/bill-shock-guard/scripts/scan_bill_risks.py" examples/vulnerable-demo
```

Scan your own project by pointing the scanner at your project folder. Use the scanner path that matches where you installed the skill — for example, from your project root after a Claude Code install:

```bash
python3 ".claude/skills/bill-shock-guard/scripts/scan_bill_risks.py" . --fail-on CRITICAL
```

Ignore specific folders or export JSON:

```bash
python3 ".claude/skills/bill-shock-guard/scripts/scan_bill_risks.py" . --ignore examples/vulnerable-demo --json
```

Scanning a single file works too:

```bash
python3 ".claude/skills/bill-shock-guard/scripts/scan_bill_risks.py" src/api/chat.ts
```

### GitHub Actions
Copy `.github/workflows/bill-shock-guard.yml` from this package into your repository's `.github/workflows/` folder. The workflow finds the scanner wherever the skill is installed in your repo, comments once per pull request (updating its earlier comment on new pushes), skips commenting on fork PRs (whose tokens are read-only), and fails the job on CRITICAL findings. A scanner error (exit code 2) is reported as a scanner failure, never as a findings comment.

**Keep that repository private.** Copying the workflow also copies part of the Software into your repo, and the license (see `LICENSE`) permits that only in repositories you keep private — it does not permit making the Software publicly available, so do not add the workflow or the skill to a public repository.

Note for this product repository itself: the workflow excludes `examples/vulnerable-demo/` from its own CI gate when that folder is present. That demo is intentionally vulnerable — it exists to demonstrate detection and serves as the self-test fixture — so its expected CRITICAL findings must not fail the product's CI. The exclusion is limited to that folder, the CRITICAL failure threshold is unchanged, and scanning the demo directly (as shown above) still reports every risk.

---

## Suppressing a Finding

The scanner is heuristic, so a finding can occasionally be a false positive in your context. Silence exactly that finding with a comment on the flagged line, or on the line directly above it:

```ts
// bill-shock-guard: ignore unprotected-paid-api-route
export async function POST(req: Request) { /* ... */ }
```

Leave the rule name off (`bill-shock-guard: ignore`) to suppress every rule on that line. To disable a rule for an entire scan, pass `--disable-rule <rule-id>` (repeatable). Prefer the inline comment: it keeps the decision visible in code review.

---

## Scanner Rules & Self-Tests

The scanner ships **12 deterministic rules**: unbounded Firestore `getDocs`, unbounded Supabase selects, `useEffect` network loops, sub-5s polling, missing LLM token caps, unprotected paid API routes, while-true network loops, unguarded Firestore trigger writes, unsubscribed realtime listeners, retry storms without backoff, public GET routes without `Cache-Control`, and upload handlers without size caps. Route detection covers Next.js handlers plus Express, Fastify, Hono, FastAPI, Flask, and Laravel route registrations.

Accuracy notes:

- **Comments never count.** Comment text is removed before any check runs, so a `// TODO: add ratelimit` comment cannot hide a real risk — and commented-out code cannot trigger one. Most checks then run on code whose string contents are also stripped, and protection (auth, rate limiting, token caps, size caps) must be real code, never text inside a string. A few signals that only exist inside string literals — paid-SDK import specifiers, model ids, endpoint URLs, and the `content-length` / `Cache-Control` header names — are looked up in a second view with comments removed but strings kept; the auth/limit guard itself is always judged on the fully stripped code.
- **An outgoing `Authorization` header is not authentication.** A route that sends `Authorization: Bearer ...` to a paid provider is still unprotected until it performs a real inbound auth check (session verification, token verification, `requireAuth`, and similar) or rate limiting.
- **Middleware counts — with its matcher.** If your project has a `middleware.ts` / `middleware.js` that really performs auth or rate limiting, the unprotected-route rule stays silent, unless the middleware's `matcher` config excludes API routes.
- **Routes are detected by shape, not just by folder.** A file exporting `GET` / `POST` handlers, or registering a framework route, counts as a route wherever it sits, so scanning a subfolder directly gives the same answer as scanning the project root.
- **Scanning the package itself:** the test suite's fixtures live inside Python string literals, which the scanner strips, so scanning `.` does not report the fixtures as real findings. If you keep your own intentionally risky samples in a project, exclude them with `--ignore <path>`.

Patterns that need judgement (N+1 query loops, webhook signature checks, unbounded chat history, frontier models used for trivial batch work) are covered by the skill's manual audit layers in `SKILL.md` and `references/risk-patterns.md`, not by the scanner.

Run the scanner's own test suite from the unzipped package root:

```bash
python3 tests/run_tests.py
```

(On Windows: `py -3 tests/run_tests.py`.)

---

## Example Prompts (Claude Code, Gemini CLI, Muse AI)

- *"Run bill-shock-guard on this repo before I deploy to Vercel."*
- *"Audit my `/api` folder for unexpected AI API or Firebase billing spikes."*
- *"Check this PR for database read amplifiers and missing LLM token caps."*

---

## License

Bill-Shock Guard is a commercial product by Lytoos, distributed under the license in `LICENSE`: one license covers one buyer (an individual or a single company) who may install, customize, and use it on that buyer's own projects, personal or commercial, and everything they produce with it is fully theirs. Redistribution or resale of the Software itself is not permitted.

Questions about licensing: contact Lytoos through the seller page where you purchased this product, or via GitHub: https://github.com/lytoos7.

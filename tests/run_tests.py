#!/usr/bin/env python3
"""
Self-tests for the Bill-Shock Guard scanner.

Run:  python3 tests/run_tests.py
Exit code 0 means every case passed. Fixtures are written to a temp
directory; the shipped vulnerable demo is scanned read-only.
"""

import json
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
SCANNER = REPO / "skills" / "bill-shock-guard" / "scripts" / "scan_bill_risks.py"
DEMO = REPO / "examples" / "vulnerable-demo"

RESULTS = []


def run_scan(target: Path, *extra_args: str):
    proc = subprocess.run(
        [sys.executable, str(SCANNER), str(target), "--json", *extra_args],
        capture_output=True, text=True,
    )
    try:
        data = json.loads(proc.stdout)
    except json.JSONDecodeError:
        return proc.returncode, []
    return proc.returncode, data["findings"]


def check(name: str, condition: bool, detail: str = ""):
    RESULTS.append((name, condition, detail))
    print(f"{'PASS' if condition else 'FAIL'}  {name}" + (f"  ({detail})" if detail and not condition else ""))


def write(root: Path, rel: str, content: str):
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(content, encoding="utf-8")


def rules(findings):
    return sorted({f["rule"] for f in findings})


SAFE_CHAT = '''
import OpenAI from "openai";
import { getServerSession } from "next-auth";
import { Ratelimit } from "@upstash/ratelimit";

const ratelimit = new Ratelimit({ redis: null as any, limiter: null as any });
const openai = new OpenAI({ apiKey: process.env.OPENAI_API_KEY });

export async function POST(req: Request) {
  const session = await getServerSession();
  if (!session) return new Response("Unauthorized", { status: 401 });
  const { messages } = await req.json();
  const response = await openai.chat.completions.create({
    model: "gpt-4o",
    messages: messages.slice(-10),
    max_tokens: 500,
  });
  return Response.json({ reply: response.choices[0].message.content });
}
'''

SAFE_FEED = '''
import { useEffect, useState } from "react";
import { collection, getDocs, limit, query } from "firebase/firestore";
import { db } from "../lib/firebase";

export function Feed() {
  const [items, setItems] = useState<any[]>([]);
  useEffect(() => {
    fetch("/api/status").then((r) => r.json()).then(setItems);
  }, []);
  async function load() {
    const q = query(collection(db, "posts"), limit(20));
    const snap = await getDocs(q);
    setItems(snap.docs.map((d) => d.data()));
  }
  useEffect(() => {
    const t = setInterval(() => { fetch("/api/status"); }, 30000);
    return () => clearInterval(t);
  }, []);
  return null;
}
'''

FAR_LIMIT = '''
import { collection, getDocs, limit, query } from "firebase/firestore";
import { db } from "../lib/firebase";

const postsQuery = query(
  collection(db, "posts"),
  limit(50)
);



export async function load() {
  const snap = await getDocs(postsQuery);
  return snap.docs.map((d) => d.data());
}
'''

D3_CHART = '''
import * as d3 from "d3";
export function highlightAll() {
  return d3.select('*');
}
'''

TRIGGER = '''
import { onDocumentUpdated } from "firebase-functions/v2/firestore";
import { getFirestore } from "firebase-admin/firestore";

export const sync = onDocumentUpdated("posts/{id}", async (event) => {
  const db = getFirestore();
  await db.doc(`posts/${event.params.id}`).update({ synced: true });
});
'''

RETRY = '''
export async function callWithRetry(fn: () => Promise<any>) {
  while (true) {
    try { return await fn(); } catch { continue; }
  }
}
'''

ROUTE_NO_AUTH = '''
import OpenAI from "openai";
const openai = new OpenAI({ apiKey: process.env.OPENAI_API_KEY });
export async function POST(req: Request) {
  const { prompt } = await req.json();
  const r = await openai.chat.completions.create({ model: "gpt-4o", messages: [{ role: "user", content: prompt }], max_tokens: 100 });
  return Response.json({ ok: true });
}
'''

MIDDLEWARE = '''
import { getServerSession } from "next-auth";
export async function middleware(req: Request) {
  const session = await getServerSession();
  if (!session) return new Response("Unauthorized", { status: 401 });
}
'''

GET_NO_CACHE = '''
export async function GET() {
  const data = await loadExpensiveReport();
  return Response.json({ data });
}
'''

GET_WITH_CACHE = '''
export async function GET() {
  const data = await loadExpensiveReport();
  return Response.json({ data }, { headers: { "Cache-Control": "public, max-age=300" } });
}
'''

LISTENER_BAD = '''
import { useEffect } from "react";
import { collection, onSnapshot } from "firebase/firestore";
import { db } from "../lib/firebase";
export function Live() {
  useEffect(() => {
    onSnapshot(collection(db, "posts"), (snap) => console.log(snap.size));
  }, []);
  return null;
}
'''

LISTENER_GOOD = '''
import { useEffect } from "react";
import { collection, onSnapshot } from "firebase/firestore";
import { db } from "../lib/firebase";
export function Live() {
  useEffect(() => {
    const unsub = onSnapshot(collection(db, "posts"), (snap) => console.log(snap.size));
    return () => unsub();
  }, []);
  return null;
}
'''


def main():
    # 1. The shipped demo yields exactly the six documented findings.
    _, findings = run_scan(DEMO)
    expected = {
        "unprotected-paid-api-route", "useeffect-missing-deps-network",
        "infinite-loop-network-call", "missing-llm-max-tokens",
        "unbounded-firestore-getdocs", "aggressive-polling-interval",
    }
    check("demo yields exactly the 6 documented findings",
          rules(findings) == sorted(expected) and len(findings) == 6,
          f"got {rules(findings)} n={len(findings)}")

    with tempfile.TemporaryDirectory() as tmp:
        base = Path(tmp)

        # 2. Fully protected code stays silent.
        d = base / "safe"; write(d, "api/chat.ts", SAFE_CHAT); write(d, "Feed.tsx", SAFE_FEED)
        _, f = run_scan(d)
        check("protected code produces zero findings", f == [], f"got {rules(f)}")

        # 3. limit() defined far above getDocs(variable) is not flagged.
        d = base / "far"; write(d, "far.ts", FAR_LIMIT)
        _, f = run_scan(d)
        check("distant limit() query variable is not flagged",
              "unbounded-firestore-getdocs" not in rules(f), f"got {rules(f)}")

        # 4. A D3 .select('*') is not a database query.
        d = base / "d3"; write(d, "chart.ts", D3_CHART)
        _, f = run_scan(d)
        check("D3 select is not flagged as Supabase", f == [], f"got {rules(f)}")

        # 5. Unguarded Firestore trigger self-write is CRITICAL.
        d = base / "trig"; write(d, "functions/triggers.ts", TRIGGER)
        _, f = run_scan(d)
        hit = [x for x in f if x["rule"] == "recursive-trigger-self-write"]
        check("unguarded trigger write flagged CRITICAL",
              len(hit) == 1 and hit[0]["severity"] == "CRITICAL", f"got {rules(f)}")

        # 6. Catch-and-continue retry loop is flagged.
        d = base / "retry"; write(d, "retry.ts", RETRY)
        _, f = run_scan(d)
        check("retry storm without backoff is flagged",
              "retry-storm-no-backoff" in rules(f), f"got {rules(f)}")

        # 7. Project middleware with auth suppresses the route finding.
        d = base / "mw"; write(d, "middleware.ts", MIDDLEWARE); write(d, "api/gen.ts", ROUTE_NO_AUTH)
        _, f = run_scan(d)
        check("middleware auth suppresses route finding",
              "unprotected-paid-api-route" not in rules(f), f"got {rules(f)}")

        # 8. Route detection works by handler export, whatever folder is scanned.
        d = base / "bare"; write(d, "handler.ts", ROUTE_NO_AUTH)
        _, f = run_scan(d)
        check("handler export alone marks a route (path independent)",
              "unprotected-paid-api-route" in rules(f), f"got {rules(f)}")

        # 9. GET route without Cache-Control is MEDIUM; with header it is silent.
        d = base / "cache1"; write(d, "feed.ts", GET_NO_CACHE)
        _, f = run_scan(d)
        hit = [x for x in f if x["rule"] == "missing-cache-control"]
        check("GET route without Cache-Control flagged MEDIUM",
              len(hit) == 1 and hit[0]["severity"] == "MEDIUM", f"got {rules(f)}")
        d = base / "cache2"; write(d, "feed.ts", GET_WITH_CACHE)
        _, f = run_scan(d)
        check("GET route with Cache-Control is silent",
              "missing-cache-control" not in rules(f), f"got {rules(f)}")

        # 10. Listener without unsubscribe flagged; with unsubscribe silent.
        d = base / "lis1"; write(d, "Live.tsx", LISTENER_BAD)
        _, f = run_scan(d)
        check("onSnapshot without unsubscribe flagged",
              "unsubscribed-realtime-listener" in rules(f), f"got {rules(f)}")
        d = base / "lis2"; write(d, "Live.tsx", LISTENER_GOOD)
        _, f = run_scan(d)
        check("onSnapshot with unsubscribe is silent",
              "unsubscribed-realtime-listener" not in rules(f), f"got {rules(f)}")

        # 11. --fail-on semantics: demo fails on CRITICAL, safe passes.
        proc = subprocess.run(
            [sys.executable, str(SCANNER), str(DEMO), "--fail-on", "CRITICAL"],
            capture_output=True, text=True)
        check("--fail-on CRITICAL exits 1 on the demo", proc.returncode == 1,
              f"exit={proc.returncode}")
        proc = subprocess.run(
            [sys.executable, str(SCANNER), str(base / "safe"), "--fail-on", "CRITICAL"],
            capture_output=True, text=True)
        check("--fail-on CRITICAL exits 0 on protected code", proc.returncode == 0,
              f"exit={proc.returncode}")

    failed = [r for r in RESULTS if not r[1]]
    print(f"\n{len(RESULTS) - len(failed)}/{len(RESULTS)} tests passed")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()

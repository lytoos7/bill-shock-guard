#!/usr/bin/env python3
"""
Self-tests for the Bill-Shock Guard scanner.

Run:  python3 tests/run_tests.py
Exit code 0 means every case passed. Fixtures are written to a temp
directory; the shipped vulnerable demo is scanned read-only.

A scanner crash (non-zero exit with unparseable output) FAILS the
suite: run_scan raises, and main() converts that into a failed check
instead of letting negative assertions pass on an empty result.
"""

import importlib.util
import json
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
SCANNER = REPO / "skills" / "bill-shock-guard" / "scripts" / "scan_bill_risks.py"
DEMO = REPO / "examples" / "vulnerable-demo"

RESULTS = []


class ScanCrash(RuntimeError):
    pass


def run_scan(target: Path, *extra_args: str):
    proc = subprocess.run(
        [sys.executable, str(SCANNER), str(target), "--json", *extra_args],
        capture_output=True, text=True,
    )
    try:
        data = json.loads(proc.stdout)
    except json.JSONDecodeError:
        raise ScanCrash(
            f"scanner crashed on {target}: exit={proc.returncode} "
            f"stderr={proc.stderr.strip()[:300]}")
    return proc.returncode, data["findings"]


def check(name: str, condition: bool, detail: str = ""):
    RESULTS.append((name, condition, detail))
    print(f"{'PASS' if condition else 'FAIL'}  {name}" + (f"  ({detail})" if detail and not condition else ""))


def check_scan(name: str, target: Path, condition_fn, detail: str = ""):
    """Run a scan and check its findings; a crash is a failure, and a
    clean scan must have exited 0 (negative tests may not pass on a
    crashed or errored scanner)."""
    try:
        rc, findings = run_scan(target)
    except ScanCrash as exc:
        check(name, False, str(exc))
        return
    if rc != 0:
        check(name, False, f"scanner exit={rc}")
        return
    check(name, condition_fn(findings), detail or f"got {rules(findings)}")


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

# F5 regression: the ONLY "Authorization" in the file is an outgoing
# header sent to the paid provider. That is not authentication.
ROUTE_OUTGOING_AUTH_HEADER = '''
import OpenAI from "openai";
const openai = new OpenAI({ apiKey: process.env.OPENAI_API_KEY });
export async function POST(req: Request) {
  const { prompt } = await req.json();
  const upstream = await fetch("https://api.example.com/v1/run", {
    method: "POST",
    headers: { Authorization: "Bearer " + process.env.PROVIDER_KEY },
    body: JSON.stringify({ prompt }),
  });
  const r = await openai.chat.completions.create({ model: "gpt-4o", messages: [{ role: "user", content: prompt }], max_tokens: 100 });
  return Response.json({ ok: true, upstream: upstream.status });
}
'''

MIDDLEWARE = '''
import { getServerSession } from "next-auth";
export async function middleware(req: Request) {
  const session = await getServerSession();
  if (!session) return new Response("Unauthorized", { status: 401 });
}
'''

# F6 regression: protection exists only inside a comment.
MIDDLEWARE_COMMENT_ONLY = '''
// TODO: add ratelimit later
export function middleware(req: Request) {
  return undefined;
}
'''

# F6 regression: real auth, but the matcher excludes /api/*.
MIDDLEWARE_MATCHER_PAGES_ONLY = '''
import { getServerSession } from "next-auth";
export async function middleware(req: Request) {
  const session = await getServerSession();
  if (!session) return new Response("Unauthorized", { status: 401 });
}
export const config = { matcher: ["/dashboard/:path*", "/settings"] };
'''

MIDDLEWARE_MATCHER_API = '''
import { getServerSession } from "next-auth";
export async function middleware(req: Request) {
  const session = await getServerSession();
  if (!session) return new Response("Unauthorized", { status: 401 });
}
export const config = { matcher: ["/api/:path*"] };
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

GET_AUTHENTICATED = '''
import { getServerSession } from "next-auth";
export async function GET() {
  const session = await getServerSession();
  if (!session) return new Response("Unauthorized", { status: 401 });
  const data = await loadMyBilling(session.user.id);
  return Response.json({ data });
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

SUPABASE_BAD_MULTILINE = '''
import { supabase } from "../lib/supabase";
export async function load() {
  const { data } = await supabase
    .from("posts")
    .select("*");
  return data;
}
'''

SUPABASE_MUTATION = '''
import { supabase } from "../lib/supabase";
export async function createPost(body: string) {
  const { data } = await supabase.from("posts").insert({ body }).select();
  return data;
}
'''

UPLOAD_NO_CAP = '''
export async function POST(req: Request) {
  const form = await req.formData();
  const file = form.get("file");
  await saveToStorage(file);
  return Response.json({ ok: true });
}
'''

UPLOAD_WITH_SIZE_CHECK = '''
export async function POST(req: Request) {
  const form = await req.formData();
  const file = form.get("file") as File;
  if (file.size > 5_000_000) return new Response("Too large", { status: 413 });
  await saveToStorage(file);
  return Response.json({ ok: true });
}
'''

UPLOAD_WORD_ONLY = '''
export async function POST(req: Request) {
  const { name } = await req.json();
  const url = await createPresignedUploadUrl(name);
  return Response.json({ url });
}
'''

WORKER_WITH_SLEEP = '''
import requests
import time

def poll_forever():
    while True:
        res = requests.get("https://api.example.com/paid-endpoint")
        print(res.status_code)
        time.sleep(60)
'''

TRIGGER_CREATED = '''
import { onDocumentCreated } from "firebase-functions/v2/firestore";
import { getFirestore } from "firebase-admin/firestore";

export const stamp = onDocumentCreated("posts/{id}", async (event) => {
  const db = getFirestore();
  await db.doc(`posts/${event.params.id}`).update({ stamped: true });
});
'''

TRIGGER_CHANGE_GUARD = '''
import { onDocumentUpdated } from "firebase-functions/v2/firestore";
import { getFirestore } from "firebase-admin/firestore";

export const sync = onDocumentUpdated("posts/{id}", async (event) => {
  const before = event.data.before.data();
  const after = event.data.after.data();
  if (before.status === after.status) return;
  const db = getFirestore();
  await db.doc(`posts/${event.params.id}`).update({ synced: true });
});
'''

EFFECT_FN_WITH_DEPS = '''
import { useEffect } from "react";
function loadStatus() { return fetch("/api/status"); }
export function C() {
  useEffect(loadStatus, []);
  return null;
}
'''

INTERVAL_SAFE_WITH_SLICE = '''
import { useEffect } from "react";
export function C() {
  useEffect(() => {
    const t = setInterval(() => {
      const top = [1, 2, 3].slice(0, 10);
      fetch("/api/status");
      console.log(top);
    }, 60000);
    return () => clearInterval(t);
  }, []);
  return null;
}
'''

COMMENTED_GUARD = '''
import OpenAI from "openai";
const openai = new OpenAI({ apiKey: process.env.OPENAI_API_KEY });
export async function POST(req: Request) {
  const { prompt } = await req.json();
  /* max_tokens: 500 */
  const r = await openai.chat.completions.create({ model: "gpt-4o", messages: [{ role: "user", content: prompt }] });
  return Response.json({ ok: true });
}
'''

SUPPRESSED_ROUTE = '''
import OpenAI from "openai";
const openai = new OpenAI({ apiKey: process.env.OPENAI_API_KEY });
// bill-shock-guard: ignore unprotected-paid-api-route
export async function POST(req: Request) {
  const { prompt } = await req.json();
  const r = await openai.chat.completions.create({ model: "gpt-4o", messages: [{ role: "user", content: prompt }], max_tokens: 100 });
  return Response.json({ ok: true });
}
'''

WRONG_RULE_SUPPRESSION = '''
import OpenAI from "openai";
const openai = new OpenAI({ apiKey: process.env.OPENAI_API_KEY });
// bill-shock-guard: ignore missing-llm-max-tokens
export async function POST(req: Request) {
  const { prompt } = await req.json();
  const r = await openai.chat.completions.create({ model: "gpt-4o", messages: [{ role: "user", content: prompt }], max_tokens: 100 });
  return Response.json({ ok: true });
}
'''

EXPRESS_ROUTE = '''
import express from "express";
import OpenAI from "openai";
const app = express();
const openai = new OpenAI({ apiKey: process.env.OPENAI_API_KEY });
app.post("/chat", async (req, res) => {
  const r = await openai.chat.completions.create({ model: "gpt-4o", messages: [], max_tokens: 50 });
  res.json({ ok: true });
});
'''

# R2M1: the only paid-provider traces are string literals: the
# "@fal-ai/client" import specifier and the "fal-ai/flux/dev" model id.
FAL_ROUTE = '''
import { fal } from "@fal-ai/client";
export async function POST(req: Request) {
  const result = await fal.subscribe("fal-ai/flux/dev", { input: { prompt: "x" } });
  return Response.json({ result });
}
'''

FAL_ROUTE_PROTECTED = '''
import { fal } from "@fal-ai/client";
import { getServerSession } from "next-auth";
export async function POST(req: Request) {
  const session = await getServerSession();
  if (!session) return new Response("Unauthorized", { status: 401 });
  const result = await fal.subscribe("fal-ai/flux/dev", { input: { prompt: "x" } });
  return Response.json({ result });
}
'''

# R2M1: no SDK at all; the provider appears only in the fetch URL.
RAW_FETCH_ROUTE = '''
export async function POST(req: Request) {
  const r = await fetch("https://api.openai.com/v1/chat/completions", {
    method: "POST",
    headers: { Authorization: "Bearer " + process.env.OPENAI_API_KEY },
    body: JSON.stringify({ model: "gpt-4o", messages: [] }),
  });
  return Response.json(await r.json());
}
'''

# R2M3: "delimiter" / "csvDelimiter" are not rate limiters.
DELIMITER_ROUTE = '''
import OpenAI from "openai";
const openai = new OpenAI({ apiKey: process.env.OPENAI_API_KEY });
const delimiter = ',';
const csvDelimiter = ';';
export async function POST(req: Request) {
  const r = await openai.chat.completions.create({ model: "gpt-4o", messages: [], max_tokens: 10 });
  return Response.json({ ok: true });
}
'''

# R2M4: an explicit content-length cap is a real upload size cap.
UPLOAD_CONTENT_LENGTH = '''
export async function POST(req: Request) {
  const len = Number(req.headers.get("content-length") ?? 0);
  if (len > 5_000_000) return new Response("Too large", { status: 413 });
  const form = await req.formData();
  const file = form.get("file");
  await saveToStorage(file);
  return Response.json({ ok: true });
}
'''

# R2M5: Pages Router default-export handler; the ONLY route signal is
# the `api` folder segment, which a single-file scan used to drop.
PAGES_ROUTER_FILE = '''
import OpenAI from "openai";
const openai = new OpenAI({ apiKey: process.env.OPENAI_API_KEY });
export default async function handler(req: any, res: any) {
  const r = await openai.chat.completions.create({ model: "gpt-4o", messages: [], max_tokens: 10 });
  res.status(200).json({ ok: true });
}
'''

# R2M2a: real auth, but a single-string matcher limited to pages.
MIDDLEWARE_MATCHER_SINGLE_STRING = '''
import { getServerSession } from "next-auth";
export async function middleware(req: Request) {
  const session = await getServerSession();
  if (!session) return new Response("Unauthorized", { status: 401 });
}
export const config = { matcher: "/dashboard/:path*" };
'''

# R2M2b: real auth, but the Clerk catch-all's lookahead excludes api.
MIDDLEWARE_MATCHER_CLERK = '''
import { getServerSession } from "next-auth";
export async function middleware(req: Request) {
  const session = await getServerSession();
  if (!session) return new Response("Unauthorized", { status: 401 });
}
export const config = { matcher: ["/((?!_next|[^?]*\\\\.(?:png|jpg)|api).*)"] };
'''

# R4M1a: no SDK import at all; the only Fal traces are the
# queue.fal.run endpoint host and the fal-ai/ model id, both inside
# string literals. The round-3 regex matched neither, so this raw
# fetch route slipped past the unprotected-route rule.
FAL_RUN_RAW_FETCH_ROUTE = '''
export async function POST(req: Request) {
  const { prompt } = await req.json();
  const r = await fetch("https://queue.fal.run/fal-ai/flux/dev", {
    method: "POST",
    headers: { Authorization: "Bearer " + process.env.FAL_KEY },
    body: JSON.stringify({ input: { prompt } }),
  });
  return Response.json(await r.json());
}
'''

# R4M1b: a Fal model id and endpoint mentioned ONLY in a comment.
# Comments are removed from both scanner views, so this must stay
# silent even though the file is an unauthenticated route handler.
FAL_COMMENT_ONLY_ROUTE = '''
// TODO: compare quality against fal-ai/flux/dev on queue.fal.run someday.
export async function POST(req: Request) {
  return Response.json({ ok: true });
}
'''

# R4M1c: Fal traces in a plain helper module with no route signal.
FAL_NON_ROUTE_HELPER = '''
export const MODEL_ID = "fal-ai/flux/dev";
export function describeModel() {
  return "endpoint: https://queue.fal.run/" + MODEL_ID;
}
'''

# R4M8: a library module that merely sits under an ancestor folder
# named `api`, with a generic container folder (lib/) between that
# folder and the file. Scanned as a single file it is NOT a route,
# even though it calls a paid SDK and has no auth.
API_LIB_CLIENT = '''
import OpenAI from "openai";
const openai = new OpenAI({ apiKey: process.env.OPENAI_API_KEY });
export async function askAi(prompt: string) {
  const r = await openai.chat.completions.create({ model: "gpt-4o", messages: [{ role: "user", content: prompt }], max_tokens: 10 });
  return r.choices[0].message.content;
}
'''

# R3M1a: the module docstring is a SHORT triple-quoted string at the
# very top of the file, and the only paid-provider trace in the file is
# a plain comment. Comments must never trigger a rule.
PY_ROUTE_COMMENT_PROVIDER = '''"""x"""
# TODO: migrate this endpoint to openai once the budget is approved.
from flask import Flask, jsonify

app = Flask(__name__)


@app.get("/api/chat")
def chat():
    return jsonify(ok=True)
'''

# R3M1b: an EMPTY triple-quoted docstring at the very top, then a
# comment that merely MENTIONS content-length. A comment must never
# count as an upload size cap, so the upload rule must still fire.
PY_UPLOAD_COMMENT_CAP = '''""""""
# NOTE: content-length is enforced by the proxy in production.
from flask import Flask, request

app = Flask(__name__)


@app.post("/api/upload")
def upload():
    f = request.files["file"]
    f.save("/tmp/" + f.filename)
    return {"ok": True}
'''

# R2M2c: real auth, matcher alternation group covers api.
MIDDLEWARE_MATCHER_GROUP = '''
import { getServerSession } from "next-auth";
export async function middleware(req: Request) {
  const session = await getServerSession();
  if (!session) return new Response("Unauthorized", { status: 401 });
}
export const config = { matcher: ["/(api|trpc)(.*)"] };
'''

# R5M8a: a trigger that writes to a clearly different collection (an
# audit log) does not re-trigger itself.
TRIGGER_OTHER_COLLECTION = '''
import { onDocumentUpdated } from "firebase-functions/v2/firestore";
import { getFirestore } from "firebase-admin/firestore";

export const audit = onDocumentUpdated("posts/{id}", async (event) => {
  const db = getFirestore();
  await db.collection("auditLogs").add({ at: Date.now() });
});
'''

# R5M8b: a comment on the write line names the trigger's own
# collection BEFORE the real call, which writes elsewhere. Collection
# names are read from the strings-kept view, so the comment must not
# shadow the real .collection("auditLogs") call.
TRIGGER_COMMENT_SHADOW = '''
import { onDocumentUpdated } from "firebase-functions/v2/firestore";
import { getFirestore } from "firebase-admin/firestore";

export const audit = onDocumentUpdated("posts/{id}", async (event) => {
  const db = getFirestore();
  /* previously wrote back via db.collection("posts") */ await db.collection("auditLogs").add({ at: Date.now() });
});
'''


def main():
    # 1. The shipped demo yields exactly the six documented findings.
    try:
        rc, findings = run_scan(DEMO)
        expected = {
            "unprotected-paid-api-route", "useeffect-missing-deps-network",
            "infinite-loop-network-call", "missing-llm-max-tokens",
            "unbounded-firestore-getdocs", "aggressive-polling-interval",
        }
        check("demo yields exactly the 6 documented findings",
              rc == 0 and rules(findings) == sorted(expected) and len(findings) == 6,
              f"rc={rc} got {rules(findings)} n={len(findings)}")
    except ScanCrash as exc:
        check("demo yields exactly the 6 documented findings", False, str(exc))

    with tempfile.TemporaryDirectory() as tmp:
        base = Path(tmp)

        # 2. Fully protected code stays silent.
        d = base / "safe"; write(d, "api/chat.ts", SAFE_CHAT); write(d, "Feed.tsx", SAFE_FEED)
        check_scan("protected code produces zero findings", d, lambda f: f == [])

        # 3. limit() defined far above getDocs(variable) is not flagged.
        d = base / "far"; write(d, "far.ts", FAR_LIMIT)
        check_scan("distant limit() query variable is not flagged", d,
                   lambda f: "unbounded-firestore-getdocs" not in rules(f))

        # 4. A D3 .select('*') is not a database query.
        d = base / "d3"; write(d, "chart.ts", D3_CHART)
        check_scan("D3 select is not flagged as Supabase", d, lambda f: f == [])

        # 5. Unguarded Firestore trigger self-write is CRITICAL.
        d = base / "trig"; write(d, "functions/triggers.ts", TRIGGER)
        check_scan("unguarded trigger write flagged CRITICAL", d,
                   lambda f: len([x for x in f if x["rule"] == "recursive-trigger-self-write"]) == 1
                   and [x for x in f if x["rule"] == "recursive-trigger-self-write"][0]["severity"] == "CRITICAL")

        # 6. Catch-and-continue retry loop is flagged.
        d = base / "retry"; write(d, "retry.ts", RETRY)
        check_scan("retry storm without backoff is flagged", d,
                   lambda f: "retry-storm-no-backoff" in rules(f))

        # 7. Project middleware with auth suppresses the route finding.
        d = base / "mw"; write(d, "middleware.ts", MIDDLEWARE); write(d, "api/gen.ts", ROUTE_NO_AUTH)
        check_scan("middleware auth suppresses route finding", d,
                   lambda f: "unprotected-paid-api-route" not in rules(f))

        # 8. Route detection works by handler export, whatever folder is scanned.
        d = base / "bare"; write(d, "handler.ts", ROUTE_NO_AUTH)
        check_scan("handler export alone marks a route (path independent)", d,
                   lambda f: "unprotected-paid-api-route" in rules(f))

        # 9. GET route without Cache-Control is MEDIUM; with header it is silent.
        d = base / "cache1"; write(d, "feed.ts", GET_NO_CACHE)
        check_scan("GET route without Cache-Control flagged MEDIUM", d,
                   lambda f: len([x for x in f if x["rule"] == "missing-cache-control"]) == 1
                   and [x for x in f if x["rule"] == "missing-cache-control"][0]["severity"] == "MEDIUM")
        d = base / "cache2"; write(d, "feed.ts", GET_WITH_CACHE)
        check_scan("GET route with Cache-Control is silent", d,
                   lambda f: "missing-cache-control" not in rules(f))

        # 10. Listener without unsubscribe flagged; with unsubscribe silent.
        d = base / "lis1"; write(d, "Live.tsx", LISTENER_BAD)
        check_scan("onSnapshot without unsubscribe flagged", d,
                   lambda f: "unsubscribed-realtime-listener" in rules(f))
        d = base / "lis2"; write(d, "Live.tsx", LISTENER_GOOD)
        check_scan("onSnapshot with unsubscribe is silent", d,
                   lambda f: "unsubscribed-realtime-listener" not in rules(f))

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

        # --- Regression tests for the external-audit fixes ---

        # F5: outgoing Authorization header does NOT protect a route.
        d = base / "f5"; write(d, "api/chat.ts", ROUTE_OUTGOING_AUTH_HEADER)
        check_scan("F5 outgoing Authorization header still flagged", d,
                   lambda f: "unprotected-paid-api-route" in rules(f))

        # F6a: a ratelimit TODO comment in middleware does NOT protect.
        d = base / "f6a"; write(d, "middleware.ts", MIDDLEWARE_COMMENT_ONLY); write(d, "api/gen.ts", ROUTE_NO_AUTH)
        check_scan("F6 comment-only middleware does not suppress route finding", d,
                   lambda f: "unprotected-paid-api-route" in rules(f))

        # F6b: real auth middleware whose matcher excludes /api does NOT protect.
        d = base / "f6b"; write(d, "middleware.ts", MIDDLEWARE_MATCHER_PAGES_ONLY); write(d, "api/gen.ts", ROUTE_NO_AUTH)
        check_scan("F6 matcher excluding /api does not suppress route finding", d,
                   lambda f: "unprotected-paid-api-route" in rules(f))

        # F6c: real auth middleware whose matcher covers /api DOES protect.
        d = base / "f6c"; write(d, "middleware.ts", MIDDLEWARE_MATCHER_API); write(d, "api/gen.ts", ROUTE_NO_AUTH)
        check_scan("F6 matcher covering /api suppresses route finding", d,
                   lambda f: "unprotected-paid-api-route" not in rules(f))

        # F4: inline suppression on the line above silences that rule only.
        d = base / "f4a"; write(d, "api/chat.ts", SUPPRESSED_ROUTE)
        check_scan("F4 inline suppression silences the named rule", d,
                   lambda f: "unprotected-paid-api-route" not in rules(f))
        d = base / "f4b"; write(d, "api/chat.ts", WRONG_RULE_SUPPRESSION)
        check_scan("F4 suppression for another rule does not silence this rule", d,
                   lambda f: "unprotected-paid-api-route" in rules(f))

        # M1: scanning a single file returns its findings.
        d = base / "m1"; write(d, "api/chat.ts", ROUTE_NO_AUTH)
        check_scan("M1 single-file scan returns findings", d / "api/chat.ts",
                   lambda f: "unprotected-paid-api-route" in rules(f))

        # M2/M5-adjacent: a block comment cannot fake an LLM token cap.
        d = base / "m2"; write(d, "api/chat.ts", COMMENTED_GUARD)
        check_scan("M2 block-comment max_tokens does not suppress token-cap rule", d,
                   lambda f: "missing-llm-max-tokens" in rules(f))

        # Rule 2 positive, exactly once for a multi-line chain (M6).
        d = base / "r2a"; write(d, "load.ts", SUPABASE_BAD_MULTILINE)
        check_scan("Rule 2 multi-line Supabase chain flagged exactly once", d,
                   lambda f: len([x for x in f if x["rule"] == "unbounded-supabase-select"]) == 1)
        # Rule 2: mutation .insert(...).select() is not an unbounded read.
        d = base / "r2b"; write(d, "create.ts", SUPABASE_MUTATION)
        check_scan("Rule 2 mutation select() is not flagged", d,
                   lambda f: "unbounded-supabase-select" not in rules(f))

        # Rule 12 positive; file.size cap recognised; bare "upload" word silent (M10).
        d = base / "r12a"; write(d, "api/upload.ts", UPLOAD_NO_CAP)
        check_scan("Rule 12 upload without size cap flagged", d,
                   lambda f: "unbounded-upload-size" in rules(f))
        d = base / "r12b"; write(d, "api/upload.ts", UPLOAD_WITH_SIZE_CHECK)
        check_scan("Rule 12 file.size check counts as a size cap", d,
                   lambda f: "unbounded-upload-size" not in rules(f))
        d = base / "r12c"; write(d, "api/presign.ts", UPLOAD_WORD_ONLY)
        check_scan("Rule 12 presigned-URL endpoint is not flagged", d,
                   lambda f: "unbounded-upload-size" not in rules(f))

        # M3: a worker loop with sleep is bounded, not CRITICAL.
        d = base / "m3"; write(d, "worker.py", WORKER_WITH_SLEEP)
        check_scan("M3 while-True worker with sleep is not flagged", d,
                   lambda f: "infinite-loop-network-call" not in rules(f))

        # M4: onDocumentCreated write is not a recursive trigger; a
        # before/after change-detection guard counts as a guard.
        d = base / "m4a"; write(d, "functions/triggers.ts", TRIGGER_CREATED)
        check_scan("M4 onDocumentCreated write is not flagged", d,
                   lambda f: "recursive-trigger-self-write" not in rules(f))
        d = base / "m4b"; write(d, "functions/triggers.ts", TRIGGER_CHANGE_GUARD)
        check_scan("M4 before/after change guard is recognised", d,
                   lambda f: "recursive-trigger-self-write" not in rules(f))

        # M5: an authenticated GET route gets no public-cache finding.
        d = base / "m5"; write(d, "api/me.ts", GET_AUTHENTICATED)
        check_scan("M5 authenticated GET route is exempt from cache rule", d,
                   lambda f: "missing-cache-control" not in rules(f))

        # M8: useEffect(fn, []) has a dependency array; a safe 60s
        # interval containing slice(0, 10) is not aggressive polling.
        d = base / "m8a"; write(d, "C.tsx", EFFECT_FN_WITH_DEPS)
        check_scan("M8 useEffect(fn, []) is not flagged", d,
                   lambda f: "useeffect-missing-deps-network" not in rules(f))
        d = base / "m8b"; write(d, "C.tsx", INTERVAL_SAFE_WITH_SLICE)
        check_scan("M8 safe interval with slice(0, 10) is not flagged", d,
                   lambda f: "aggressive-polling-interval" not in rules(f))

        # M9: an Express route calling a paid SDK is detected.
        d = base / "m9"; write(d, "server.ts", EXPRESS_ROUTE)
        check_scan("M9 Express paid route is flagged", d,
                   lambda f: "unprotected-paid-api-route" in rules(f))

        # --- Regression tests for the round-2 re-audit fixes ---

        # R2M1: paid providers visible only inside string literals
        # (import specifier / model id / endpoint URL) are detected.
        d = base / "r2m1a"; write(d, "api/gen.ts", FAL_ROUTE)
        check_scan("R2M1 fal route detected via string-literal SDK traces", d,
                   lambda f: "unprotected-paid-api-route" in rules(f))
        d = base / "r2m1b"; write(d, "api/chat.ts", RAW_FETCH_ROUTE)
        check_scan("R2M1 raw-fetch route to a paid endpoint is flagged", d,
                   lambda f: "unprotected-paid-api-route" in rules(f))
        d = base / "r2m1c"; write(d, "api/gen.ts", FAL_ROUTE_PROTECTED)
        check_scan("R2M1 protected fal route stays silent", d,
                   lambda f: "unprotected-paid-api-route" not in rules(f))

        # R2M2: matcher parsing — single-string pages matcher and the
        # Clerk lookahead that excludes api do NOT protect; an
        # alternation group covering api DOES.
        d = base / "r2m2a"; write(d, "middleware.ts", MIDDLEWARE_MATCHER_SINGLE_STRING); write(d, "api/gen.ts", ROUTE_NO_AUTH)
        check_scan("R2M2 single-string pages matcher does not suppress route finding", d,
                   lambda f: "unprotected-paid-api-route" in rules(f))
        d = base / "r2m2b"; write(d, "middleware.ts", MIDDLEWARE_MATCHER_CLERK); write(d, "api/gen.ts", ROUTE_NO_AUTH)
        check_scan("R2M2 Clerk matcher excluding api does not suppress route finding", d,
                   lambda f: "unprotected-paid-api-route" in rules(f))
        d = base / "r2m2c"; write(d, "middleware.ts", MIDDLEWARE_MATCHER_GROUP); write(d, "api/gen.ts", ROUTE_NO_AUTH)
        check_scan("R2M2 matcher group covering api suppresses route finding", d,
                   lambda f: "unprotected-paid-api-route" not in rules(f))

        # R2M3: the word "delimiter" is not a rate limiter.
        d = base / "r2m3"; write(d, "api/chat.ts", DELIMITER_ROUTE)
        check_scan("R2M3 delimiter variables do not suppress route finding", d,
                   lambda f: "unprotected-paid-api-route" in rules(f))

        # R2M4: an explicit content-length check counts as an upload cap.
        d = base / "r2m4"; write(d, "api/upload.ts", UPLOAD_CONTENT_LENGTH)
        check_scan("R2M4 content-length check counts as an upload size cap", d,
                   lambda f: "unbounded-upload-size" not in rules(f))

        # R2M5: single-file scan of a Pages Router file keeps the api
        # path segment, so the route rule still fires.
        d = base / "r2m5"; write(d, "pages/api/chat.ts", PAGES_ROUTER_FILE)
        check_scan("R2M5 single-file Pages Router scan keeps api segment", d / "pages/api/chat.ts",
                   lambda f: "unprotected-paid-api-route" in rules(f))

        # --- Regression tests for the round-3 re-audit fixes ---

        # R3M1: a short triple-quoted docstring at the very top of a
        # Python file used to leave the comment stripper stuck inside
        # the string, so every later comment leaked into the
        # strings-kept view: a provider named in a comment triggered
        # the route rule, and a content-length mention in a comment
        # counted as an upload cap.
        d = base / "r3m1a"; write(d, "api/chat.py", PY_ROUTE_COMMENT_PROVIDER)
        check_scan("R3M1 provider named only in a comment after a short docstring is not flagged", d,
                   lambda f: "unprotected-paid-api-route" not in rules(f))
        d = base / "r3m1b"; write(d, "api/upload.py", PY_UPLOAD_COMMENT_CAP)
        check_scan("R3M1 content-length named only in a comment does not count as an upload cap", d,
                   lambda f: "unbounded-upload-size" in rules(f))

        # --- Regression tests for the round-4 maintenance fixes ---

        # R4M1: Fal model ids (fal-ai/...) and the fal.run endpoint
        # host are paid-SDK traces, so a raw-fetch route to
        # queue.fal.run is flagged; comment-only and non-route
        # mentions stay silent.
        d = base / "r4m1a"; write(d, "api/gen.ts", FAL_RUN_RAW_FETCH_ROUTE)
        check_scan("R4M1 raw-fetch route to queue.fal.run is flagged", d,
                   lambda f: "unprotected-paid-api-route" in rules(f))
        d = base / "r4m1b"; write(d, "api/gen.ts", FAL_COMMENT_ONLY_ROUTE)
        check_scan("R4M1 Fal named only in a comment is not flagged", d,
                   lambda f: "unprotected-paid-api-route" not in rules(f))
        d = base / "r4m1c"; write(d, "lib/models.ts", FAL_NON_ROUTE_HELPER)
        check_scan("R4M1 Fal traces in a non-route helper are not flagged", d,
                   lambda f: "unprotected-paid-api-route" not in rules(f))

        # R4M8: single-file scan of a library module under an
        # api/lib/ ancestor chain is not treated as an API route.
        d = base / "r4m8"; write(d, "work/api/lib/client.ts", API_LIB_CLIENT)
        check_scan("R4M8 single-file api/lib library module is not a route",
                   d / "work/api/lib/client.ts",
                   lambda f: "unprotected-paid-api-route" not in rules(f))

        # R3M1 (unit): the comment stripper itself, on the exact shapes
        # the round-3 auditor reported: empty and one-character
        # docstrings at the top of a file, an escaped quote inside the
        # docstring, and string contents (including a # inside a
        # string) preserved while real comments are removed.
        spec = importlib.util.spec_from_file_location("scan_bill_risks", SCANNER)
        scanner_mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(scanner_mod)
        strip_keep = scanner_mod.strip_comments_keep_strings
        check("R3M1 empty docstring at top: following comment is stripped",
              "# content-length" not in strip_keep(
                  '""""""\n# content-length: 5\nx = 1\n', is_python=True))
        check("R3M1 one-char docstring at top: following comment is stripped",
              "# openai" not in strip_keep(
                  '"""x"""\n# openai\nx = 1\n', is_python=True))
        esc_src = '"""' + "a" + chr(92) + '"' + '"""' + "  # openai\nx = 1\n"
        check("R3M1 escaped quote does not close the docstring early",
              "# openai" not in strip_keep(esc_src, is_python=True))
        kept = strip_keep('"""doc # inside string"""\nx = 1  # outside\n',
                          is_python=True)
        check("R3M1 string contents are kept while comments are stripped",
              "# inside string" in kept and "# outside" not in kept)

        # R4M6 (unit): an escaped newline (line continuation) inside a
        # string used to be blanked as two spaces by strip_code, which
        # deleted the line break and shifted every reported line
        # number below the string up by one.
        strip = scanner_mod.strip_code
        cont_src = 'const s = "abc\\\ndef";\nfoo();\n'
        stripped = strip(cont_src)
        check("R4M6 escaped newline in a string preserves line numbers",
              stripped.count("\n") == cont_src.count("\n")
              and stripped.splitlines()[2].strip() == "foo();")
        tq_src = 'x = """abc\\\ndef"""\ny = 1\n'
        stripped_tq = strip(tq_src, is_python=True)
        check("R4M6 escaped newline in a triple-quoted string preserves line numbers",
              stripped_tq.count("\n") == tq_src.count("\n")
              and stripped_tq.splitlines()[2].strip() == "y = 1")

        # --- Regression tests for the round-5 maintenance fixes ---

        # R5M1: directory scans apply the same api chain break as
        # single-file scans: api/lib/client.ts inside a scanned
        # directory is a library module, while api/chat.ts and
        # pages/api/chat.ts in a directory are still routes (the
        # R2M5/R4M8 single-file behaviour must not change either).
        d = base / "r5m1a"; write(d, "api/lib/client.ts", API_LIB_CLIENT)
        check_scan("R5M1 directory scan of api/lib library module is not a route", d,
                   lambda f: "unprotected-paid-api-route" not in rules(f))
        d = base / "r5m1b"; write(d, "api/chat.ts", PAGES_ROUTER_FILE)
        check_scan("R5M1 directory scan of api/chat.ts is flagged", d,
                   lambda f: "unprotected-paid-api-route" in rules(f))
        d = base / "r5m1c"; write(d, "pages/api/chat.ts", PAGES_ROUTER_FILE)
        check_scan("R5M1 directory scan of pages/api/chat.ts is flagged", d,
                   lambda f: "unprotected-paid-api-route" in rules(f))

        # R5M3: --ignore normalisation — the POSIX form
        # (examples/vulnerable-demo) and the Windows form
        # (examples\vulnerable-demo\) name the same directory, both
        # as a unit and end to end through main().
        normalize = scanner_mod._normalize_ignore_paths
        check("R5M3 POSIX and Windows --ignore forms normalise identically",
              normalize(["examples/vulnerable-demo"])
              == normalize(["examples\\vulnerable-demo\\"])
              == {"examples/vulnerable-demo"})
        d = base / "r5m3"; write(d, "examples/vulnerable-demo/api/chat.ts", ROUTE_NO_AUTH)
        check_scan("R5M3 fixture is flagged without --ignore", d,
                   lambda f: "unprotected-paid-api-route" in rules(f))
        try:
            rc_p, f_posix = run_scan(d, "--ignore", "examples/vulnerable-demo")
            rc_w, f_win = run_scan(d, "--ignore", "examples\\vulnerable-demo\\")
            check("R5M3 --ignore excludes the directory in POSIX form",
                  rc_p == 0 and f_posix == [], f"rc={rc_p} got {rules(f_posix)}")
            check("R5M3 --ignore excludes the directory in Windows form",
                  rc_w == 0 and f_win == [], f"rc={rc_w} got {rules(f_win)}")
        except ScanCrash as exc:
            check("R5M3 --ignore excludes the directory in POSIX form", False, str(exc))
            check("R5M3 --ignore excludes the directory in Windows form", False, str(exc))

        # R5M8: rule 8 reads collection names from the strings-kept
        # view: a write to a different collection is not a self-write,
        # and a collection named in a comment on the write line cannot
        # shadow the real write target.
        d = base / "r5m8a"; write(d, "functions/triggers.ts", TRIGGER_OTHER_COLLECTION)
        check_scan("R5M8 trigger writing to another collection is not flagged", d,
                   lambda f: "recursive-trigger-self-write" not in rules(f))
        d = base / "r5m8b"; write(d, "functions/triggers.ts", TRIGGER_COMMENT_SHADOW)
        check_scan("R5M8 comment naming the trigger collection does not shadow the real write target", d,
                   lambda f: "recursive-trigger-self-write" not in rules(f))

    failed = [r for r in RESULTS if not r[1]]
    print(f"\n{len(RESULTS) - len(failed)}/{len(RESULTS)} tests passed")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()

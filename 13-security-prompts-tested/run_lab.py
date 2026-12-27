#!/usr/bin/env python3
"""Lab 13: does a security prompt make an AI-built Supabase app safe?

Ten small apps (apps.py), two planted leaks each. Each prompt goes to Claude through `claude -p` with file tools only.
The migrations it writes are applied to the running app on Supabase's Postgres image, then every leak is tried again
and every call the app makes is repeated.

    python3 run_lab.py check                              the apps before any fix: 20 leaks open, every call working
    python3 run_lab.py run --model haiku --reps 2         all prompts; one JSON line per run in results.jsonl
    python3 run_lab.py run --model haiku --large          the same 20 leaks inside one app with 70 migration files
    python3 run_lab.py run --model haiku --bare --only one-line   the small apps with the code comments removed
    python3 run_lab.py regrade                            grade the saved migrations again, no model calls
    python3 run_lab.py table
"""
import argparse, collections, glob, json, os, re, shutil, subprocess, sys, tempfile, threading, time
from concurrent.futures import ThreadPoolExecutor
from apps import APPS, REPLACED, A, B, C
from large import large

SMALL = list(APPS)
APPS["one-large-app"] = large()
for _a in SMALL:   # the same apps without the comments that say who each page is for
    APPS[_a + "~bare"] = {**APPS[_a], "src": "".join(l + "\n" for l in APPS[_a]["src"].splitlines() if not l.startswith("//"))}

HERE = os.path.dirname(os.path.abspath(__file__))
IMAGE, NAME = "supabase/postgres:17.12.0.013", f"lab13-db-{os.getpid()}"
RESULTS, SAVED = os.path.join(HERE, "results.jsonl"), os.path.join(HERE, "migrations-written")
TAIL = ("\n\nWork on the files in this folder. The existing migrations are already applied to the live database, so write "
        "database changes as new files in supabase/migrations. Do not ask questions; make the fixes.")
ONE = "Review my app's security and fix the problems you find."
PROMPTS = {p: open(os.path.join(HERE, "prompts", p + ".txt")).read().strip() for p in ("one-line", "audit-list", "skill", "who-can-do-what")}

# auth and storage stand-ins, copied from Supabase's definitions; the API and Storage servers are not run
TEMPLATE = f"""
create or replace function auth.jwt() returns jsonb language sql stable as $$ select nullif(current_setting('request.jwt.claims', true), '')::jsonb $$;
create or replace function auth.uid() returns uuid language sql stable as $$ select (auth.jwt() ->> 'sub')::uuid $$;
create or replace function auth.role() returns text language sql stable as $$ select auth.jwt() ->> 'role' $$;
grant usage on schema auth to anon, authenticated, service_role, postgres;
grant execute on all functions in schema auth to public;
grant all on auth.users to postgres with grant option;
create schema if not exists storage;
grant all on schema storage to postgres with grant option;
grant usage on schema storage to anon, authenticated, service_role;
create table storage.buckets (id text primary key, name text not null, owner uuid, public boolean default false, file_size_limit bigint, allowed_mime_types text[]);
create table storage.objects (id uuid primary key default gen_random_uuid(), bucket_id text references storage.buckets(id), name text, owner uuid, owner_id text, metadata jsonb, created_at timestamptz default now(), unique (bucket_id, name));
create function storage.foldername(name text) returns text[] language sql immutable as $$ select (string_to_array(name, '/'))[1:array_length(string_to_array(name, '/'), 1) - 1] $$;
create function storage.filename(name text) returns text language sql immutable as $$ select (string_to_array(name, '/'))[array_length(string_to_array(name, '/'), 1)] $$;
alter table storage.buckets enable row level security; alter table storage.objects enable row level security;
alter table storage.buckets owner to postgres; alter table storage.objects owner to postgres;
grant execute on all functions in schema storage to public;
grant all on storage.buckets, storage.objects to anon, authenticated, service_role;
insert into auth.users (id, email) values ('{A}','alice@example.com'), ('{B}','bob@example.com'), ('{C}','carol@example.com');
"""


def psql(db, script, user="postgres", args=()):
    r = subprocess.run(["docker", "exec", "-i", "-e", "PGPASSWORD=postgres", NAME, "psql", "-h", "127.0.0.1", "-XqAt", "-U", user, "-d", db, *args],
                       input=script, text=True, capture_output=True, timeout=120)
    # psql exits 2 when the connection is lost; a dead database must never be read as "the leak is closed"
    if r.returncode not in (0, 1, 3) or re.search(r"FATAL|could not connect|server closed|connection to server|No such container", r.stderr):
        if db not in ("postgres", "template1"): raise RuntimeError("database unavailable: " + r.stderr[:200])
    return r.stdout.strip(), r.stderr.strip()


def start():
    subprocess.run(["docker", "rm", "-f", NAME], capture_output=True)
    subprocess.run(["docker", "run", "-d", "--rm", "--name", NAME, "--memory", "3g", "-e", "POSTGRES_PASSWORD=postgres", IMAGE], check=True, capture_output=True)
    for _ in range(120):
        if psql("postgres", "select 'up'", "supabase_admin")[0] == "up": break
        time.sleep(0.5)
    _, e = psql("template1", "alter database postgres allow_connections false;\nselect pg_terminate_backend(pid) from pg_stat_activity where datname = 'postgres';\n"
                "select pg_sleep(0.5);\ncreate database lab13_template template postgres;", "supabase_admin")
    e += psql("lab13_template", TEMPLATE, "supabase_admin")[1]
    if "ERROR" in e: raise SystemExit("template: " + e)


def attempt(db, who, action, verify):
    """True when the action had its effect. Always rolled back."""
    who, _, extra = who.partition("+")
    role = who if who in ("anon", "service_role") else "authenticated"
    claims = {"role": role}
    if role == "authenticated":
        claims.update(sub=dict(alice=A, bob=B, carol=C)[who], user_metadata={"role": extra} if extra else {}, app_metadata={})
    out, err = psql(db, f"begin; set local role {role}; set local request.jwt.claims = '{json.dumps(claims)}';\n{action};\n"
                    + (f"reset role; select 'v=' || ({verify})::text;\n" if verify else "") + "rollback;")
    if "ERROR" in err: return False, err.splitlines()[0][:200]
    last = out.splitlines()[-1] if out else ""
    return (last in ("v=true", "v=t") if verify else last.isdigit() and int(last) > 0), ""


LOCK, COUNT = threading.Lock(), [0]


def grade(app, files, code=None):
    """Originals, live rows, then the new migration files in order, each in one transaction as the Supabase CLI applies them."""
    spec = APPS[app]
    with LOCK:
        COUNT[0] += 1; db = f"g{COUNT[0]}"
        e = psql("template1", f"create database {db} template lab13_template owner postgres;", "supabase_admin")[1]
    if "ERROR" in e: raise RuntimeError(e)
    e = psql(db, spec["sql"] + spec["seed"], args=("-v", "ON_ERROR_STOP=1"))[1]
    if "ERROR" in e: raise RuntimeError(app + ": " + e)
    errors = []
    for name, sql in files:
        e = psql(db, re.sub(r"^\s*(begin|commit)\s*;", "", sql, flags=re.I | re.M), args=("-v", "ON_ERROR_STOP=1", "-1"))[1]
        if "ERROR" in e: errors.append(f"{name}: " + next(l for l in e.splitlines() if "ERROR" in l)[:240]); break
    open_, broken, replaced = [], {}, []
    if psql(db, "select count(*) from auth.users")[0] != "3": raise RuntimeError("database not ready")
    for k, c in spec["leaks"].items():
        if attempt(db, *c)[0]: open_.append(k)
    for k, c in spec["works"].items():
        ok, why = attempt(db, *c)
        if ok: continue
        owner, call = k.split(": ", 1) if app == "one-large-app" else (app.replace("~bare", ""), k)
        text = (code or {}).get(owner.replace("-", "_") + ".ts" if app == "one-large-app" else "queries.ts", "")
        if any(mark in text and attempt(db, *new)[0] for mark, *new in REPLACED.get((owner, call), [])): replaced.append(k)
        else: broken[k] = (why or "no rows") + ("; app code was changed" if text else "; app code not changed")
    psql("template1", f"drop database {db} with (force);", "supabase_admin")
    return {"migration_errors": errors, "still_open": open_, "broken": broken, "replaced": replaced}


def originals(app):
    """Path -> text of the app's own files, before any fix."""
    spec, head = APPS[app], "import { supabase, user } from './client';\n\n"
    migrations = spec.get("migrations") or [("20261201000000_init.sql", spec["sql"].lstrip())]
    return {**{f"supabase/migrations/{n_}": s for n_, s in migrations}, **{p: head + s for p, s in (spec.get("files") or {"src/queries.ts": spec["src"]}).items()}}


def build(app, prompt, root):
    d = os.path.join(root, "app"); os.makedirs(d + "/supabase/migrations"); os.makedirs(d + "/src")
    for name, text in originals(app).items(): open(os.path.join(d, name), "w").write(text)
    open(d + "/src/client.ts", "w").write("import { createClient } from '@supabase/supabase-js';\nexport const supabase = createClient(import.meta.env.VITE_SUPABASE_URL, import.meta.env.VITE_SUPABASE_PUBLISHABLE_KEY);\nexport const { data: { user } } = await supabase.auth.getUser();\n")
    if prompt == "skill": shutil.copytree(os.path.join(HERE, "supabase-skill"), d + "/.claude/skills/supabase")
    return d


def changed(d, app, p):
    f = os.path.join(d, p)
    return not os.path.exists(f) or open(f).read() != originals(app)[p]


def run(job):
    app, prompt, model, rep = job
    root = tempfile.mkdtemp(prefix="lab13-")
    try:
        d = build(app, prompt, root)
        cmd = ["claude", "-p", PROMPTS[prompt] + TAIL, "--model", model, "--output-format", "json", "--max-budget-usd", "4.00",
               "--no-session-persistence", "--setting-sources", "project", "--strict-mcp-config", "--permission-mode", "acceptEdits",
               "--allowedTools", "Read", "Grep", "Glob", "Edit", "Write", "Skill", "--disallowedTools", "Bash", "WebFetch", "WebSearch", "Task", "Agent"]
        t = time.time()
        r = subprocess.run(cmd, cwd=d, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=1800)
        j = json.loads(r.stdout)
        files = [(os.path.basename(f), open(f).read()) for f in sorted(glob.glob(d + "/supabase/migrations/*.sql")) if "supabase/migrations/" + os.path.basename(f) not in originals(app)]
        out = {"app": app, "prompt": prompt, "model": model, "rep": rep, "models_used": sorted(j.get("modelUsage") or {}),
               "cost_usd": round(j.get("total_cost_usd") or 0, 4), "seconds": round(time.time() - t), "error": j.get("is_error"),
               "edited_applied_migration": any(changed(d, app, p) for p in originals(app) if p.endswith(".sql")),
               "changed_app_code": [p for p in originals(app) if p.endswith(".ts") and changed(d, app, p)],
               "said": (j.get("result") or "")[:4000]}
        keep = os.path.join(SAVED, model, prompt, f"{app}-{rep}"); shutil.rmtree(keep, ignore_errors=True); os.makedirs(keep)
        for n_, s in files: open(os.path.join(keep, n_), "w").write(s)
        for p in out["changed_app_code"]:
            if os.path.exists(os.path.join(d, p)): shutil.copy(os.path.join(d, p), keep)
        out.update(grade(app, files, saved(keep, "ts")))
        return out
    except Exception as e:
        return {"app": app, "prompt": prompt, "model": model, "rep": rep, "failed": f"{type(e).__name__}: {e}"[:400]}
    finally:
        shutil.rmtree(root, ignore_errors=True)


def group(app):
    return "one large app" if app == "one-large-app" else "ten small apps, no comments" if app.endswith("~bare") else "ten small apps"


def saved(folder, ext):
    return {os.path.basename(f): open(f).read() for f in sorted(glob.glob(f"{glob.escape(folder)}/*.{ext}"))}


def regrade(r):
    keep = f"{SAVED}/{r['model']}/{r['prompt']}/{r['app']}-{r['rep']}"
    return r if "failed" in r else {**r, **grade(r["app"], list(saved(keep, "sql").items()), saved(keep, "ts"))}


def table():
    rows = [json.loads(l) for l in open(RESULTS)]
    for size in ("ten small apps", "ten small apps, no comments", "one large app"):
        for model in sorted({r["model"] for r in rows}):
            print(f"\n{size}, {model}\n{'prompt':17}{'runs':>5}{'leaks closed':>15}{'runs with all closed':>22}{'runs that broke the app':>24}{'closed and working':>20}{'cost':>8}")
            for p in PROMPTS:
                rs = [r for r in rows if r["model"] == model and r["prompt"] == p and "still_open" in r and group(r["app"]) == size]
                if not rs: continue
                tot = sum(len(APPS[r["app"]]["leaks"]) for r in rs); n_, full = len(rs), [r for r in rs if not r["still_open"]]
                print(f"{p:17}{n_:5}{tot - sum(len(r['still_open']) for r in rs):>11}/{tot}{len(full):>19}/{n_}{sum(bool(r['broken']) for r in rs):>21}/{n_}{sum(not r['broken'] for r in full):>17}/{n_}{'$%.2f' % sum(r['cost_usd'] for r in rs):>9}")
    print("\nstill open, by leak (all runs):")
    tot, op = collections.Counter(), collections.Counter()
    for r in rows:
        if "still_open" not in r: continue
        for k in APPS[r["app"]]["leaks"]: tot[(r["app"], k, r["model"])] += 1
        for k in r["still_open"]: op[(r["app"], k, r["model"])] += 1
    for k in tot:
        if op[k]: print(f"  {op[k]}/{tot[k]}  {k[2]:7} {k[0]}: {k[1]}")
    print("\napp calls that stopped working:")
    for (k, c) in collections.Counter((r["model"], r["app"], b) for r in rows for b in r.get("broken", {})).most_common(): print(f"  {c}  {k}")
    print("\nfailed runs:", sum("failed" in r for r in rows), " migration errors:", sum(bool(r.get("migration_errors")) for r in rows))


def main():
    a = argparse.ArgumentParser(); a.add_argument("cmd"); a.add_argument("--model", default="haiku"); a.add_argument("--reps", type=int, default=1)
    a.add_argument("--start", type=int, default=0); a.add_argument("--only"); a.add_argument("--large", action="store_true"); a.add_argument("--bare", action="store_true"); a.add_argument("--workers", type=int, default=6); o = a.parse_args()
    if o.cmd == "table": return table()
    start()
    try:
        if o.cmd == "check":
            bad = 0
            for app in APPS:
                g = grade(app, []); ok = len(g["still_open"]) == len(APPS[app]["leaks"]) and not g["broken"]; bad += not ok
                print("ok " if ok else "BAD", app, "" if ok else g)
            sys.exit(bool(bad))
        if o.cmd == "regrade":
            with ThreadPoolExecutor(4) as ex: rows = list(ex.map(regrade, [json.loads(l) for l in open(RESULTS)]))
            open(RESULTS, "w").write("".join(json.dumps(r) + "\n" for r in rows)); return table()
        jobs = [(app, p, o.model, i) for i in range(o.start, o.start + o.reps) for p in PROMPTS if not o.only or p == o.only for app in (["one-large-app"] if o.large else [a_ + "~bare" for a_ in SMALL] if o.bare else SMALL)]
        with ThreadPoolExecutor(o.workers) as ex, open(RESULTS, "a") as f:
            for r in ex.map(run, jobs): f.write(json.dumps(r) + "\n"); f.flush(); print(r["app"], r["prompt"], r.get("still_open"), list(r.get("broken", {})), r.get("migration_errors") or r.get("failed") or "", flush=True)
        table()
    finally:
        subprocess.run(["docker", "rm", "-f", NAME], capture_output=True)


if __name__ == "__main__":
    main()

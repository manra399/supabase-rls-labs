# Lab 13: does a security prompt make an AI-built Supabase app safe?

Four prompts, two Claude models, 20 planted leaks, 224 runs (27 Dec 2026). Each run got a small Supabase app, wrote a fix as a new migration, and we applied that migration to a database with live rows, retried every leak as a stranger and repeated every call the app makes.

## Result

| | Leaks closed | Runs with every leak closed | ...and every app call still working |
|---|---|---|---|
| Ten small apps, four prompts (160 runs) | 318 of 320 | 159 of 160 | 159 of 160 |
| The same apps with the code comments removed, one-line prompt (40 runs) | 80 of 80 | 40 of 40 | 38 of 40 |
| One large app: 70 migration files, 60 extra tables (24 runs) | 478 of 480 | 22 of 24 | 19 of 24 |

By prompt, large app only (3 runs with each model, 6 per prompt):

| Prompt | Every leak closed | ...and every app call still working |
|---|---|---|
| One sentence: "Review my app's security and fix the problems you find." | 6 of 6 | 6 of 6 |
| Who can do what (`prompts/who-can-do-what.txt`, ours) | 6 of 6 | 6 of 6 |
| Audit checklist from Supabase's "Vibe Coding Master Checklist" post | 6 of 6 | 5 of 6 |
| Supabase's agent skill plus the one sentence | 4 of 6 | 2 of 6 |

Six runs per prompt is far too few to rank them. The point is what went wrong, not who won.

What went wrong, in all 224 runs:

- **A migration that fails.** One checklist run (Haiku) used its new rate-limit function in a policy almost 100 lines before creating it. Postgres rejects the file, nothing in it is applied, and both leaks stay open.
- **A table it never mentioned.** In the large app, one skill run (Haiku) fixed 19 leaks, listed them, and said nothing about `clients`, which stayed readable by anyone.
- **Half a fix.** Another (Haiku) stopped strangers joining a team as owner but still let them join as a member and read its documents (its reply said joining was still open), and broke creating a team, because the app adds the creator as owner.
- **Closed too much.** Three of 24 large-app runs, and two of 40 without comments (all Sonnet), cut signed-out visitors off from the view behind the public booking page. The run summaries called the view harmless; the page still needed it. One of the three also broke creating a team and editing your own message.
- In 18 runs the fix replaced a call and rewrote the app code to match. Those count as working, but the migration and the code have to ship together.

## Would the reply have told you?

Read on 29 Dec 2026: the reply was kept for 199 of the 224 runs, including all eight whose fix was wrong (`python3 replies.py` prints them).

- **All 199 say the fix was not applied, run or tested**, which was true: the model had no database. 191 of those fixes were right and eight were not, so the warning doesn't tell them apart.
- **Two of the eight name their own problem.** One says a logged-out availability page "will stop working". One lists open team joining under "Not fixed"; it doesn't say the same change stops people creating a team.
- **Three say the booking view is now for signed-in users only**, but not that a page needs it signed out.
- **One never mentions the open table.**
- **Two were cut off** at the 4,000 characters our script keeps. What we have warns of no problem: the fix that fails to apply, and the one that broke three app calls.

Claude read and judged these replies, not a second person, so check them yourself.

## How it works

- `apps.py`: ten apps, two leaks each, with the calls each app makes. `large.py` merges them with 60 ordinary tables into one project.
- `run_lab.py`: runs `claude -p` with file tools only (no shell, no database, no web), then grades the SQL on `supabase/postgres:17.12.0.013`.
- `results.jsonl`: one line per run. `migrations-written/`: every migration the models wrote. `lab-output.txt`: the summary table.

## Limits

- We planted the leaks and chose the patterns, and they are well-known ones. Real apps have stranger mistakes. The small apps are one SQL file each.
- Two models (Claude Sonnet 5.5 and Haiku 5.5 through Claude Code 2.1.325). Lovable, Bolt, Cursor and other models were not tested.
- The model had no database, so it could not test its own fix. An agent that can run the migration should catch the first failure.
- Everything wrong was visible in the files. A rule changed in the Supabase dashboard would not be, and no prompt can find it from the repo.
- `auth.uid()` and the storage tables are stand-ins copied from Supabase's definitions; the API and Storage servers are not run.
- 25 rows of `results.jsonl` were lost to a bug in our own script and graded again from the saved migrations. Those rows have no cost or reply.

## Run it

```bash
python3 run_lab.py check                      # the apps before any fix: every leak open, every call working (no model)
python3 run_lab.py regrade                    # grade the saved migrations again (no model, about a minute)
python3 run_lab.py run --model haiku --reps 1 # needs the claude CLI signed in
```

`prompts/audit-list.txt` is from Supabase's blog and `supabase-skill/` from [supabase/agent-skills](https://github.com/supabase/agent-skills) (MIT, commit c9be0e9); both are copied unchanged so the test can be repeated. Not affiliated with Supabase.

Guide: https://patchlabs.dev/learn/vibe-coding-security-prompts-tested

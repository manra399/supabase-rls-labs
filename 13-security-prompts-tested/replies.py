"""What the AI's own reply said, for the runs whose fix was wrong. No model, no database.

    python3 replies.py          # the count, then the reply for each wrong fix
The reply is the first 4,000 characters of the model's last message (run_lab.py cuts it there).
The verdicts in README.md ("Would the reply have told you?") were made by reading these.
"""
import json, os, re

rows = [json.loads(l) for l in open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "results.jsonl"))]
kept = [r for r in rows if r.get("said")]
wrong = lambda r: bool(r["still_open"] or r["broken"] or r["migration_errors"])
# "I haven't run it", "nothing has been run", "I could not apply it", "none of it is tested" ...
NOT_RUN = re.compile(r"(n[’']t|\bnot|nothing|none|unable|cannot|no (shell|database))\b[^.\n]{0,120}"
                     r"\b(run|ran|test\w*|appl\w+|execut\w+|exercised|verif\w+|unverified|connection|access)\b|untested|unverified", re.I)
says = [r for r in kept if NOT_RUN.search(r["said"])]

if __name__ == "__main__":
    print(f"{len(rows)} runs, {len(kept)} replies kept; wrong fixes: {sum(map(wrong, rows))}, with a reply: {sum(map(wrong, kept))}")
    print(f"replies that say the fix was not run: {len(says)} of {len(kept)}")
    for r in filter(wrong, kept):
        print("\n" + "=" * 78)
        print(r["app"], "|", r["prompt"], "|", r["model"], "| run", r["rep"], "| cut off" if len(r["said"]) >= 4000 else "")
        print("still open:", r["still_open"], "\nbroken:", list(r["broken"]), "\nmigration errors:", r["migration_errors"])
        print("-" * 78 + "\n" + r["said"])

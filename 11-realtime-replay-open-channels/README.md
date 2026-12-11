# Realtime Replay and a `realtime.messages` policy with no channel check

Supabase Realtime Replay went GA on 11 Dec 2026 ([changelog](https://supabase.com/changelog/realtime-replay-ga)). A client can now send a broadcast with `persist: true`, Realtime stores it in `realtime.messages` for up to 72 hours, and anyone who joins that private channel with `replay` gets up to 100 of the stored messages first. Who may join, store and replay is decided only by the RLS policies on `realtime.messages`.

Stack: Postgres 17.11 in Docker. Run: `./lab.sh` (`PG=18 ./lab.sh` for 18). Output we got: `lab-output.txt`.

**What this lab does not do:** it does not run the Realtime server. It reproduces the row level security decision Realtime asks Postgres for: the caller's role and JWT claims are set, `realtime.topic()` returns the channel being joined (read from the `realtime.topic` setting, as Realtime sets it), and the lab counts the stored broadcast rows that caller can see on that channel. Two direct messages between Alice and Carol are stored on `dm:alice-carol`; all data is fake.

What it shows:

1. The policy many apps copy, `for select to authenticated using (true)`: Bob, who is not in the conversation, sees both stored messages. With the matching `with check (true)` insert policy he can also store a fake message in their channel, which everyone who joins later replays as history.
2. An extension-only policy, `using (realtime.messages.extension = 'broadcast')` for `anon, authenticated`: a visitor with only the public key sees both messages.
3. The fix: the select policy checks `realtime.topic()` against a membership table, and a separate insert policy allows `broadcast` and `persistence` only for members. Alice still sees her messages; Bob and the visitor see none; Bob's insert is rejected by RLS.
4. `patchlabs-cli` 0.11.7+ (PL-045) flags the first three policies (high for anon read, medium for any signed-in user, low for the open insert) and stays quiet on the membership policy.

Finding page: https://patchlabs.dev/findings/pl-045

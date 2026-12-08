# Lock one column (price, status) under Supabase RLS

Stack: Postgres 17.11 and 18.6, real PostgREST 12.2.12, a minimal Supabase role shim (`shim.sql`, whose `auth.uid()` reads PostgREST 12's `request.jwt.claims`). Run: `./lab.sh` (or `PG=18 ./lab.sh`). Output we got: `lab-output.txt`, `lab-output-pg18.txt` (identical results).

Synthetic orders only. Nothing leaves your machine.

What it shows:

1. An owner-only `update` policy lets a customer set her own order's `price` to 0.01 and `status` to delivered. Another customer changes 0 rows.
2. Column grants (`grant update (item, note)`) block the price change with 42501, and also block a form that resends the unchanged price.
3. A `BEFORE UPDATE` trigger that checks `current_user` and compares old/new values blocks real changes, lets unchanged values through, and lets the server still set price.
4. A `security definer` `cancel_order()` with no ownership check lets another user and a logged-out visitor cancel someone else's order (default EXECUTE to PUBLIC). With `customer_id = (select auth.uid())`, `set search_path = ''` and EXECUTE revoked from public/anon, only the owner can. Errcode P0002 came back as HTTP 500 in our first run; P0001 gives 400.

Full write-up: https://patchlabs.dev/learn/supabase-lock-column-rls

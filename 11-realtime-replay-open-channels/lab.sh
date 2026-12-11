#!/bin/bash
# Realtime Replay (GA 11 Dec 2026): what a realtime.messages policy with no channel check lets other users replay.
# Postgres only. The Realtime server is NOT run here: we reproduce the row level security decision Realtime asks Postgres for,
# with the caller's role and JWT claims set and realtime.topic() returning the channel being joined, as Realtime sets it.
set -u
PG=${PG:-17}; DB=rtlab-db
docker rm -f $DB >/dev/null 2>&1
docker run -d --name $DB -e POSTGRES_PASSWORD=x postgres:$PG >/dev/null
until docker exec $DB pg_isready -U postgres >/dev/null 2>&1; do sleep 1; done; sleep 2
q(){ docker exec -i $DB psql -U postgres -v ON_ERROR_STOP=0 -qAt "$@"; }
q < shim.sql >/dev/null 2>&1
A=11111111-1111-1111-1111-111111111111; B=22222222-2222-2222-2222-222222222222; C=33333333-3333-3333-3333-333333333333
q >/dev/null <<SQL
create schema if not exists realtime;
grant usage on schema realtime to anon, authenticated;
-- the columns Realtime's messages table has that policies use (topic, extension, payload, event, private)
create table realtime.messages (id uuid default gen_random_uuid(), topic text not null, extension text not null,
  payload jsonb, event text, private boolean default true, inserted_at timestamptz default now());
alter table realtime.messages enable row level security;
grant select, insert on realtime.messages to anon, authenticated;
create function realtime.topic() returns text language sql stable as \$\$ select nullif(current_setting('realtime.topic', true), '')::text \$\$;
grant execute on function realtime.topic() to anon, authenticated;
create table public.dm_members (topic text, user_id uuid);
grant select on public.dm_members to authenticated;
insert into public.dm_members values ('dm:alice-carol','$A'),('dm:alice-carol','$C');
-- what persist: true stores: two direct messages between Alice and Carol, kept 72 h
insert into realtime.messages (topic, extension, event, payload) values
 ('dm:alice-carol','broadcast','message','{"from":"alice","text":"my new address is 4 Elm Road"}'),
 ('dm:alice-carol','broadcast','message','{"from":"carol","text":"door code 4471"}');
SQL
# join(role, user, topic): rows the user's policies let Realtime replay on that private channel
join(){ q -c "begin; set local role $1; select set_config('request.jwt.claims', '{\"sub\":\"$2\",\"role\":\"$1\"}', true);
  select set_config('realtime.topic', '$3', true);
  select count(*)||' stored messages visible: '||coalesce(string_agg(payload->>'text', ' | '),'') from realtime.messages
   where topic = realtime.topic() and extension = 'broadcast'; rollback;" | tail -1; }
send(){ q -c "begin; set local role $1; select set_config('request.jwt.claims', '{\"sub\":\"$2\",\"role\":\"$1\"}', true);
  select set_config('realtime.topic', '$3', true);
  insert into realtime.messages (topic, extension, event, payload) values ('$3','persistence','message','{\"from\":\"bob\",\"text\":\"fake: send the code to bob\"}'); select 'accepted: stored in the channel, replayed to everyone who joins'; rollback;" 2>&1 | grep -o 'ERROR.*\|accepted.*' | head -1; }
echo "$(q -c 'select version()' | cut -c1-16) · realtime.messages emulated, Realtime server not run"
echo; echo "== 1. The docs-style policy: any signed-in user can receive broadcasts, using (true)"
q -c "create policy \"Authenticated users can receive broadcasts\" on realtime.messages for select to authenticated using (true);
      create policy \"Authenticated users can send and store\" on realtime.messages for insert to authenticated with check (true);"
echo "   Alice joins dm:alice-carol:      $(join authenticated $A dm:alice-carol)"
echo "   Bob (not a member) joins it:     $(join authenticated $B dm:alice-carol)"
echo -n "   Bob stores a message in it:      "; send authenticated $B dm:alice-carol
echo; echo "== 2. Extension-only policy for anon and authenticated: extension = 'broadcast'"
q -c "drop policy \"Authenticated users can receive broadcasts\" on realtime.messages; drop policy \"Authenticated users can send and store\" on realtime.messages;
      create policy \"listen\" on realtime.messages for select to anon, authenticated using (realtime.messages.extension = 'broadcast');"
echo "   A visitor with the public key:   $(join anon '' dm:alice-carol)"
echo; echo "== 3. Fix: check the channel against a membership table; separate persistence insert policy"
q -c "drop policy listen on realtime.messages;
      create policy \"members receive\" on realtime.messages for select to authenticated using (exists (select 1 from public.dm_members m
        where m.topic = (select realtime.topic()) and m.user_id = (select auth.uid())));
      create policy \"members send and store\" on realtime.messages for insert to authenticated with check (
        realtime.messages.extension in ('broadcast','persistence') and exists (select 1 from public.dm_members m
        where m.topic = (select realtime.topic()) and m.user_id = (select auth.uid())));"
echo "   Alice joins dm:alice-carol:      $(join authenticated $A dm:alice-carol)"
echo "   Bob joins it:                    $(join authenticated $B dm:alice-carol)"
echo "   A visitor with the public key:   $(join anon '' dm:alice-carol)"
echo -n "   Bob stores a message in it:      "; send authenticated $B dm:alice-carol
docker rm -f $DB >/dev/null
echo; echo "== 4. patchlabs-cli (0.11.7+) on the same policies, read as SQL text"
T=$(mktemp -d); mkdir -p $T/supabase/migrations
cat > $T/supabase/migrations/1_open.sql <<'SQL'
create policy "Authenticated users can receive broadcasts" on realtime.messages for select to authenticated using (true);
create policy "Authenticated users can send and store" on realtime.messages for insert to authenticated with check (true);
create policy "listen" on realtime.messages for select to anon, authenticated using (realtime.messages.extension = 'broadcast');
create policy "members receive" on realtime.messages for select to authenticated using (exists (select 1 from public.dm_members m
  where m.topic = (select realtime.topic()) and m.user_id = (select auth.uid())));
SQL
scan(){ if command -v uvx >/dev/null; then uvx -q --from git+https://github.com/manra399/patchlabs-cli patchlabs scan --offline "$1"; else python3 -m patchlabs_cli scan --offline "$1"; fi; }  # or PYTHONPATH=<patchlabs-cli checkout>
scan $T 2>/dev/null | grep -E "PL-045" | grep -v https | sed 's/^/   /'
rm -rf $T

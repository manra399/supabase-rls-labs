#!/bin/bash
# Supabase after 30 Oct 2026: new tables get no grants. What the quick fixes do, on Postgres + real PostgREST.
set -u
PG=${PG:-17}; NET=grantlab-net; DB=grantlab-db; API=grantlab-api; SECRET=lab-secret-at-least-32-characters-long-xx
docker rm -f $DB $API >/dev/null 2>&1; docker network rm $NET >/dev/null 2>&1; docker network create $NET >/dev/null
docker run -d --name $DB --network $NET -e POSTGRES_PASSWORD=x postgres:$PG >/dev/null
until docker exec $DB pg_isready -U postgres >/dev/null 2>&1; do sleep 1; done; sleep 2
q(){ docker exec -i $DB psql -U postgres -v ON_ERROR_STOP=0 -qAt "$@"; }
q < shim.sql >/dev/null 2>&1
q -c "alter role authenticator password 'auth';" >/dev/null
# Before 30 Oct: existing tables made under the old defaults
q >/dev/null <<'SQL'
create table public.profiles(id uuid primary key, email text, full_name text);
alter table public.profiles enable row level security;
create policy "own profile" on public.profiles for select to authenticated using (auth.uid() = id);
insert into public.profiles values ('11111111-1111-1111-1111-111111111111','alice@example.com','Alice'),('22222222-2222-2222-2222-222222222222','bob@example.com','Bob');
create table public.admin_notes(id serial primary key, note text);
insert into public.admin_notes(note) values ('refund for bob@example.com, card ending 4242');
revoke all on public.admin_notes from anon, authenticated;  -- deliberately locked: server only
-- 30 Oct 2026: Supabase stops the automatic grants for new tables
alter default privileges in schema public revoke all on tables from anon, authenticated;
alter default privileges in schema public revoke all on sequences from anon, authenticated;
-- After 30 Oct: the AI builder adds a contact form table with plain SQL (RLS not turned on)
create table public.leads(id bigint generated always as identity primary key, name text, email text, message text, created_at timestamptz default now());
insert into public.leads(name,email,message) values ('Carol','carol@example.com','call me on 07700 900123');
SQL
docker run -d --name $API --network $NET -e PGRST_DB_URI="postgres://authenticator:auth@$DB:5432/postgres" -e PGRST_DB_SCHEMAS=public -e PGRST_DB_ANON_ROLE=anon -p 127.0.0.1:38411:3000 -e PGRST_JWT_SECRET=$SECRET postgrest/postgrest:v12.2.12 >/dev/null
sleep 3
ANON=$(python3 jwt.py $SECRET anon); STRANGER=$(python3 jwt.py $SECRET authenticated 99999999-9999-9999-9999-999999999999)
api(){ # method path token [body]  -> runs curl inside the db container's network via a throwaway curl container
  curl -s -o - -w ' [HTTP %{http_code}]' -X $1 "http://127.0.0.1:38411$2" -H "Authorization: Bearer $3" -H 'Content-Type: application/json' -H 'Prefer: return=minimal' ${4:+-d "$4"}; echo; }
reload(){ q -c "notify pgrst, 'reload schema';" >/dev/null; sleep 1; }
echo "PostgREST $(docker exec $API postgrest --version 2>/dev/null | head -1) / $(q -c 'select version()' | cut -c1-16)"
echo; echo "== 1. Broken: the form posts to the new table (logged out)"
echo -n "   anon POST /leads: "; api POST /leads $ANON '{"name":"Dan","email":"dan@example.com","message":"hi"}'
echo -n "   anon GET  /leads: "; api GET '/leads?select=email' $ANON
echo -n "   old table still works, anon GET /profiles (RLS, owner-only): "; api GET '/profiles?select=email' $ANON
echo; echo "-- self-check before any fix:"; q -F' | ' < check.sql
snap(){ q -c "drop database if exists s; " >/dev/null; }
echo; echo "== 2. Quick fix A: do what the error hint says (grant to anon) on a table with RLS off"
q -c "begin; grant select, insert on public.leads to anon;" -c "commit;" >/dev/null; reload
echo -n "   anon POST /leads: "; api POST /leads $ANON '{"name":"Dan","email":"dan@example.com","message":"hi"}'
echo -n "   anon GET  /leads: "; api GET '/leads?select=name,email,message' $ANON
echo -n "   anon DELETE /leads (no delete grant): "; api DELETE '/leads?id=gt.0' $ANON
q -c "revoke all on public.leads from anon; delete from public.leads where name='Dan';" >/dev/null
echo; echo "== 3. Quick fix B: 'grant all on all tables in schema public to anon, authenticated'"
q -c "grant all on all tables in schema public to anon, authenticated; grant all on all sequences in schema public to anon, authenticated;" >/dev/null; reload
echo -n "   anon GET /leads: "; api GET '/leads?select=email' $ANON
echo -n "   anon GET /admin_notes (table nobody asked about): "; api GET '/admin_notes?select=note' $ANON
echo -n "   anon DELETE /leads: "; api DELETE '/leads?id=gt.0' $ANON
echo -n "   rows left in leads: "; q -c "select count(*) from public.leads"
echo -n "   anon GET /profiles (RLS still on, no anon policy): "; api GET '/profiles?select=email' $ANON
echo "-- self-check after fix B:"; q -F' | ' < check.sql
q -c "revoke all on all tables in schema public from anon, authenticated; grant select on public.profiles to anon, authenticated; insert into public.leads(name,email,message) values ('Carol','carol@example.com','call me on 07700 900123');" >/dev/null
echo; echo "== 4. Quick fix C: put the old default back ('alter default privileges ... grant all on tables to anon, authenticated')"
q -c "alter default privileges in schema public grant all on tables to anon, authenticated;" >/dev/null
q -c "create table public.invoices(id serial primary key, customer_email text, amount numeric); insert into public.invoices(customer_email,amount) values ('erin@example.com', 1200);" >/dev/null; reload
echo -n "   a table made a week later, anon GET /invoices: "; api GET '/invoices?select=customer_email,amount' $ANON
echo "-- self-check after fix C:"; q -F' | ' < check.sql
q -c "alter default privileges in schema public revoke all on tables from anon, authenticated; drop table public.invoices;" >/dev/null
echo; echo "== 5. Right fix: grant only what the form needs, RLS on, insert-only policy"
q -v ON_ERROR_STOP=1 >/dev/null < fix.sql && echo "   fix.sql applied"; reload
echo -n "   anon POST /leads (form works): "; api POST /leads $ANON '{"name":"Dan","email":"dan@example.com","message":"hi"}'
echo -n "   anon GET  /leads: "; api GET '/leads?select=email' $ANON
echo -n "   signed-in stranger GET /leads: "; api GET '/leads?select=email' $STRANGER
echo -n "   anon POST with return=representation (insert().select() in supabase-js): "
curl -s -w ' [HTTP %{http_code}]' -X POST "http://127.0.0.1:38411/leads" -H "Authorization: Bearer $ANON" -H 'Content-Type: application/json' -H 'Prefer: return=representation' -d '{"name":"Eve","email":"eve@example.com","message":"x"}'; echo
echo -n "   rows in leads (server view): "; q -c "select count(*) from public.leads"
echo "-- self-check after the right fix:"; q -F' | ' < check.sql
docker rm -f $DB $API >/dev/null; docker network rm $NET >/dev/null

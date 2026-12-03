#!/bin/bash
# Seed a Lovable-style Supabase database with the patterns we see most, run audit.sql, confirm each flag is real, fix, re-run.
set -u
cd "$(dirname "$0")"
IMG=${1:-postgres:17}; C=ddlab-pg
docker rm -f $C >/dev/null 2>&1
docker run -d --name $C -e POSTGRES_PASSWORD=x $IMG >/dev/null
until docker exec $C pg_isready -U postgres >/dev/null 2>&1; do sleep 1; done; sleep 2
q(){ docker exec -i $C psql -U postgres -v ON_ERROR_STOP=0 -qAt "$@"; }
q < shim.sql >/dev/null 2>&1
echo "== image: $IMG ($(q -c 'show server_version'))"
q >/dev/null 2>&1 <<'SQL'
insert into auth.users(id,email) values ('11111111-1111-1111-1111-111111111111','alice@example.com'),('22222222-2222-2222-2222-222222222222','bob@example.com');
-- 1 profiles: RLS off (quick fix for a sign-up error)
create table public.profiles(id uuid primary key, email text, phone text);
insert into public.profiles select id, email, '+4477009000'||row_number() over () from auth.users;
-- 2 orders: RLS on, but a "read for all" policy
create table public.orders(id serial primary key, user_id uuid, total numeric, address text);
alter table public.orders enable row level security;
create policy "Enable read access for all users" on public.orders for select using (true);
insert into public.orders(user_id,total,address) values ('11111111-1111-1111-1111-111111111111',40,'1 High St'),('22222222-2222-2222-2222-222222222222',90,'2 Low Rd');
-- 3 projects: admin policy trusting user_metadata
create table public.projects(id serial primary key, owner uuid, name text);
alter table public.projects enable row level security;
create policy "admins see all" on public.projects for select to authenticated using ((auth.jwt()->'user_metadata'->>'role') = 'admin');
-- 4 a dashboard view without security_invoker over the RLS-on orders table
create table public.payments(id serial primary key, user_id uuid, card_last4 text);
alter table public.payments enable row level security;
create policy "own payments" on public.payments for select to authenticated using (user_id = auth.uid());
insert into public.payments(user_id,card_last4) values ('11111111-1111-1111-1111-111111111111','4242');
create view public.payment_summary as select user_id, card_last4 from public.payments;
-- 5 a SECURITY DEFINER function callable by anon, no search_path
create function public.get_user_email(uid uuid) returns text language sql security definer as $f$ select email from auth.users where id = uid $f$;
-- 6 a public bucket
insert into storage.buckets(id,name,public) values ('avatars','avatars',true),('invoices','invoices',true);
-- 7 a properly locked table (must NOT be flagged)
create table public.notes(id serial primary key, owner uuid default auth.uid(), body text);
alter table public.notes enable row level security;
create policy "own notes" on public.notes for all to authenticated using (owner = (select auth.uid())) with check (owner = (select auth.uid()));
SQL
echo "== audit, inherited app"; q -F ' | ' < audit.sql
echo "== are the flags real? (as a logged-out visitor)"
q -c "set role anon; select 'profiles rows read: '||count(*) from public.profiles;"
q -c "set role anon; select 'orders rows read: '||count(*) from public.orders;"
q -c "set role anon; select 'payment_summary rows read: '||count(*) from public.payment_summary;"
q -c "set role anon; select 'get_user_email(bob): '||public.get_user_email('22222222-2222-2222-2222-222222222222');"
q -c "set role anon; select 'notes rows read: '||count(*) from public.notes;"
echo "== as a signed-in stranger who set user_metadata.role=admin on their own account"
q -c "set role authenticated; set request.jwt.claim.sub='99999999-9999-9999-9999-999999999999'; insert into public.projects(owner,name) values ('11111111-1111-1111-1111-111111111111','alice secret');" 2>&1 | tail -1
docker exec -i $C psql -U postgres -qAt -c "insert into public.projects(owner,name) values ('11111111-1111-1111-1111-111111111111','alice secret');" >/dev/null
q -c "create or replace function auth.jwt() returns jsonb language sql stable as \$f\$ select jsonb_build_object('sub', auth.uid(), 'user_metadata', coalesce(nullif(current_setting('request.jwt.claim.user_metadata', true),''),'{}')::jsonb) \$f\$;" >/dev/null
q -c "set role authenticated; set request.jwt.claim.sub='99999999-9999-9999-9999-999999999999'; set request.jwt.claim.user_metadata='{\"role\":\"admin\"}'; select 'projects rows read: '||count(*) from public.projects;"
echo "== fix"
q >/dev/null <<'SQL'
alter table public.profiles enable row level security;
create policy "own profile" on public.profiles for select to authenticated using (id = (select auth.uid()));
drop policy "Enable read access for all users" on public.orders;
create policy "own orders" on public.orders for select to authenticated using (user_id = (select auth.uid()));
drop policy "admins see all" on public.projects;
create policy "admins see all" on public.projects for select to authenticated using ((auth.jwt()->'app_metadata'->>'role') = 'admin');
alter view public.payment_summary set (security_invoker = true);
revoke execute on function public.get_user_email(uuid) from public, anon, authenticated;
alter function public.get_user_email(uuid) set search_path = '';
update storage.buckets set public = false;
SQL
echo "== audit after fix"; out=$(q -F ' | ' < audit.sql); [ -z "$out" ] && echo "(no rows)" || echo "$out"
q -c "set role anon; select 'anon reads after fix: profiles='||(select count(*) from public.profiles)||' orders='||(select count(*) from public.orders)||' payment_summary='||(select count(*) from public.payment_summary);"
docker rm -f $C >/dev/null

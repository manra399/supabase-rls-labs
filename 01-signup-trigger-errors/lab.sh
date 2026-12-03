#!/bin/bash
# Reproduce Lovable/Supabase sign-up errors and test three fixes, on Postgres 17 with the Supabase shim.
set -u
C=authlab-pg
docker rm -f $C >/dev/null 2>&1
docker run -d --name $C -e POSTGRES_PASSWORD=x postgres:17 >/dev/null
until docker exec $C pg_isready -U postgres >/dev/null 2>&1; do sleep 1; done; sleep 2
q(){ docker exec -i $C psql -U postgres -v ON_ERROR_STOP=0 -qAt "$@"; }
reset(){ q <<'SQL' >/dev/null 2>&1
drop schema if exists public cascade; create schema public; grant usage on schema public to anon, authenticated, service_role;
grant all on schema public to postgres;
SQL
q < shim.sql >/dev/null 2>&1
# supabase_auth_admin: GoTrue's role; owns auth.users, no rights on public tables
q >/dev/null 2>&1 <<'SQL'
grant usage, create on schema auth to supabase_auth_admin; grant all on auth.users to supabase_auth_admin;
truncate auth.users cascade;
create table public.profiles(id uuid primary key references auth.users(id) on delete cascade, email text, full_name text, phone text);
alter table public.profiles enable row level security;
create policy "own row read" on public.profiles for select to authenticated using (auth.uid() = id);
create policy "own row write" on public.profiles for insert to authenticated with check (auth.uid() = id);
SQL
}
signup(){ # what GoTrue does on sign-up: insert into auth.users as supabase_auth_admin
  q -c "set role supabase_auth_admin; insert into auth.users(id,email,raw_user_meta_data) values ('$1','$2','{\"full_name\":\"$3\",\"phone\":\"$4\"}');" 2>&1 | sed 's/^/    /'; }
reads(){ # anon, stranger, owner row counts
  a=$(q -c "set role anon; select count(*) from public.profiles;" 2>&1 | tail -1)
  s=$(q -c "set role authenticated; set request.jwt.claim.sub='99999999-9999-9999-9999-999999999999'; select count(*) from public.profiles;" 2>&1 | tail -1)
  o=$(q -c "set role authenticated; set request.jwt.claim.sub='11111111-1111-1111-1111-111111111111'; select count(*) from public.profiles;" 2>&1 | tail -1)
  echo "    reads: anon=$a stranger=$s owner(alice)=$o"; }
seed(){ signup 11111111-1111-1111-1111-111111111111 alice@example.com Alice "+447700900001"; signup 22222222-2222-2222-2222-222222222222 bob@example.com Bob "+447700900002"; }
TRIG_INVOKER="create or replace function public.handle_new_user() returns trigger language plpgsql as \$f\$ begin insert into public.profiles(id,email,full_name,phone) values (new.id,new.email,new.raw_user_meta_data->>'full_name',new.raw_user_meta_data->>'phone'); return new; end \$f\$; create trigger on_auth_user_created after insert on auth.users for each row execute function public.handle_new_user();"
TRIG_DEFINER="create or replace function public.handle_new_user() returns trigger language plpgsql security definer set search_path = '' as \$f\$ begin insert into public.profiles(id,email,full_name,phone) values (new.id,new.email,new.raw_user_meta_data->>'full_name',new.raw_user_meta_data->>'phone'); return new; end \$f\$; revoke execute on function public.handle_new_user() from public, anon, authenticated; create trigger on_auth_user_created after insert on auth.users for each row execute function public.handle_new_user();"

echo "== 1. Broken: profile trigger without SECURITY DEFINER"; reset; q -c "$TRIG_INVOKER" >/dev/null; seed; q -c "select 'users='||count(*) from auth.users"
echo "== 1b. Broken even with grants: RLS check auth.uid()=id during sign-up"; reset; q -c "grant usage on schema public to supabase_auth_admin; grant insert on public.profiles to supabase_auth_admin;" >/dev/null; q -c "$TRIG_INVOKER" >/dev/null; seed
echo "== 2. Broken: app inserts its own profile right after signUp, email confirmation on (no session yet = anon)"; reset; q -c "set role supabase_auth_admin; insert into auth.users(id,email) values ('11111111-1111-1111-1111-111111111111','alice@example.com');" >/dev/null
  q -c "set role anon; insert into public.profiles(id,email) values ('11111111-1111-1111-1111-111111111111','alice@example.com');" 2>&1 | sed 's/^/    /'
echo "== 3. Common AI fix A: disable RLS on profiles"; reset; q -c "grant usage on schema public to supabase_auth_admin; grant insert on public.profiles to supabase_auth_admin; alter table public.profiles disable row level security;" >/dev/null; q -c "$TRIG_INVOKER" >/dev/null; seed; reads
  echo "    anon sees:"; q -c "set role anon; select email, phone from public.profiles;" | sed 's/^/      /'
echo "== 4. Common AI fix B: policies 'using (true)' / 'with check (true)'"; reset; q -c "grant usage on schema public to supabase_auth_admin; grant insert on public.profiles to supabase_auth_admin; create policy \"Enable insert for all\" on public.profiles for insert with check (true); create policy \"Enable read access for all users\" on public.profiles for select using (true);" >/dev/null; q -c "$TRIG_INVOKER" >/dev/null; seed; reads
  echo "    carol signed up but has no profile row yet (client-side insert pending); anon writes it first:"; q -c "set role supabase_auth_admin; insert into auth.users(id,email) values ('33333333-3333-3333-3333-333333333333','carol@example.com');" >/dev/null 2>&1; q -c "delete from public.profiles where id='33333333-3333-3333-3333-333333333333'" >/dev/null
  q -c "set role anon; insert into public.profiles(id,email,full_name) values ('33333333-3333-3333-3333-333333333333','carol@example.com','not carol') returning 'inserted as anon: '||full_name;" 2>&1 | sed 's/^/      /'
echo "== 5. Right fix: SECURITY DEFINER trigger, empty search_path, RLS kept, owner-only read"; reset; q -c "$TRIG_DEFINER" >/dev/null; seed; q -c "select '    users='||(select count(*) from auth.users)||' profiles='||(select count(*) from public.profiles)"; reads
  echo "    anon direct insert:"; q -c "set role anon; insert into public.profiles(id,email) values ('33333333-3333-3333-3333-333333333333','x');" 2>&1 | sed 's/^/      /'
  echo "    can a signed-in user call the trigger function by rpc?"; q -c "set role authenticated; select public.handle_new_user();" 2>&1 | sed 's/^/      /'
docker exec $C psql -U postgres -qAt -c "select version()" | cut -c1-40
docker rm -f $C >/dev/null

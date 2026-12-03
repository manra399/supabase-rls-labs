set -u; C=authlab2; docker rm -f $C >/dev/null 2>&1; docker run -d --name $C -e POSTGRES_PASSWORD=x postgres:17 >/dev/null
until docker exec $C pg_isready -U postgres >/dev/null 2>&1; do sleep 1; done; sleep 2
q(){ docker exec -i $C psql -U postgres -qAt "$@"; }
q < shim.sql >/dev/null 2>&1
q >/dev/null 2>&1 <<'SQL'
grant usage, create on schema auth to supabase_auth_admin; grant all on auth.users to supabase_auth_admin;
grant usage on schema public to supabase_auth_admin; grant insert on public.profiles to supabase_auth_admin;
SQL
q >/dev/null <<'SQL'
create table public.profiles(id uuid primary key references auth.users(id) on delete cascade, email text, full_name text);
grant usage on schema public to supabase_auth_admin; grant insert on public.profiles to supabase_auth_admin;
alter table public.profiles enable row level security;
create policy "Enable insert for all" on public.profiles for insert with check (true);
create policy "Enable read access for all users" on public.profiles for select using (true);
create or replace function public.handle_new_user() returns trigger language plpgsql as $f$ begin insert into public.profiles(id,email,full_name) values (new.id,new.email,new.raw_user_meta_data->>'full_name'); return new; end $f$;
create trigger on_auth_user_created after insert on auth.users for each row execute function public.handle_new_user();
SQL
echo "-- check BEFORE (quick fix B state):"; q -F' | ' < check.sql
q -c "set role supabase_auth_admin; insert into auth.users(id,email) values ('11111111-1111-1111-1111-111111111111','a@x');"
echo "-- apply fix.sql:"; q -v ON_ERROR_STOP=1 < fix.sql && echo applied
q -c "revoke insert on public.profiles from supabase_auth_admin; revoke usage on schema public from supabase_auth_admin;"
echo "-- check AFTER:"; q -F' | ' < check.sql
q -c "set role supabase_auth_admin; insert into auth.users(id,email,raw_user_meta_data) values ('22222222-2222-2222-2222-222222222222','b@x','{\"full_name\":\"Bob\"}');" && echo "signup after fix ok"
echo "anon=$(q -c 'set role anon; select count(*) from public.profiles' | tail -1) bob=$(q -c "set role authenticated; set request.jwt.claim.sub='22222222-2222-2222-2222-222222222222'; select count(*)||' '||max(full_name) from public.profiles" | tail -1)"
q -c "set role authenticated; set request.jwt.claim.sub='22222222-2222-2222-2222-222222222222'; update public.profiles set id='11111111-1111-1111-1111-111111111111' where true;" 2>&1 | tail -1
q -c "set role authenticated; set request.jwt.claim.sub='22222222-2222-2222-2222-222222222222'; update public.profiles set full_name='Robert' returning full_name;" | tail -1
q -c "select tgname, tgfoid::regproc from pg_trigger where tgrelid = 'auth.users'::regclass;"
docker rm -f $C >/dev/null

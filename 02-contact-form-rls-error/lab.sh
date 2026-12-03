#!/bin/bash
# Contact / lead form submissions on Supabase-style Postgres 17 + PostgREST v12.2.12 (what supabase-js talks to).
set -u
cd "$(dirname "$0")"
N=formlab; PG=formlab-pg; RS=formlab-rest
docker rm -f $PG $RS >/dev/null 2>&1; docker network rm $N >/dev/null 2>&1; docker network create $N >/dev/null
docker run -d --name $PG --network $N -e POSTGRES_PASSWORD=x postgres:17 >/dev/null
until docker exec $PG pg_isready -U postgres >/dev/null 2>&1; do sleep 1; done; sleep 2
q(){ docker exec -i $PG psql -U postgres -qAt "$@"; }
q >/dev/null <<'SQL'
create role anon nologin; create role authenticated nologin; create role service_role nologin bypassrls;
create role authenticator login password 'x' noinherit; grant anon, authenticated, service_role to authenticator;
create schema auth;
create function auth.uid() returns uuid language sql stable as $$ select nullif(current_setting('request.jwt.claims',true)::json->>'sub','')::uuid $$;
create function auth.jwt() returns jsonb language sql stable as $$ select coalesce(nullif(current_setting('request.jwt.claims',true),''),'{}')::jsonb $$;
grant usage on schema auth to anon, authenticated;
grant usage on schema public to anon, authenticated, service_role;
-- Supabase's default: anon and authenticated get ALL on new public tables; RLS is the only guard
alter default privileges in schema public grant all on tables to anon, authenticated, service_role;
alter default privileges in schema public grant all on sequences to anon, authenticated, service_role;
SQL
docker run -d --name $RS --network $N -e PGRST_DB_URI=postgres://authenticator:x@$PG:5432/postgres -e PGRST_DB_SCHEMAS=public -e PGRST_DB_ANON_ROLE=anon \
  -e PGRST_JWT_SECRET=super-secret-jwt-token-with-at-least-32-characters-long -e PGRST_DB_CHANNEL_ENABLED=true -p 127.0.0.1:3077:3000 postgrest/postgrest:v12.2.12 >/dev/null
sleep 3
ANON=$(python3 keys.py anon); ALICE=$(python3 keys.py 11111111-1111-1111-1111-111111111111)
ADMIN=$(python3 -c "
import keys" 2>/dev/null; python3 - <<'P'
import importlib.util,sys
sys.argv=['x','anon']
import hmac,hashlib,base64,json
S=b"super-secret-jwt-token-with-at-least-32-characters-long"
b=lambda x: base64.urlsafe_b64encode(x).rstrip(b"=").decode()
h=b(json.dumps({"alg":"HS256","typ":"JWT"}).encode()); pl=b(json.dumps({"role":"authenticated","sub":"aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa","app_metadata":{"role":"admin"},"exp":4102444800}).encode())
print(f"{h}.{pl}."+b(hmac.new(S,f"{h}.{pl}".encode(),hashlib.sha256).digest()))
P
)
U=http://127.0.0.1:3077/contact_submissions
reload(){ q -c "notify pgrst, 'reload schema'" >/dev/null; sleep 1; }
post(){ # $1 token, $2 Prefer, $3 json
  curl -s -o /tmp/formlab.out -w "%{http_code}" -X POST "$U" -H "apikey: x" -H "Authorization: Bearer $1" -H "Content-Type: application/json" -H "Prefer: $2" -d "$3"; echo " $(head -c 220 /tmp/formlab.out)"; }
get(){ curl -s "$U?select=name,email,phone,status" -H "Authorization: Bearer $1"; echo; }
reset(){ q >/dev/null <<'SQL'
drop table if exists public.contact_submissions cascade;
create table public.contact_submissions(id uuid primary key default gen_random_uuid(), name text not null, email text not null, phone text, message text not null,
  status text not null default 'new', created_at timestamptz not null default now());
alter table public.contact_submissions enable row level security;
insert into public.contact_submissions(name,email,phone,message) values ('Bob Client','bob@example.com','+447700900002','Quote for a kitchen refit, budget 18k'),
 ('Dana Client','dana@example.com','+447700900004','Please call after 6, divorce paperwork');
SQL
reload; }
B='{"name":"Eve","email":"eve@example.com","message":"hello"}'

echo "== 1. Insert-only policy for anon (the correct starting point)"
reset; q -c "create policy \"anon can submit\" on public.contact_submissions for insert to anon with check (true);" >/dev/null; reload
echo -n "   form posts with Prefer: return=minimal (supabase-js .insert(row)):            "; post $ANON return=minimal "$B"
echo -n "   form posts with Prefer: return=representation (.insert(row).select()):       "; post $ANON return=representation "$B"
echo -n "   anon reads the table:                                                        "; get $ANON
q -c "select '   rows in table after both posts: '||count(*) from public.contact_submissions"

echo "== 2. AI fix A: add 'Enable read access for all users' (select using (true)) so .select() stops failing"
reset; q -c "create policy \"anon can submit\" on public.contact_submissions for insert to anon with check (true); create policy \"Enable read access for all users\" on public.contact_submissions for select using (true);" >/dev/null; reload
echo -n "   form posts with return=representation:                                       "; post $ANON return=representation "$B"
echo -n "   anon reads every submission:  "; get $ANON

echo "== 3. AI fix B: disable RLS on the table"
reset; q -c "alter table public.contact_submissions disable row level security;" >/dev/null; reload
echo -n "   anon reads:   "; get $ANON
echo -n "   anon edits Bob's message (PATCH): "; curl -s -o /dev/null -w "%{http_code}\n" -X PATCH "$U?email=eq.bob@example.com" -H "Authorization: Bearer $ANON" -H "Content-Type: application/json" -d '{"message":"cancelled, do not call"}'
echo -n "   anon deletes all rows (DELETE ?id=not.is.null): "; curl -s -o /dev/null -w "%{http_code}\n" -X DELETE "$U?id=not.is.null" -H "Authorization: Bearer $ANON"
q -c "select '   rows left: '||count(*) from public.contact_submissions"

echo "== 4. AI fix C: 'for all to public using (true)' (one policy that 'fixes everything')"
reset; q -c "create policy \"Allow all\" on public.contact_submissions for all using (true) with check (true);" >/dev/null; reload
echo -n "   anon reads:   "; get $ANON
echo -n "   anon deletes all rows: "; curl -s -o /dev/null -w "%{http_code}\n" -X DELETE "$U?id=not.is.null" -H "Authorization: Bearer $ANON"; q -c "select '   rows left: '||count(*) from public.contact_submissions"

echo "== 5. Insert-only policy still lets anon set fields it should not (status, created_at)"
reset; q -c "create policy \"anon can submit\" on public.contact_submissions for insert to anon with check (true);" >/dev/null; reload
echo -n "   anon posts status=closed, created_at=2020: "; post $ANON return=minimal '{"name":"Eve","email":"eve@example.com","message":"x","status":"closed","created_at":"2020-01-01T00:00:00Z"}'
q -c "select '   stored: status='||status||' created_at='||created_at::date from public.contact_submissions where name='Eve'"
echo "   fix: column-level grant (revoke insert, grant insert (name,email,phone,message))"
q -c "revoke insert on public.contact_submissions from anon; grant insert (name,email,phone,message) on public.contact_submissions to anon;" >/dev/null; reload
echo -n "   anon posts status=closed again: "; post $ANON return=minimal '{"name":"Eve2","email":"eve@example.com","message":"x","status":"closed"}'
echo -n "   anon posts only the form fields: "; post $ANON return=minimal "$B"

echo "== 6. Right fix, complete: insert-only for anon + column grant + length checks + admin-only read"
reset; q >/dev/null <<'SQL'
create policy "anon can submit" on public.contact_submissions for insert to anon, authenticated with check (true);
create policy "admins read" on public.contact_submissions for select to authenticated using ((auth.jwt()->'app_metadata'->>'role') = 'admin');
revoke all on public.contact_submissions from anon, authenticated;
grant insert (name,email,phone,message) on public.contact_submissions to anon, authenticated;
grant select on public.contact_submissions to authenticated;
alter table public.contact_submissions add constraint msg_len check (char_length(message) between 1 and 5000), add constraint email_shape check (email ~* '^[^@\s]+@[^@\s]+\.[^@\s]+$');
SQL
reload
echo -n "   anon submits (return=minimal):        "; post $ANON return=minimal "$B"
echo -n "   anon submits (return=representation): "; post $ANON return=representation "$B"
echo -n "   anon reads:                           "; get $ANON
echo -n "   signed-in customer (Alice) reads:     "; get $ALICE
echo -n "   admin (app_metadata.role=admin) reads: "; get $ADMIN | cut -c1-200
echo -n "   anon deletes:  "; curl -s -o /tmp/formlab.out -w "%{http_code}" -X DELETE "$U?id=not.is.null" -H "Authorization: Bearer $ANON"; echo " $(head -c 150 /tmp/formlab.out)"
echo -n "   anon posts a 6000-char message: "; post $ANON return=minimal "{\"name\":\"Eve\",\"email\":\"eve@example.com\",\"message\":\"$(printf 'a%.0s' $(seq 1 6000))\"}"
q -c "select '   rows: '||count(*) from public.contact_submissions"

echo "== 7. Read-only check: which tables let anon read or delete (run in the SQL editor)"
q >/dev/null <<'SQL'
grant all on public.contact_submissions to anon, authenticated;
drop policy if exists "admins read" on public.contact_submissions; create policy "Enable read access for all users" on public.contact_submissions for select using (true);
create table public.newsletter(email text primary key); alter table public.newsletter enable row level security;
create policy "anon can sign up" on public.newsletter for insert to anon with check (true);
create table public.quote_requests(id serial primary key, details text);
SQL
echo "   (contact_submissions: read-all policy; newsletter: insert-only, should NOT appear; quote_requests: RLS off)"
q < check.sql
echo "-- versions"; q -c "select version()" | cut -c1-40; docker logs $RS 2>&1 | grep -m1 -i "postgrest" | cut -c1-80
docker rm -f $PG $RS >/dev/null; docker network rm $N >/dev/null

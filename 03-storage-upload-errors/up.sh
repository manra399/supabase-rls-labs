#!/bin/bash
# Start Postgres 17 + real supabase/storage-api v1.98.5 (file backend)
set -u
docker rm -f stlab-db stlab-api >/dev/null 2>&1; docker network rm stlab >/dev/null 2>&1; docker network create stlab >/dev/null
docker run -d --name stlab-db --network stlab -e POSTGRES_PASSWORD=x postgres:17 >/dev/null
until docker exec stlab-db pg_isready -U postgres >/dev/null 2>&1; do sleep 1; done; sleep 2
docker exec -i stlab-db psql -U postgres -q <<'SQL'
create role anon nologin noinherit; create role authenticated nologin noinherit; create role service_role nologin noinherit bypassrls;
create role authenticator login noinherit password 'x'; create role supabase_storage_admin login createrole password 'x';
grant anon, authenticated, service_role to authenticator; grant anon, authenticated, service_role to supabase_storage_admin with admin option;
create schema auth; create schema storage authorization supabase_storage_admin;
grant usage on schema auth to anon, authenticated, service_role, supabase_storage_admin;
create table auth.users(id uuid primary key, email text);
create function auth.uid() returns uuid language sql stable as $f$ select coalesce(nullif(current_setting('request.jwt.claim.sub', true),''),(nullif(current_setting('request.jwt.claims', true),'')::jsonb->>'sub'))::uuid $f$;
create function auth.role() returns text language sql stable as $f$ select coalesce(nullif(current_setting('request.jwt.claim.role', true),''),(nullif(current_setting('request.jwt.claims', true),'')::jsonb->>'role'))::text $f$;
create function auth.jwt() returns jsonb language sql stable as $f$ select coalesce(nullif(current_setting('request.jwt.claims', true),''),'{}')::jsonb $f$;
grant execute on all functions in schema auth to anon, authenticated, service_role, supabase_storage_admin;
grant create on database postgres to supabase_storage_admin;
insert into auth.users values ('11111111-1111-1111-1111-111111111111','alice@example.com'),('22222222-2222-2222-2222-222222222222','bob@example.com');
SQL
docker run -d --name stlab-api --network stlab -p 5005:5000 \
 -e ANON_KEY="$(python3 keys.py anon)" -e SERVICE_KEY="$(python3 keys.py service)" \
 -e AUTH_JWT_SECRET=super-secret-jwt-token-with-at-least-32-characters-long -e PGRST_JWT_SECRET=super-secret-jwt-token-with-at-least-32-characters-long \
 -e DATABASE_URL=postgres://supabase_storage_admin:x@stlab-db:5432/postgres -e DB_INSTALL_ROLES=false \
 -e FILE_SIZE_LIMIT=52428800 -e STORAGE_BACKEND=file -e FILE_STORAGE_BACKEND_PATH=/var/lib/storage \
 -e TENANT_ID=stub -e REGION=stub -e GLOBAL_S3_BUCKET=stub -e ENABLE_IMAGE_TRANSFORMATION=false \
 supabase/storage-api:v1.98.5 >/dev/null
for i in $(seq 1 40); do curl -s -o /dev/null -w '%{http_code}' localhost:5005/status 2>/dev/null | grep -q 200 && break; sleep 1; done
curl -s localhost:5005/status; echo
# Supabase's defaults on the storage schema (as in supabase/postgres init): roles can reach the tables; RLS decides rows
docker exec -i stlab-db psql -U postgres -q <<'SQL'
grant usage on schema storage to anon, authenticated, service_role;
grant all on all tables in schema storage to anon, authenticated, service_role;
grant all on all sequences in schema storage to anon, authenticated, service_role;
grant execute on all functions in schema storage to anon, authenticated, service_role;
SQL

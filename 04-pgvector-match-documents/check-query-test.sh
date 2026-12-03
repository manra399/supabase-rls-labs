#!/bin/bash
# Tests the page's read-only check query in each setup, and the page's fix migration verbatim (vector size 3).
PG=ragcheck-pg; docker rm -f $PG >/dev/null 2>&1
docker run -d --name $PG -e POSTGRES_PASSWORD=x pgvector/pgvector:pg17 >/dev/null
until docker exec $PG pg_isready -U postgres >/dev/null 2>&1; do sleep 1; done; sleep 2
q(){ docker exec -i $PG psql -U postgres -q "$@"; }
q >/dev/null <<'SQL'
create extension vector; create role anon nologin; create role authenticated nologin;
create schema auth; create function auth.uid() returns uuid language sql stable as $$ select nullif(current_setting('request.jwt.claims',true)::json->>'sub','')::uuid $$;
create table public.documents(id bigserial primary key, content text, metadata jsonb, embedding vector(3));
create table public.profiles(id uuid primary key, name text);
create function match_documents(query_embedding vector(3), match_count int default null, filter jsonb default '{}')
returns table (id bigint, content text, metadata jsonb, similarity float) language plpgsql as $$
begin return query select id, content, metadata, 1 - (documents.embedding <=> query_embedding) as similarity
  from documents where metadata @> filter order by documents.embedding <=> query_embedding limit match_count; end; $$;
SQL
CHECK=$(cat check.sql)
echo "== A. template as shipped (RLS off, default execute to public)"; echo "$CHECK" | sed 's/&gt;/>/g;s/&lt;/</g' | q
q -c "alter table documents enable row level security; alter function match_documents(vector,int,jsonb) security definer;" 
echo "== B. RLS on, security definer"; echo "$CHECK" | sed 's/&gt;/>/g;s/&lt;/</g' | q
echo "== C. page's fix migration, verbatim"
q <<'SQL'
alter table public.documents add column if not exists user_id uuid default auth.uid();
alter table public.documents enable row level security;
create policy "read own chunks" on public.documents
  for select to authenticated using (user_id = (select auth.uid()));
create policy "add own chunks" on public.documents
  for insert to authenticated with check (user_id = (select auth.uid()));
alter function public.match_documents(vector, int, jsonb) security invoker;
revoke execute on function public.match_documents(vector, int, jsonb) from public, anon;
alter function public.match_documents(vector, int, jsonb) set hnsw.iterative_scan = relaxed_order;
SQL
echo "$CHECK" | sed 's/&gt;/>/g;s/&lt;/</g' | q
docker rm -f $PG >/dev/null

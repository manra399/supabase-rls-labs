#!/bin/bash
# Probe: does an HNSW index scan + an RLS filter return fewer rows than the user owns? (pgvector 0.8.x, Postgres 17)
PG=ragprobe-pg; docker rm -f $PG >/dev/null 2>&1
docker run -d --name $PG -e POSTGRES_PASSWORD=x pgvector/pgvector:pg17 >/dev/null
until docker exec $PG pg_isready -U postgres >/dev/null 2>&1; do sleep 1; done; sleep 2
docker exec -i $PG psql -U postgres -qAt <<'SQL'
create extension vector; create role authenticated nologin;
create table d(id bigserial primary key, content text, embedding vector(3), owner text);
insert into d(content,embedding,owner) select 'bob '||g, ('['||(0.97+random()*0.03)||','||(random()*0.03)||','||(random()*0.03)||']')::vector,'bob' from generate_series(1,20000) g;
insert into d(content,embedding,owner) values ('alice 1','[0.9,0.1,0]','alice'),('alice 2','[0.6,0.4,0]','alice'),('alice 3','[0.5,0.5,0]','alice');
create index on d using hnsw (embedding vector_cosine_ops); analyze d;
grant select on d to authenticated; alter table d enable row level security;
create policy own on d for select to authenticated using (owner = current_setting('app.uid',true));
set app.uid='alice'; set role authenticated; set enable_seqscan = off; -- force the index, as the planner does on big tables / generic plans
select 'ef_search='||current_setting('hnsw.ef_search')||' iterative_scan='||current_setting('hnsw.iterative_scan');
explain (analyze, costs off) select id from d order by embedding <=> '[1,0,0]' limit 5;
select 'index scan, iterative off: rows returned = '||count(*) from (select id from d order by embedding <=> '[1,0,0]' limit 5) s;
set hnsw.iterative_scan = relaxed_order;
select 'index scan, iterative relaxed_order: rows returned = '||count(*) from (select id from d order by embedding <=> '[1,0,0]' limit 5) s;
reset enable_seqscan; set hnsw.iterative_scan = off;
explain (costs off) select id from d order by embedding <=> '[1,0,0]' limit 5;
select 'planner free to choose (it picks a seq scan here, small table): rows returned = '||count(*) from (select id from d order by embedding <=> '[1,0,0]' limit 5) s;
SQL
docker rm -f $PG >/dev/null

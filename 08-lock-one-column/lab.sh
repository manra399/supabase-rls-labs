#!/bin/bash
# Lock one column (price) under Supabase RLS: column grants vs a trigger vs a security definer function. Postgres + real PostgREST.
set -u
PG=${PG:-17}; NET=collab-net; DB=collab-db; API=collab-api; PORT=38412; SECRET=lab-secret-at-least-32-characters-long-xx
docker rm -f $DB $API >/dev/null 2>&1; docker network rm $NET >/dev/null 2>&1; docker network create $NET >/dev/null
docker run -d --name $DB --network $NET -e POSTGRES_PASSWORD=x postgres:$PG >/dev/null
until docker exec $DB pg_isready -U postgres >/dev/null 2>&1; do sleep 1; done; sleep 2
q(){ docker exec -i $DB psql -U postgres -v ON_ERROR_STOP=0 -qAt "$@"; }
q < shim.sql >/dev/null 2>&1
q -c "alter role authenticator password 'auth';" >/dev/null
A=11111111-1111-1111-1111-111111111111; B=22222222-2222-2222-2222-222222222222
q >/dev/null <<SQL
create table public.orders(id int primary key, customer_id uuid not null, item text, note text, price numeric not null, status text not null default 'placed');
alter table public.orders enable row level security;
create policy "read own orders" on public.orders for select to authenticated using (auth.uid() = customer_id);
create policy "update own orders" on public.orders for update to authenticated using (auth.uid() = customer_id) with check (auth.uid() = customer_id);
grant select, update on public.orders to authenticated;
insert into public.orders values (1,'$A','Large pizza',null,24.00,'placed'),(2,'$B','Curry',null,18.50,'placed');
SQL
docker run -d --name $API --network $NET -e PGRST_DB_URI="postgres://authenticator:auth@$DB:5432/postgres" -e PGRST_DB_SCHEMAS=public -e PGRST_DB_ANON_ROLE=anon -p 127.0.0.1:$PORT:3000 -e PGRST_JWT_SECRET=$SECRET postgrest/postgrest:v12.2.12 >/dev/null
sleep 3
ANON=$(python3 jwt.py $SECRET anon); ALICE=$(python3 jwt.py $SECRET authenticated $A); BOB=$(python3 jwt.py $SECRET authenticated $B)
api(){ local h=$(mktemp) b; b=$(curl -s -D $h -X $1 "http://127.0.0.1:$PORT$2" -H "Authorization: Bearer $3" -H 'Content-Type: application/json' -H 'Prefer: return=minimal, count=exact' ${4:+-d "$4"}); local code=$(head -1 $h | awk '{print $2}'); local rng=$(grep -i '^content-range' $h | tr -d '\r' | sed 's/.*\///'); echo "$b [HTTP $code${rng:+, rows changed: $rng}]"; rm -f $h; }
reload(){ q -c "notify pgrst, 'reload schema';" >/dev/null; sleep 1; }
row(){ q -c "select 'order 1: price='||price||' status='||status||' item='||item from public.orders where id=1"; }
reset(){ q -c "update public.orders set price=24.00, status='placed', item='Large pizza', note=null where id=1" >/dev/null; }
echo "PostgREST $(docker exec $API postgrest --version 2>/dev/null | head -1) / $(q -c 'select version()' | cut -c1-16)"
echo; echo "== 1. Owner-only update policy, nothing else"
echo -n "   Alice PATCH her order price=0.01: "; api PATCH '/orders?id=eq.1' $ALICE '{"price":0.01}'
echo -n "   Alice PATCH her order status=delivered: "; api PATCH '/orders?id=eq.1' $ALICE '{"status":"delivered"}'
echo "   $(row)"; reset
echo -n "   Bob PATCH Alice's order (RLS row check): "; api PATCH '/orders?id=eq.1' $BOB '{"price":0.01}'; echo "   $(row)"

echo; echo "== 2. Fix A: column grants (revoke update; grant update (item, note))"
q -c "revoke update on public.orders from authenticated; grant update (item, note) on public.orders to authenticated;" >/dev/null; reload
echo -n "   Alice PATCH price=0.01: "; api PATCH '/orders?id=eq.1' $ALICE '{"price":0.01}'
echo -n "   Alice PATCH note: "; api PATCH '/orders?id=eq.1' $ALICE '{"note":"no onions"}'
echo -n "   Alice PATCH whole row from a form, price unchanged (24.00): "; api PATCH '/orders?id=eq.1' $ALICE '{"item":"Large pizza","note":"no onions","price":24.00,"status":"placed"}'
echo "   $(row)"; reset
q -c "revoke update on public.orders from authenticated; grant update on public.orders to authenticated;" >/dev/null

echo; echo "== 3. Fix B: BEFORE UPDATE trigger that rejects price/status changes from API users"
q >/dev/null <<'SQL'
create function public.orders_lock_columns() returns trigger language plpgsql set search_path = '' as $$
begin
  if current_user in ('anon','authenticated') and (new.price is distinct from old.price or new.status is distinct from old.status) then
    raise exception 'price and status can only be changed by the server' using errcode = '42501';
  end if;
  return new;
end $$;
create trigger orders_lock_columns before update on public.orders for each row execute function public.orders_lock_columns();
SQL
reload
echo -n "   Alice PATCH price=0.01: "; api PATCH '/orders?id=eq.1' $ALICE '{"price":0.01}'
echo -n "   Alice PATCH whole row, price unchanged: "; api PATCH '/orders?id=eq.1' $ALICE '{"item":"Large pizza","note":"no onions","price":24.00,"status":"placed"}'
echo -n "   server (postgres / service_role) sets price=20: "; q -c "update public.orders set price=20 where id=1" && echo ok
echo "   $(row)"; reset
q -c "drop trigger orders_lock_columns on public.orders; drop function public.orders_lock_columns();" >/dev/null

echo; echo "== 4. Fix C: no direct update; status changes only through a function"
q -c "revoke update on public.orders from authenticated; grant update (note) on public.orders to authenticated;" >/dev/null
echo "-- 4a. security definer function WITHOUT an ownership check (what an AI builder often writes)"
q >/dev/null <<'SQL'
create function public.cancel_order(order_id int) returns void language sql security definer as $$
  update public.orders set status = 'cancelled' where id = order_id and status = 'placed';
$$;
SQL
reload
echo -n "   Bob POST /rpc/cancel_order {order_id:1} (Alice's order): "; api POST /rpc/cancel_order $BOB '{"order_id":1}'
echo -n "   logged-out POST /rpc/cancel_order (default EXECUTE grant to anon): "; reset; api POST /rpc/cancel_order $ANON '{"order_id":1}'
echo "   $(row)"; reset
echo -n "   Security Advisor-style check, functions with no fixed search_path: "; q -c "select string_agg(proname, ', ') from pg_proc where pronamespace='public'::regnamespace and prosecdef and not coalesce(proconfig::text,'') like '%search_path%'"
echo "-- 4b. same function with auth.uid() ownership check, search_path = '', no anon EXECUTE"
q >/dev/null <<'SQL'
create or replace function public.cancel_order(order_id int) returns void language plpgsql security definer set search_path = '' as $$
begin
  update public.orders set status = 'cancelled'
   where id = order_id and customer_id = (select auth.uid()) and status = 'placed';
  if not found then raise exception 'order not found or cannot be cancelled' using errcode = 'P0001'; end if;
end $$;
revoke execute on function public.cancel_order(int) from public, anon;
grant execute on function public.cancel_order(int) to authenticated;
SQL
reload
echo -n "   Bob cancels Alice's order: "; api POST /rpc/cancel_order $BOB '{"order_id":1}'
echo -n "   logged-out call: "; api POST /rpc/cancel_order $ANON '{"order_id":1}'
echo -n "   Alice PATCH status directly: "; api PATCH '/orders?id=eq.1' $ALICE '{"status":"delivered"}'
echo -n "   Alice cancels her own order: "; api POST /rpc/cancel_order $ALICE '{"order_id":1}'
echo "   $(row)"
echo -n "   Alice cancels it again: "; api POST /rpc/cancel_order $ALICE '{"order_id":1}'
echo -n "   functions with no fixed search_path now: "; q -c "select coalesce(string_agg(proname, ', '),'none') from pg_proc where pronamespace='public'::regnamespace and prosecdef and not coalesce(proconfig::text,'') like '%search_path%'"
docker rm -f $DB $API >/dev/null; docker network rm $NET >/dev/null

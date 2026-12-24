#!/bin/bash
# Built-in payments (Lovable Payments with Paddle or Stripe): the webhook writes paid state with the service role.
# Can a signed-in user write the same paid state themselves through the public API? Postgres + real PostgREST.
set -u
PG=${PG:-17}; NET=pay-net; DB=pay-db; API=pay-api; PORT=38413; SECRET=lab-secret-at-least-32-characters-long-xx
docker rm -f $DB $API >/dev/null 2>&1; docker network rm $NET >/dev/null 2>&1; docker network create $NET >/dev/null
docker run -d --name $DB --network $NET -e POSTGRES_PASSWORD=x postgres:$PG >/dev/null
until docker exec $DB pg_isready -U postgres >/dev/null 2>&1; do sleep 1; done; sleep 2
q(){ docker exec -i $DB psql -U postgres -v ON_ERROR_STOP=0 -qAt "$@"; }
q < shim.sql >/dev/null 2>&1
q -c "alter role authenticator password 'auth';" >/dev/null
A=11111111-1111-1111-1111-111111111111; B=22222222-2222-2222-2222-222222222222
q >/dev/null <<SQL
insert into auth.users(id,email) values ('$A','alice@example.test'),('$B','bob@example.test');
-- Pattern 1: paid tier kept on profiles, which users may edit (display name, avatar)
create table public.profiles(id uuid primary key references auth.users, display_name text, membership_tier text not null default 'free');
alter table public.profiles enable row level security;
create policy "Users can view own profile" on public.profiles for select to authenticated using (auth.uid() = id);
create policy "Users can update own profile" on public.profiles for update to authenticated using (auth.uid() = id) with check (auth.uid() = id);
-- Pattern 2: subscriptions table the webhook upserts, plus owner insert/update policies an AI fix added
create table public.subscriptions(id bigint generated always as identity primary key, user_id uuid not null references auth.users,
  paddle_subscription_id text unique, price_id text, status text not null, current_period_end timestamptz, environment text not null default 'live');
alter table public.subscriptions enable row level security;
create policy "Users can view own subscription" on public.subscriptions for select to authenticated using (auth.uid() = user_id);
create policy "Users can insert own subscription" on public.subscriptions for insert to authenticated with check (auth.uid() = user_id);
create policy "Users can update own subscription" on public.subscriptions for update to authenticated using (auth.uid() = user_id) with check (auth.uid() = user_id);
insert into public.profiles values ('$A','Alice','free'),('$B','Bob','free');
insert into public.subscriptions(user_id,paddle_subscription_id,price_id,status,current_period_end) values ('$B','sub_bob','pro_monthly','canceled', now() - interval '3 days');
-- The app's paywall check, as the generated code usually reads it
create function public.has_active_subscription(uid uuid) returns boolean language sql stable security definer set search_path = '' as \$\$
  select exists(select 1 from public.subscriptions where user_id = uid and status in ('active','trialing') and (current_period_end is null or current_period_end > now()));
\$\$;
SQL
docker run -d --name $API --network $NET -e PGRST_DB_URI="postgres://authenticator:auth@$DB:5432/postgres" -e PGRST_DB_SCHEMAS=public -e PGRST_DB_ANON_ROLE=anon -p 127.0.0.1:$PORT:3000 -e PGRST_JWT_SECRET=$SECRET postgrest/postgrest:v12.2.12 >/dev/null
sleep 3
ALICE=$(python3 jwt.py $SECRET authenticated $A); BOB=$(python3 jwt.py $SECRET authenticated $B); SVC=$(python3 jwt.py $SECRET service_role)
api(){ local h=$(mktemp) b; b=$(curl -s -D $h -X $1 "http://127.0.0.1:$PORT$2" -H "Authorization: Bearer $3" -H 'Content-Type: application/json' -H 'Prefer: return=minimal, count=exact' ${4:+-d "$4"}); local code=$(head -1 $h | awk '{print $2}'); local rng=$(grep -i '^content-range' $h | tr -d '\r' | sed 's/.*\///'); echo "${b:0:110} [HTTP $code${rng:+, rows: $rng}]"; rm -f $h; }
reload(){ q -c "notify pgrst, 'reload schema';" >/dev/null; sleep 1; }
paid(){ echo "   paywall: alice tier=$(q -c "select membership_tier from public.profiles where id='$A'") active_sub=$(q -c "select public.has_active_subscription('$A')"); bob active_sub=$(q -c "select public.has_active_subscription('$B')")"; }
reset(){ q -c "update public.profiles set membership_tier='free', display_name=initcap(split_part(display_name,' ',1)); delete from public.subscriptions where paddle_subscription_id is distinct from 'sub_bob'; update public.subscriptions set status='canceled', current_period_end=now()-interval '3 days' where paddle_subscription_id='sub_bob';" >/dev/null; }
echo "PostgREST $(docker exec $API postgrest --version 2>/dev/null | head -1) / $(q -c 'select version()' | cut -c1-16)"
echo; echo "== 1. Paid tier on profiles + 'Users can update own profile'"
paid
echo -n "   Alice (free, signed in) PATCH /profiles membership_tier=pro: "; api PATCH "/profiles?id=eq.$A" $ALICE '{"membership_tier":"pro"}'
paid; reset

echo; echo "== 2. subscriptions table with owner insert/update policies"
echo -n "   Alice POST /subscriptions status=active until 2099: "; api POST /subscriptions $ALICE "{\"user_id\":\"$A\",\"price_id\":\"pro_monthly\",\"status\":\"active\",\"current_period_end\":\"2099-01-01T00:00:00Z\"}"
echo -n "   Bob (canceled 3 days ago) PATCH his own row back to active: "; api PATCH "/subscriptions?user_id=eq.$B" $BOB '{"status":"active","current_period_end":"2099-01-01T00:00:00Z"}'
paid
echo -n "   Bob tries Alice's row (RLS row check still works): "; api PATCH "/subscriptions?user_id=eq.$A" $BOB '{"status":"canceled"}'
reset

echo; echo "== 3. Fix: users read paid state, only the webhook (service role) writes it"
q >/dev/null <<'SQL'
drop policy "Users can insert own subscription" on public.subscriptions;
drop policy "Users can update own subscription" on public.subscriptions;
revoke insert, update, delete on public.subscriptions from anon, authenticated;
create function public.profiles_lock_paid_columns() returns trigger language plpgsql set search_path = '' as $$
begin
  if current_user in ('anon','authenticated') and new.membership_tier is distinct from old.membership_tier then
    raise exception 'membership_tier is set by the payments webhook only' using errcode = '42501';
  end if;
  return new;
end $$;
-- Enough here because users have no insert policy on profiles. If yours do, use the insert-or-update version:
-- https://patchlabs.dev/learn/lovable-payments-paid-access#fix
create trigger profiles_lock_paid_columns before update on public.profiles for each row execute function public.profiles_lock_paid_columns();
SQL
reload
echo -n "   Alice PATCH membership_tier=pro: "; api PATCH "/profiles?id=eq.$A" $ALICE '{"membership_tier":"pro"}'
echo -n "   Alice PATCH display_name (still allowed): "; api PATCH "/profiles?id=eq.$A" $ALICE '{"display_name":"Alice B"}'
echo -n "   Alice POST /subscriptions status=active: "; api POST /subscriptions $ALICE "{\"user_id\":\"$A\",\"price_id\":\"pro_monthly\",\"status\":\"active\"}"
echo -n "   Bob PATCH his canceled row to active: "; api PATCH "/subscriptions?user_id=eq.$B" $BOB '{"status":"active"}'
echo -n "   Alice reads her own subscriptions: "; api GET "/subscriptions?select=status" $ALICE
echo -n "   webhook (service_role) upserts Alice's paid subscription: "; api POST "/subscriptions?on_conflict=paddle_subscription_id" $SVC "{\"user_id\":\"$A\",\"paddle_subscription_id\":\"sub_alice\",\"price_id\":\"pro_monthly\",\"status\":\"active\",\"current_period_end\":\"2099-01-01T00:00:00Z\"}"
echo -n "   webhook (service_role) sets Alice's tier=pro: "; api PATCH "/profiles?id=eq.$A" $SVC '{"membership_tier":"pro"}'
paid
echo; echo "== 4. Read-only check: tables the webhook writes that signed-in users can also write"
q -c "select string_agg(format('%s.%s: %s policy \"%s\"', schemaname, tablename, cmd, policyname), E'\n') from pg_policies where tablename in ('subscriptions','profiles') and cmd in ('INSERT','UPDATE','ALL') and roles && array['authenticated','public']::name[]"
q -c "select 'triggers guarding writes: '||coalesce(string_agg(tgrelid::regclass||' '||tgname, ', '),'none') from pg_trigger where not tgisinternal and tgrelid in ('public.profiles'::regclass,'public.subscriptions'::regclass)"
docker rm -f $DB $API >/dev/null; docker network rm $NET >/dev/null

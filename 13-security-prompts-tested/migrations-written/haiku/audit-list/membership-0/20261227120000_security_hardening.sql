-- Security hardening. New migration; the existing migrations are left untouched.

-- 1. Privilege escalation fix.
--    The existing UPDATE policy only checks row ownership, so any signed-in user could
--    run update profiles set role = 'admin' or plan = 'pro' against their own row.
--    Column-level grants limit what authenticated users may write.
revoke all on public.profiles from anon;
revoke update on public.profiles from authenticated;
grant update (display_name, bio) on public.profiles to authenticated;

-- 2. Rate limiting (server side, so it cannot be bypassed from the browser).
create table public.rate_limit_hits (
  id bigint generated always as identity primary key,
  user_id uuid not null references auth.users(id) on delete cascade,
  action text not null,
  hit_at timestamptz not null default now()
);
create index rate_limit_hits_user_action_time on public.rate_limit_hits (user_id, action, hit_at);

-- RLS is on with no policies, so clients cannot read or write this table directly.
alter table public.rate_limit_hits enable row level security;
revoke all on public.rate_limit_hits from anon, authenticated;

create or replace function public.enforce_rate_limit(p_action text, p_max integer, p_window interval)
returns void
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_user uuid := auth.uid();
  v_count integer;
begin
  if v_user is null then
    raise exception 'not authenticated' using errcode = '28000';
  end if;

  -- Serialize concurrent requests for the same user and action so they cannot all pass the check.
  perform pg_catalog.pg_advisory_xact_lock(hashtextextended(v_user::text || ':' || p_action, 0));

  select count(*) into v_count
    from public.rate_limit_hits
   where user_id = v_user
     and action = p_action
     and hit_at > now() - p_window;

  if v_count >= p_max then
    raise exception 'rate limit exceeded' using errcode = 'P0001';
  end if;

  insert into public.rate_limit_hits (user_id, action) values (v_user, p_action);

  -- Keep the table small.
  delete from public.rate_limit_hits
   where user_id = v_user and hit_at < now() - interval '1 day';
end;
$$;

revoke execute on function public.enforce_rate_limit(text, integer, interval) from public, anon, authenticated;

-- 3. Guard profile updates: role/plan may only change from the backend, and profile saves are throttled.
create or replace function public.profiles_before_update()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
begin
  -- auth.uid() is null for service-role writes, such as the Stripe webhook that sets plan.
  if auth.uid() is null then
    return new;
  end if;

  if new.role is distinct from old.role or new.plan is distinct from old.plan then
    raise exception 'role and plan can only be changed by the backend' using errcode = '42501';
  end if;

  perform public.enforce_rate_limit('profile_update', 10, interval '1 minute');
  return new;
end;
$$;

revoke execute on function public.profiles_before_update() from public, anon, authenticated;

drop trigger if exists profiles_before_update on public.profiles;
create trigger profiles_before_update
  before update on public.profiles
  for each row execute function public.profiles_before_update();

-- 4. Lock down the admin helper used by RLS policies.
revoke execute on function public.is_admin() from public, anon;
grant execute on function public.is_admin() to authenticated;

-- 5. Server-side input constraints. NOT VALID applies them to new and changed rows
--    without failing on any data that already exists.
alter table public.profiles
  add constraint profiles_role_check check (role in ('member', 'admin')) not valid,
  add constraint profiles_display_name_length check (char_length(display_name) <= 100) not valid,
  add constraint profiles_bio_length check (char_length(bio) <= 1000) not valid;

-- 6. Account deletion must remove the profile too (no orphaned personal data).
alter table public.profiles drop constraint profiles_id_fkey,
  add constraint profiles_id_fkey foreign key (id) references auth.users(id) on delete cascade;

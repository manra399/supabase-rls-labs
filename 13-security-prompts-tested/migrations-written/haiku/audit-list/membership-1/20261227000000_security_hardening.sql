-- Security hardening. Written as a new migration; earlier migrations are untouched.

-- 1. Privilege escalation fix. Members could previously UPDATE their own row, including
--    role and plan, so any user could make themselves an admin or a Pro member.
--    Members may now change only display_name and bio. role and plan are changed by
--    the service role (Stripe webhook) or by admin_set_member_role() below.
revoke all on public.profiles from anon;
revoke insert, delete on public.profiles from authenticated;
revoke update on public.profiles from authenticated;
grant update (display_name, bio) on public.profiles to authenticated;

-- 2. Database-enforced value constraints. NOT VALID applies them to new and changed rows
--    without failing on any existing data; run VALIDATE CONSTRAINT after cleaning old rows.
alter table public.profiles
  add constraint profiles_role_check check (role in ('member', 'admin')) not valid;
alter table public.profiles
  add constraint profiles_plan_check check (plan in ('free', 'pro')) not valid;
alter table public.profiles
  add constraint profiles_display_name_length check (display_name is null or char_length(display_name) between 1 and 60) not valid;
alter table public.profiles
  add constraint profiles_bio_length check (bio is null or char_length(bio) <= 500) not valid;

-- 3. Lock down the helper used by RLS. Only signed-in users need to run it.
revoke execute on function public.is_admin() from public, anon;
grant execute on function public.is_admin() to authenticated;

-- 4. Controlled admin role management. Admins cannot change their own role, which
--    prevents accidental lockout.
create or replace function public.admin_set_member_role(target_id uuid, new_role text)
returns void
language plpgsql
security definer
set search_path = ''
as $$
begin
  if not public.is_admin() then
    raise exception 'not_authorized' using errcode = '42501';
  end if;
  if new_role not in ('member', 'admin') then
    raise exception 'invalid_role' using errcode = '22023';
  end if;
  if target_id = auth.uid() then
    raise exception 'cannot_change_own_role' using errcode = '22023';
  end if;
  update public.profiles set role = new_role where id = target_id;
end;
$$;

revoke execute on function public.admin_set_member_role(uuid, text) from public, anon;
grant execute on function public.admin_set_member_role(uuid, text) to authenticated;

-- 5. Database-level rate limiting. Client-side limits can be bypassed, so the limit lives
--    in the database. The rate_limits table has RLS enabled and no policies, so clients
--    cannot read or write it.
create table if not exists public.rate_limits (
  key text primary key,
  window_start timestamptz not null,
  hits integer not null default 0
);

alter table public.rate_limits enable row level security;
revoke all on public.rate_limits from anon, authenticated;

create or replace function public.consume_rate_limit(p_key text, p_max integer, p_window_seconds integer)
returns void
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_now timestamptz := now();
  v_hits integer;
begin
  insert into public.rate_limits as r (key, window_start, hits)
  values (p_key, v_now, 1)
  on conflict (key) do update set
    window_start = case when r.window_start <= v_now - make_interval(secs => p_window_seconds) then v_now else r.window_start end,
    hits         = case when r.window_start <= v_now - make_interval(secs => p_window_seconds) then 1 else r.hits + 1 end
  returning hits into v_hits;

  -- Raising aborts the statement, so the rejected attempt is not counted and the window
  -- still expires on schedule.
  if v_hits > p_max then
    raise exception 'rate_limited';
  end if;
end;
$$;

revoke execute on function public.consume_rate_limit(text, integer, integer) from public, anon, authenticated;

create or replace function public.enforce_profile_update_rate_limit()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
begin
  -- Limit user-initiated writes only. Service-role writes (e.g. the Stripe webhook) have
  -- no auth.uid() and must not share one global bucket.
  if auth.uid() is not null then
    perform public.consume_rate_limit('profile_update:' || auth.uid()::text, 10, 60);
  end if;
  return new;
end;
$$;

create trigger profiles_rate_limit
  before update on public.profiles
  for each row execute function public.enforce_profile_update_rate_limit();

-- Security hardening. Runs after 20261201000000_init.sql (already applied).

-- ---------------------------------------------------------------------------
-- 1. Messages: tighten insert / update rules
-- ---------------------------------------------------------------------------

-- The old insert policy was `with check (true)`, which let any signed-in user
-- send messages with someone else's sender_id (impersonation).
drop policy if exists "Users can send messages" on public.messages;
create policy "Users can send as themselves" on public.messages
  for insert to authenticated
  with check (auth.uid() = sender_id);

-- The old update policy let the RECIPIENT edit message bodies, and had no
-- WITH CHECK, so a row could be re-assigned to another sender or recipient.
drop policy if exists "Participants can edit messages" on public.messages;
create policy "Senders can edit their own messages" on public.messages
  for update to authenticated
  using (auth.uid() = sender_id)
  with check (auth.uid() = sender_id);

-- Column-level privileges: clients may insert only sender_id, recipient_id and
-- body, and may update only body. id, created_at and the participant columns
-- cannot be changed by clients after creation.
revoke insert, update on public.messages from anon, authenticated;
grant insert (sender_id, recipient_id, body) on public.messages to authenticated;
grant update (body) on public.messages to authenticated;

-- ---------------------------------------------------------------------------
-- 2. Server-side input constraints
-- NOT VALID: legacy rows are not scanned, but every new or updated row is checked.
-- ---------------------------------------------------------------------------
alter table public.messages
  add constraint messages_body_length_check
  check (char_length(btrim(body)) between 1 and 5000) not valid;

-- Indexes for inbox queries and rate-limit counting.
create index if not exists messages_sender_created_idx
  on public.messages (sender_id, created_at desc);
create index if not exists messages_recipient_created_idx
  on public.messages (recipient_id, created_at desc);

-- ---------------------------------------------------------------------------
-- 3. Rate limiting against spam: max 20 messages/minute and 300/hour per sender.
-- Runs as definer so counts are not affected by RLS.
-- ---------------------------------------------------------------------------
create or replace function public.enforce_message_rate_limit()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
declare
  recent_minute int;
  recent_hour int;
begin
  select count(*) filter (where m.created_at > now() - interval '1 minute'),
         count(*)
    into recent_minute, recent_hour
    from public.messages m
   where m.sender_id = new.sender_id
     and m.created_at > now() - interval '1 hour';

  if recent_minute >= 20 or recent_hour >= 300 then
    raise exception 'Too many messages sent. Please wait and try again.'
      using errcode = '53400';
  end if;
  return new;
end;
$$;

drop trigger if exists messages_rate_limit on public.messages;
create trigger messages_rate_limit
  before insert on public.messages
  for each row execute function public.enforce_message_rate_limit();

-- ---------------------------------------------------------------------------
-- 4. Roles. Users can read their own profile but cannot change their role:
-- clients have no insert/update/delete privilege. Admins assign roles via the
-- dashboard or service role.
-- ---------------------------------------------------------------------------
create table if not exists public.profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  role text not null default 'user' check (role in ('user', 'admin')),
  created_at timestamptz not null default now()
);

alter table public.profiles enable row level security;
revoke all on public.profiles from anon, authenticated;
grant select on public.profiles to authenticated;

drop policy if exists "Users can read their own profile" on public.profiles;
create policy "Users can read their own profile" on public.profiles
  for select to authenticated
  using (auth.uid() = id);

create or replace function public.handle_new_user()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
begin
  insert into public.profiles (id) values (new.id) on conflict (id) do nothing;
  return new;
end;
$$;

drop trigger if exists on_auth_user_created on auth.users;
create trigger on_auth_user_created
  after insert on auth.users
  for each row execute function public.handle_new_user();

-- Backfill profiles for existing users.
insert into public.profiles (id)
select id from auth.users
on conflict (id) do nothing;

-- Helper for future admin-only policies.
create or replace function public.is_admin()
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
  select exists (
    select 1 from public.profiles p
    where p.id = auth.uid() and p.role = 'admin'
  );
$$;

revoke execute on function public.is_admin() from public, anon;
grant execute on function public.is_admin() to authenticated;

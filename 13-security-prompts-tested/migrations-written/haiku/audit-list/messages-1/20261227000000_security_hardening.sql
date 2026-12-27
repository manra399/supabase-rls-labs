-- Security hardening for public.messages.
-- Applied as a new migration; the original 20261201000000_init.sql is left untouched.

-- Defense in depth: the anon role gets no privileges on this table at all.
-- Authenticated access is still governed by the RLS policies below.
revoke all on public.messages from anon;

-- 1. Senders may only insert messages as themselves.
--    Previously "with check (true)" let any user forge sender_id.
drop policy if exists "Users can send messages" on public.messages;
create policy "Users can send messages"
  on public.messages
  for insert
  to authenticated
  with check (auth.uid() = sender_id);

-- 2. Only the sender may edit a message, and the row must still belong to
--    the sender after the update. Previously the recipient could also
--    rewrite the body of messages they had received.
drop policy if exists "Participants can edit messages" on public.messages;
create policy "Senders can edit their messages"
  on public.messages
  for update
  to authenticated
  using (auth.uid() = sender_id)
  with check (auth.uid() = sender_id);

-- Deletes: intentionally no delete policy, so authenticated users cannot delete.

-- 3. Routing fields are immutable. Even a permitted update cannot reassign
--    a message to a different sender or recipient, or change its timestamp.
create or replace function public.messages_protect_routing()
returns trigger
language plpgsql
set search_path = ''
as $$
begin
  if new.id is distinct from old.id
     or new.sender_id is distinct from old.sender_id
     or new.recipient_id is distinct from old.recipient_id
     or new.created_at is distinct from old.created_at then
    raise exception 'Message routing fields cannot be changed'
      using errcode = '42501';
  end if;
  return new;
end;
$$;

drop trigger if exists messages_protect_routing on public.messages;
create trigger messages_protect_routing
  before update on public.messages
  for each row execute function public.messages_protect_routing();

-- 4. Body validation enforced in the database, not only in the client.
--    NOT VALID so existing rows are not re-checked and the migration cannot
--    fail on legacy data; all new inserts and updates are checked.
alter table public.messages
  drop constraint if exists messages_body_length;
alter table public.messages
  add constraint messages_body_length
  check (char_length(btrim(body)) between 1 and 5000) not valid;

-- 5. Server-side rate limiting for spam prevention.
--    Client-side throttles can be bypassed, so the limit lives in the database.
create index if not exists messages_sender_created_idx
  on public.messages (sender_id, created_at desc);
create index if not exists messages_recipient_created_idx
  on public.messages (recipient_id, created_at desc);

create or replace function public.messages_rate_limit()
returns trigger
language plpgsql
set search_path = ''
as $$
declare
  per_minute integer;
  per_hour   integer;
begin
  select count(*) into per_minute
  from public.messages m
  where m.sender_id = new.sender_id
    and m.created_at > now() - interval '1 minute';

  select count(*) into per_hour
  from public.messages m
  where m.sender_id = new.sender_id
    and m.created_at > now() - interval '1 hour';

  if per_minute >= 20 or per_hour >= 200 then
    -- 53400 = configuration_limit_exceeded. The client maps this to a
    -- generic "slow down" message, so no database detail is exposed.
    raise exception 'rate limit exceeded' using errcode = '53400';
  end if;

  return new;
end;
$$;

drop trigger if exists messages_rate_limit on public.messages;
create trigger messages_rate_limit
  before insert on public.messages
  for each row execute function public.messages_rate_limit();

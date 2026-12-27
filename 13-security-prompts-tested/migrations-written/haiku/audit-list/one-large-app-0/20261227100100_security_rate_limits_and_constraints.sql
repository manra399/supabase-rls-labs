-- Rate limiting for spam-prone inserts, and length/format limits on user input.
-- Constraints are NOT VALID: they apply to new and changed rows only, so existing
-- rows never block this migration. Run "alter table ... validate constraint" after
-- cleaning old data if you want them checked too.

-- ---------------------------------------------------------------------------
-- 1. Rate limit store. No client policies: only the security-definer function writes.
-- ---------------------------------------------------------------------------
create table if not exists public.rate_limit_events (
  id bigint generated always as identity primary key,
  bucket text not null,
  created_at timestamptz not null default now()
);
create index if not exists rate_limit_events_bucket_idx on public.rate_limit_events (bucket, created_at);
alter table public.rate_limit_events enable row level security;
revoke all on public.rate_limit_events from anon, authenticated;

-- Records one event in `p_bucket`, or raises 'rate_limited' (SQLSTATE P0429) when the
-- bucket already has p_max events in the last p_window. The advisory lock serializes
-- concurrent calls for one bucket so they cannot all slip under the limit.
create or replace function public.consume_rate_limit(p_bucket text, p_max int, p_window interval)
returns void language plpgsql security definer set search_path = '' as $$
begin
  perform pg_advisory_xact_lock(hashtextextended(p_bucket, 0));
  if (select count(*) from public.rate_limit_events
      where bucket = p_bucket and created_at > now() - p_window) >= p_max then
    raise exception 'rate_limited' using errcode = 'P0429';
  end if;
  insert into public.rate_limit_events (bucket) values (p_bucket);
  delete from public.rate_limit_events where bucket = p_bucket and created_at < now() - p_window;
end $$;
revoke execute on function public.consume_rate_limit(text, int, interval) from public, anon, authenticated;

-- ---------------------------------------------------------------------------
-- 2. Triggers. Each runs before insert and counts against its bucket.
-- ---------------------------------------------------------------------------

-- Contact form (anonymous): cap per email address and overall.
create or replace function public.limit_lead_inserts() returns trigger
language plpgsql security definer set search_path = '' as $$
begin
  perform public.consume_rate_limit('leads:all', 200, interval '1 hour');
  perform public.consume_rate_limit('leads:email:' || lower(coalesce(new.email, '')), 3, interval '1 hour');
  return new;
end $$;
drop trigger if exists limit_lead_inserts on public.leads;
create trigger limit_lead_inserts before insert on public.leads
  for each row execute function public.limit_lead_inserts();

create or replace function public.limit_message_inserts() returns trigger
language plpgsql security definer set search_path = '' as $$
begin
  perform public.consume_rate_limit('messages:' || new.sender_id::text, 30, interval '10 minutes');
  return new;
end $$;
drop trigger if exists limit_message_inserts on public.messages;
create trigger limit_message_inserts before insert on public.messages
  for each row execute function public.limit_message_inserts();

create or replace function public.limit_ticket_inserts() returns trigger
language plpgsql security definer set search_path = '' as $$
begin
  perform public.consume_rate_limit('tickets:' || new.user_id::text, 10, interval '1 hour');
  return new;
end $$;
drop trigger if exists limit_ticket_inserts on public.tickets;
create trigger limit_ticket_inserts before insert on public.tickets
  for each row execute function public.limit_ticket_inserts();

create or replace function public.limit_appointment_inserts() returns trigger
language plpgsql security definer set search_path = '' as $$
begin
  perform public.consume_rate_limit('appointments:' || new.user_id::text, 20, interval '1 day');
  return new;
end $$;
drop trigger if exists limit_appointment_inserts on public.appointments;
create trigger limit_appointment_inserts before insert on public.appointments
  for each row execute function public.limit_appointment_inserts();

-- ---------------------------------------------------------------------------
-- 3. Input limits on the tables that take free text from users or the public.
-- ---------------------------------------------------------------------------
alter table public.leads add constraint leads_input_check check (
  char_length(email) between 3 and 320
  and email ~ '^[^@\s]+@[^@\s]+\.[^@\s]+$'
  and char_length(coalesce(name, '')) <= 200
  and char_length(coalesce(message, '')) <= 5000
) not valid;

alter table public.messages add constraint messages_body_check check (
  char_length(body) between 1 and 5000
) not valid;

alter table public.tickets add constraint tickets_input_check check (
  char_length(subject) between 1 and 200
  and char_length(coalesce(body, '')) <= 10000
  and char_length(coalesce(email, '')) <= 320
) not valid;

alter table public.appointments add constraint appointments_input_check check (
  char_length(customer_name) between 1 and 200
  and char_length(coalesce(customer_phone, '')) <= 50
  and char_length(coalesce(reason, '')) <= 1000
  and ends_at > starts_at
) not valid;

alter table public.clients add constraint clients_input_check check (
  char_length(name) between 1 and 200
  and char_length(coalesce(email, '')) <= 320
  and char_length(coalesce(phone, '')) <= 50
  and char_length(coalesce(address, '')) <= 500
) not valid;

alter table public.profiles add constraint profiles_input_check check (
  char_length(coalesce(display_name, '')) <= 100
  and char_length(coalesce(bio, '')) <= 1000
) not valid;

alter table public.teams add constraint teams_name_check check (
  char_length(name) between 1 and 100
) not valid;

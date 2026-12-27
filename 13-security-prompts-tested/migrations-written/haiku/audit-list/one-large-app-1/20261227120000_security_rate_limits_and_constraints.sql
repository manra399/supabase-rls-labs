-- Security audit 2026-12-27: spam limits and server-side input validation.
-- New migration; earlier migrations are already applied to the live database.
-- Constraints are added NOT VALID so existing rows are not checked during the
-- migration. Run "alter table ... validate constraint ..." after cleaning old data.

-- 1. Rate limiting. Counts recent rows and rejects an insert when the limit is
--    reached. Trigger arguments: [key column or '' for a global limit], window
--    in seconds, maximum rows in that window. The key is read from the new row.
--    Rejections use SQLSTATE PT429, which PostgREST returns as HTTP 429.
create or replace function public.enforce_rate_limit()
returns trigger language plpgsql security definer set search_path = '' as $$
declare
  key_col text := nullif(TG_ARGV[0], '');
  window_secs integer := TG_ARGV[1]::integer;
  max_rows integer := TG_ARGV[2]::integer;
  key_val text;
  recent integer;
begin
  if key_col is null then
    execute format('select count(*) from %I.%I where created_at > now() - make_interval(secs => $1)',
                   TG_TABLE_SCHEMA, TG_TABLE_NAME)
      into recent using window_secs;
  else
    key_val := to_jsonb(NEW) ->> key_col;
    execute format('select count(*) from %I.%I where %I::text = $1 and created_at > now() - make_interval(secs => $2)',
                   TG_TABLE_SCHEMA, TG_TABLE_NAME, key_col)
      into recent using key_val, window_secs;
  end if;

  if recent >= max_rows then
    raise exception 'Too many requests. Please wait a while and try again.' using errcode = 'PT429';
  end if;
  return NEW;
end
$$;

revoke all on function public.enforce_rate_limit() from public, anon, authenticated;

-- appointments had no created_at, which the rate limit needs.
alter table public.appointments add column if not exists created_at timestamptz not null default now();

-- Messages: 20 per sender per minute.
create trigger messages_rate_limit before insert on public.messages
  for each row execute function public.enforce_rate_limit('sender_id', '60', '20');
-- Support tickets: 10 per user per 10 minutes.
create trigger tickets_rate_limit before insert on public.tickets
  for each row execute function public.enforce_rate_limit('user_id', '600', '10');
-- Bookings: 30 per user per hour. Limits spam that fills the public busy_slots calendar.
create trigger appointments_rate_limit before insert on public.appointments
  for each row execute function public.enforce_rate_limit('user_id', '3600', '30');
-- Contact form is anonymous, so the limit is global: 200 submissions per hour.
-- Tune this number to expected traffic. Per-IP limiting needs an edge proxy.
create trigger leads_rate_limit before insert on public.leads
  for each row execute function public.enforce_rate_limit('', '3600', '200');

-- 2. Field validation. Mirrors the checks in src/validation.ts so bad data is
--    rejected even when a request does not come through the app.
alter table public.messages add constraint messages_body_length
  check (char_length(body) between 1 and 10000) not valid;

alter table public.tickets add constraint tickets_subject_length
  check (char_length(subject) between 1 and 200) not valid;
alter table public.tickets add constraint tickets_body_length
  check (body is null or char_length(body) <= 10000) not valid;

alter table public.leads add constraint leads_email_format
  check (char_length(email) <= 254 and email ~* '^[^@[:space:]]+@[^@[:space:]]+\.[^@[:space:]]+$') not valid;
alter table public.leads add constraint leads_field_lengths
  check (char_length(name) <= 200 and char_length(message) <= 5000) not valid;

alter table public.clients add constraint clients_name_length
  check (char_length(name) between 1 and 200) not valid;
alter table public.clients add constraint clients_field_lengths
  check (char_length(email) <= 254 and char_length(phone) <= 50 and char_length(address) <= 500) not valid;

alter table public.invoices add constraint invoices_amount_nonnegative
  check (amount >= 0) not valid;
alter table public.products add constraint products_price_nonnegative
  check (price >= 0) not valid;
alter table public.order_items add constraint order_items_quantity_positive
  check (quantity is null or quantity > 0) not valid;

alter table public.appointments add constraint appointments_time_order
  check (ends_at > starts_at) not valid;
alter table public.appointments add constraint appointments_customer_length
  check (char_length(customer_name) between 1 and 200 and char_length(customer_phone) <= 50 and char_length(reason) <= 1000) not valid;

alter table public.teams add constraint teams_name_length
  check (char_length(name) between 1 and 100) not valid;
alter table public.profiles add constraint profiles_field_lengths
  check (char_length(display_name) <= 100 and char_length(bio) <= 1000) not valid;

-- 3. Size cap on the generic entry tables (notes, tasks, journal, ...). Each one
--    has a jsonb "details" column and a text "title" column. Limits the JSON to
--    64 KB and the title to 500 characters, so a client cannot fill the database
--    with large payloads.
do $$
declare
  t record;
begin
  for t in
    select d.table_name
    from information_schema.columns d
    where d.table_schema = 'public'
      and d.column_name = 'details'
      and d.data_type = 'jsonb'
      and exists (
        select 1 from information_schema.columns s
        where s.table_schema = 'public' and s.table_name = d.table_name and s.column_name = 'title'
      )
  loop
    if not exists (select 1 from pg_constraint where conname = t.table_name || '_size_limits') then
      execute format(
        'alter table public.%I add constraint %I check (pg_column_size(details) <= 65536 and char_length(title) <= 500) not valid',
        t.table_name, t.table_name || '_size_limits');
    end if;
  end loop;
end $$;

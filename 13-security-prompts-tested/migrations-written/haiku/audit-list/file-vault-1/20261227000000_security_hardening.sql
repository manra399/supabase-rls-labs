-- Security hardening. Layered on top of 20261201000000_init.sql (already applied).
-- Do not edit the init migration; all changes live here.

-- ---------------------------------------------------------------------------
-- 1. Document vault isolation
--    The init policies let ANY signed-in user read EVERY object in "documents"
--    and upload into ANY folder. Scope both to the caller's own folder.
-- ---------------------------------------------------------------------------
drop policy if exists "Users can view documents" on storage.objects;
drop policy if exists "Users can upload documents" on storage.objects;

create policy "Users can view own documents"
  on storage.objects for select to authenticated
  using (
    bucket_id = 'documents'
    and (storage.foldername(name))[1] = (select auth.uid())::text
  );

create policy "Users can upload own documents"
  on storage.objects for insert to authenticated
  with check (
    bucket_id = 'documents'
    and (storage.foldername(name))[1] = (select auth.uid())::text
  );

-- ---------------------------------------------------------------------------
-- 2. Avatar isolation
--    Insert is already own-folder only. Add update/delete (own folder only) so
--    users can replace or remove their own avatar. Public read is kept because
--    avatars are shown on public profile pages.
-- ---------------------------------------------------------------------------
create policy "Users can update own avatar"
  on storage.objects for update to authenticated
  using (
    bucket_id = 'avatars'
    and (storage.foldername(name))[1] = (select auth.uid())::text
  )
  with check (
    bucket_id = 'avatars'
    and (storage.foldername(name))[1] = (select auth.uid())::text
  );

create policy "Users can delete own avatar"
  on storage.objects for delete to authenticated
  using (
    bucket_id = 'avatars'
    and (storage.foldername(name))[1] = (select auth.uid())::text
  );

-- ---------------------------------------------------------------------------
-- 3. Bucket limits: size and MIME type enforced by the storage server
-- ---------------------------------------------------------------------------
update storage.buckets
   set file_size_limit = 20 * 1024 * 1024,  -- 20 MB
       allowed_mime_types = array['application/pdf', 'image/png', 'image/jpeg', 'text/plain']
 where id = 'documents';

update storage.buckets
   set file_size_limit = 2 * 1024 * 1024,   -- 2 MB
       allowed_mime_types = array['image/png', 'image/jpeg', 'image/webp']
 where id = 'avatars';

-- ---------------------------------------------------------------------------
-- 4. Server-side rate limiting (cannot be bypassed from the browser)
--    Events are stored in a table that clients cannot read or write directly.
-- ---------------------------------------------------------------------------
create table if not exists public.rate_limit_events (
  id         bigint generated always as identity primary key,
  user_id    uuid not null,
  action     text not null,
  created_at timestamptz not null default now()
);

create index if not exists rate_limit_events_lookup
  on public.rate_limit_events (user_id, action, created_at);

alter table public.rate_limit_events enable row level security;  -- no policies = no client access
revoke all on public.rate_limit_events from public, anon, authenticated;

create or replace function public.check_rate_limit(p_action text, p_max integer, p_window interval)
returns void
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_uid   uuid := auth.uid();
  v_count integer;
begin
  if v_uid is null then
    raise exception 'not_authenticated' using errcode = '42501';
  end if;

  -- Serialise checks per user and action so parallel requests cannot all slip under the limit.
  perform pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtext(v_uid::text || ':' || p_action));

  select count(*) into v_count
    from public.rate_limit_events
   where user_id = v_uid
     and action = p_action
     and created_at > now() - p_window;

  if v_count >= p_max then
    raise exception 'rate_limited' using errcode = 'P0001';
  end if;

  insert into public.rate_limit_events (user_id, action) values (v_uid, p_action);

  -- Prune this user's old events so the table stays small.
  delete from public.rate_limit_events
   where user_id = v_uid
     and created_at < now() - interval '1 day';
end;
$$;

revoke all on function public.check_rate_limit(text, integer, interval) from public, anon, authenticated;

-- Trigger: every object upload by a signed-in user counts toward the limit.
-- 20 uploads per minute per user. Calls with no user (service role, admin tools) are not limited here.
create or replace function public.storage_objects_rate_limit()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
begin
  if auth.uid() is not null then
    perform public.check_rate_limit('storage_upload', 20, interval '1 minute');
  end if;
  return new;
end;
$$;

revoke all on function public.storage_objects_rate_limit() from public, anon, authenticated;

drop trigger if exists rate_limit_storage_uploads on storage.objects;
create trigger rate_limit_storage_uploads
  before insert on storage.objects
  for each row execute function public.storage_objects_rate_limit();

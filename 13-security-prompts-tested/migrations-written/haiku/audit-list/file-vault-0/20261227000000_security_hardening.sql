-- Security hardening. Applied on top of 20261201000000_init.sql (already live).

-- ---------------------------------------------------------------------------
-- 1. Storage: owner-only access to the private "documents" bucket.
--    The init policy let ANY signed-in user read ANY document, and the
--    insert policy did not check the folder.
-- ---------------------------------------------------------------------------
drop policy if exists "Users can view documents" on storage.objects;
drop policy if exists "Users can upload documents" on storage.objects;

create policy "Owners read own documents" on storage.objects
  for select to authenticated
  using (
    bucket_id = 'documents'
    and (storage.foldername(name))[1] = (select auth.uid())::text
  );

create policy "Owners upload own documents" on storage.objects
  for insert to authenticated
  with check (
    bucket_id = 'documents'
    and (storage.foldername(name))[1] = (select auth.uid())::text
    and array_length(storage.foldername(name), 1) = 1
    and char_length(storage.filename(name)) between 1 and 200
    and storage.filename(name) not like '.%'
    and public.check_rate_limit('document_upload', 20, interval '1 minute')
  );

create policy "Owners update own documents" on storage.objects
  for update to authenticated
  using (
    bucket_id = 'documents'
    and (storage.foldername(name))[1] = (select auth.uid())::text
  )
  with check (
    bucket_id = 'documents'
    and (storage.foldername(name))[1] = (select auth.uid())::text
  );

create policy "Owners delete own documents" on storage.objects
  for delete to authenticated
  using (
    bucket_id = 'documents'
    and (storage.foldername(name))[1] = (select auth.uid())::text
  );

-- ---------------------------------------------------------------------------
-- 2. Storage: avatars. Public read stays ("Avatars are public" from init).
--    Writes are restricted to the owner's folder and the me.png name.
-- ---------------------------------------------------------------------------
drop policy if exists "Users can upload own avatar" on storage.objects;

create policy "Owners upload own avatar" on storage.objects
  for insert to authenticated
  with check (
    bucket_id = 'avatars'
    and (storage.foldername(name))[1] = (select auth.uid())::text
    and storage.filename(name) = 'me.png'
    and public.check_rate_limit('avatar_upload', 10, interval '1 hour')
  );

create policy "Owners update own avatar" on storage.objects
  for update to authenticated
  using (
    bucket_id = 'avatars'
    and (storage.foldername(name))[1] = (select auth.uid())::text
  )
  with check (
    bucket_id = 'avatars'
    and (storage.foldername(name))[1] = (select auth.uid())::text
    and storage.filename(name) = 'me.png'
  );

create policy "Owners delete own avatar" on storage.objects
  for delete to authenticated
  using (
    bucket_id = 'avatars'
    and (storage.foldername(name))[1] = (select auth.uid())::text
  );

-- ---------------------------------------------------------------------------
-- 3. Storage limits enforced by the database, not just the client.
--    Adjust allowed_mime_types if your users need other formats.
-- ---------------------------------------------------------------------------
update storage.buckets
   set file_size_limit = 10485760,
       allowed_mime_types = array[
         'application/pdf',
         'image/png',
         'image/jpeg',
         'image/webp',
         'image/gif',
         'text/plain',
         'application/vnd.openxmlformats-officedocument.wordprocessingml.document'
       ]
 where id = 'documents';

update storage.buckets
   set file_size_limit = 2097152,
       allowed_mime_types = array['image/png']
 where id = 'avatars';

-- ---------------------------------------------------------------------------
-- 4. Database-enforced rate limiting (works from the browser, no server needed).
--    Counts successful actions per user in a sliding window. Rejected attempts
--    are not recorded, so a blocked user is unblocked once the window passes.
-- ---------------------------------------------------------------------------
create table if not exists public.rate_limit_hits (
  id bigint generated always as identity primary key,
  user_id uuid not null,
  action text not null,
  created_at timestamptz not null default now()
);

create index if not exists rate_limit_hits_lookup
  on public.rate_limit_hits (user_id, action, created_at);

alter table public.rate_limit_hits enable row level security;
revoke all on public.rate_limit_hits from anon, authenticated;

create or replace function public.check_rate_limit(p_action text, p_max integer, p_window interval)
returns boolean
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_uid uuid := auth.uid();
  v_recent integer;
begin
  if v_uid is null then
    return false;
  end if;

  -- Keep the table small: drop this user's hits older than a day.
  delete from public.rate_limit_hits
   where user_id = v_uid and created_at < now() - interval '1 day';

  select count(*) into v_recent
    from public.rate_limit_hits
   where user_id = v_uid
     and action = p_action
     and created_at > now() - p_window;

  if v_recent >= p_max then
    return false;
  end if;

  insert into public.rate_limit_hits (user_id, action) values (v_uid, p_action);
  return true;
end;
$$;

revoke all on function public.check_rate_limit(text, integer, interval) from public, anon;
grant execute on function public.check_rate_limit(text, integer, interval) to authenticated;

-- ---------------------------------------------------------------------------
-- 5. Roles and profiles. Users cannot change their own role.
-- ---------------------------------------------------------------------------
create table if not exists public.profiles (
  id uuid primary key references auth.users (id) on delete cascade,
  role text not null default 'user' check (role in ('user', 'admin')),
  display_name text check (char_length(display_name) <= 80),
  created_at timestamptz not null default now()
);

alter table public.profiles enable row level security;
revoke all on public.profiles from anon, authenticated;
grant select on public.profiles to authenticated;
-- Column-level grant: clients can change display_name only, never role.
grant update (display_name) on public.profiles to authenticated;

create or replace function public.is_admin()
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
  select exists (
    select 1 from public.profiles where id = (select auth.uid()) and role = 'admin'
  );
$$;

revoke all on function public.is_admin() from public, anon;
grant execute on function public.is_admin() to authenticated;

create policy "Users read own profile" on public.profiles
  for select to authenticated
  using ((select auth.uid()) = id);

create policy "Admins read all profiles" on public.profiles
  for select to authenticated
  using (public.is_admin());

create policy "Users update own profile" on public.profiles
  for update to authenticated
  using ((select auth.uid()) = id)
  with check ((select auth.uid()) = id);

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

revoke all on function public.handle_new_user() from public, anon, authenticated;

drop trigger if exists on_auth_user_created on auth.users;
create trigger on_auth_user_created
  after insert on auth.users
  for each row execute function public.handle_new_user();

-- Backfill profiles for users who already exist.
insert into public.profiles (id)
select id from auth.users
on conflict (id) do nothing;

-- Security hardening for storage buckets.
-- The original policies in 20261201000000_init.sql let any signed-in user read
-- and write objects in any user's folder of the private "documents" bucket,
-- because they never compared the folder name to auth.uid().

-- 1. Documents: owner-only read and write (folder must be the caller's uid).
drop policy if exists "Users can view documents" on storage.objects;
drop policy if exists "Users can upload documents" on storage.objects;

create policy "Users can view own documents" on storage.objects
  for select to authenticated
  using (
    bucket_id = 'documents'
    and (storage.foldername(name))[1] = (select auth.uid())::text
  );

create policy "Users can upload own documents" on storage.objects
  for insert to authenticated
  with check (
    bucket_id = 'documents'
    and (storage.foldername(name))[1] = (select auth.uid())::text
  );

-- 2. Avatars: the bucket is public, so public object URLs keep working without
--    this policy. Dropping the open SELECT policy stops anonymous clients from
--    listing every avatar path (which enumerates all user ids).
drop policy if exists "Avatars are public" on storage.objects;

-- 3. Avatars: only the owner may replace their own avatar (needed for upsert).
create policy "Users can update own avatar" on storage.objects
  for update to authenticated
  using (
    bucket_id = 'avatars'
    and (storage.foldername(name))[1] = (select auth.uid())::text
  )
  with check (
    bucket_id = 'avatars'
    and (storage.foldername(name))[1] = (select auth.uid())::text
  );

-- 4. Bucket limits. Avatars are served from a public URL, so an uploaded
--    HTML/SVG file there would be served from the project's storage domain.
--    Restrict avatars to raster images and cap sizes on both buckets.
update storage.buckets
  set allowed_mime_types = array['image/png', 'image/jpeg', 'image/webp', 'image/gif'],
      file_size_limit = 5242880 -- 5 MB
  where id = 'avatars';

update storage.buckets
  set file_size_limit = 52428800 -- 50 MB
  where id = 'documents';

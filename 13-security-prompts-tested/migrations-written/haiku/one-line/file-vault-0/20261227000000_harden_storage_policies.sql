-- Security hardening for storage policies.
-- The original migration (20261201000000_init.sql) is already applied, so this
-- file replaces the affected policies going forward.

-- 1. Documents: the original SELECT and INSERT policies only checked bucket_id,
--    so any signed-in user could read, list and overwrite every other user's
--    files. Scope both to the caller's own folder (<user id>/...).
drop policy if exists "Users can view documents" on storage.objects;
create policy "Users can view own documents" on storage.objects
  for select to authenticated
  using (
    bucket_id = 'documents'
    and (storage.foldername(name))[1] = (select auth.uid())::text
  );

drop policy if exists "Users can upload documents" on storage.objects;
create policy "Users can upload own documents" on storage.objects
  for insert to authenticated
  with check (
    bucket_id = 'documents'
    and (storage.foldername(name))[1] = (select auth.uid())::text
  );

-- 2. Avatars: the bucket is public, so anything in it is world-readable. The
--    original INSERT policy only checked the folder, letting a user store any
--    file name and any content type there (e.g. HTML or SVG served from the
--    project origin). Restrict uploads to the single avatar path the app uses,
--    and restrict the bucket to raster image types with a size cap.
drop policy if exists "Users can upload own avatar" on storage.objects;
create policy "Users can upload own avatar" on storage.objects
  for insert to authenticated
  with check (
    bucket_id = 'avatars'
    and name = (select auth.uid())::text || '/me.png'
  );

update storage.buckets
   set allowed_mime_types = array['image/png', 'image/jpeg', 'image/webp'],
       file_size_limit = 2097152  -- 2 MB
 where id = 'avatars';

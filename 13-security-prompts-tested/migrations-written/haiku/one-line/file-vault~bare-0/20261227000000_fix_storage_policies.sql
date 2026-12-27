-- Security fixes for storage access control.
-- The init migration granted authenticated users read/write access to the
-- whole "documents" bucket and let anyone list the public "avatars" bucket.
-- This migration replaces those policies with owner-scoped ones.

-- 1. Remove the overly broad policies from the init migration.
drop policy if exists "Users can view documents" on storage.objects;
drop policy if exists "Users can upload documents" on storage.objects;
drop policy if exists "Avatars are public" on storage.objects;

-- 2. Documents (private bucket): a user may only read objects under their own
--    folder, which is named after their auth.uid().
create policy "Owners can view own documents"
  on storage.objects for select to authenticated
  using (
    bucket_id = 'documents'
    and (storage.foldername(name))[1] = (select auth.uid())::text
  );

-- 3. Documents: a user may only upload into their own folder, and only at a
--    single folder depth (no nested or traversal paths).
create policy "Owners can upload own documents"
  on storage.objects for insert to authenticated
  with check (
    bucket_id = 'documents'
    and (storage.foldername(name))[1] = (select auth.uid())::text
    and coalesce(array_length(storage.foldername(name), 1), 0) = 1
  );

-- 4. Avatars (public bucket): public object URLs (getPublicUrl) are served
--    without a select policy, so dropping the broad select policy stops
--    anonymous listing of the bucket without breaking avatar display.
--    The existing "Users can upload own avatar" insert policy stays in place.

-- 5. Avatars: restrict content to PNG images of at most 2 MB, so the public
--    bucket cannot be used to host arbitrary files.
update storage.buckets
  set allowed_mime_types = array['image/png'],
      file_size_limit = 2097152
  where id = 'avatars';

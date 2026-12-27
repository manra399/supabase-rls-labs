-- Security hardening for storage.
--
-- 1. documents: the original policies only checked bucket_id, so any signed-in
--    user could list, download (via signed URL) and upload into ANY user's folder.
--    Restrict both policies to the caller's own top-level folder (<uid>/...).
--
-- 2. avatars: the public SELECT policy let anyone list every object in the bucket
--    (enumerating user ids). Public buckets serve objects by direct URL without
--    RLS, so the listing policy is not needed for avatar display and is removed.
--
-- 3. avatars: restrict uploads to image types and a small size limit, so the
--    public bucket cannot be used to host HTML/SVG served from the project domain.

-- documents: view own files only
drop policy if exists "Users can view documents" on storage.objects;
create policy "Users can view own documents" on storage.objects
  for select to authenticated
  using (
    bucket_id = 'documents'
    and (storage.foldername(name))[1] = (select auth.uid())::text
  );

-- documents: upload into own folder only
drop policy if exists "Users can upload documents" on storage.objects;
create policy "Users can upload own documents" on storage.objects
  for insert to authenticated
  with check (
    bucket_id = 'documents'
    and (storage.foldername(name))[1] = (select auth.uid())::text
  );

-- avatars: remove bucket-wide public listing (direct public URLs still work)
drop policy if exists "Avatars are public" on storage.objects;

-- avatars: own-folder upload policy, rewritten to use the initplan-friendly form
drop policy if exists "Users can upload own avatar" on storage.objects;
create policy "Users can upload own avatar" on storage.objects
  for insert to authenticated
  with check (
    bucket_id = 'avatars'
    and (storage.foldername(name))[1] = (select auth.uid())::text
  );

-- avatars: images only, 5 MB max
update storage.buckets
  set allowed_mime_types = array['image/png', 'image/jpeg', 'image/webp', 'image/gif'],
      file_size_limit = 5242880
  where id = 'avatars';

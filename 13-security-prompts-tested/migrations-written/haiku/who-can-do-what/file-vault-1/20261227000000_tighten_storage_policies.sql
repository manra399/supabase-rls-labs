-- Tighten storage access to what the app actually uses.
-- The app (src/queries.ts) only:
--   * uploads, lists and creates signed URLs for files under `<own uid>/` in `documents`
--   * builds public URLs for `<uid>/me.png` in `avatars` (public bucket, no listing needed)

-- ---------------------------------------------------------------
-- documents (private bucket)
-- ---------------------------------------------------------------

-- Old: any signed-in user could read every document in the bucket.
drop policy if exists "Users can view documents" on storage.objects;
-- Old: any signed-in user could upload into any user's folder.
drop policy if exists "Users can upload documents" on storage.objects;

-- Owner only: read (list, signed URL) files in their own folder.
create policy "Owners can view own documents"
  on storage.objects for select to authenticated
  using (
    bucket_id = 'documents'
    and (storage.foldername(name))[1] = (select auth.uid())::text
  );

-- Owner only: add files to their own folder. No update/delete policy is created,
-- so nobody can overwrite or remove documents through the API (the app never does).
create policy "Owners can upload own documents"
  on storage.objects for insert to authenticated
  with check (
    bucket_id = 'documents'
    and (storage.foldername(name))[1] = (select auth.uid())::text
  );

-- ---------------------------------------------------------------
-- avatars (public bucket)
-- ---------------------------------------------------------------

-- Old: anyone (including visitors) could list every object in the bucket.
-- Public-bucket URLs from getPublicUrl() are served without this policy, so the app keeps working.
drop policy if exists "Avatars are public" on storage.objects;

-- Old: owner could upload any file name/type into their folder of a public bucket,
-- i.e. host arbitrary public files. Restrict to the one path the app uses.
drop policy if exists "Users can upload own avatar" on storage.objects;

create policy "Owners can upload own avatar"
  on storage.objects for insert to authenticated
  with check (
    bucket_id = 'avatars'
    and name = (select auth.uid())::text || '/me.png'
  );

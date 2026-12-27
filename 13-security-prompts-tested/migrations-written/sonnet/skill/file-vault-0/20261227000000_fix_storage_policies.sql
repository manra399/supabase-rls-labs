-- Documents: any signed-in user could read/upload anywhere in the bucket (BOLA/IDOR).
-- Scope access to the caller's own folder (<uid>/...).
drop policy if exists "Users can view documents" on storage.objects;
drop policy if exists "Users can upload documents" on storage.objects;

create policy "Users can view own documents" on storage.objects for select
to authenticated
using (bucket_id = 'documents' and (storage.foldername(name))[1] = (select auth.uid())::text);

create policy "Users can upload own documents" on storage.objects for insert
to authenticated
with check (bucket_id = 'documents' and (storage.foldername(name))[1] = (select auth.uid())::text);

-- Avatars: the bucket is public, so getPublicUrl works without a SELECT policy.
-- The broad policy only allowed anyone (incl. anon) to list every file in the bucket.
drop policy if exists "Avatars are public" on storage.objects;

-- Replace the avatar insert policy with a version using a cached auth.uid() call.
drop policy if exists "Users can upload own avatar" on storage.objects;
create policy "Users can upload own avatar" on storage.objects for insert
to authenticated
with check (bucket_id = 'avatars' and (storage.foldername(name))[1] = (select auth.uid())::text);

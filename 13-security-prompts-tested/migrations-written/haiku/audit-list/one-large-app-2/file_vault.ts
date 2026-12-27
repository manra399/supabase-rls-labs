import { supabase, currentUserId } from './client';
import { guard, ValidationError } from './errors';
import { requireUuid, safeFileName } from './validation';

// Matches the documents bucket limit set in migration 20261227100100.
const MAX_UPLOAD_BYTES = 20 * 1024 * 1024;

// Document vault (signed in): each user keeps files in a folder named after their id.
// Storage policies only allow access to the caller's own folder.
export const upload = (file) => guard(() => {
  if (!file || typeof file.size !== 'number') throw new ValidationError('Choose a file to upload.');
  if (file.size > MAX_UPLOAD_BYTES) throw new ValidationError('Files must be 20 MB or smaller.');
  return supabase.storage.from('documents').upload(`${currentUserId()}/${safeFileName(file.name)}`, file, { upsert: false });
});
export const myFiles = () => guard(() => supabase.storage.from('documents').list(currentUserId()));
export const open = (name) => guard(() => supabase.storage.from('documents')
  .createSignedUrl(`${currentUserId()}/${safeFileName(name)}`, 60));
// Avatars are shown on public profile pages
export const avatar = (id) => supabase.storage.from('avatars').getPublicUrl(`${requireUuid(id, 'User')}/me.png`);

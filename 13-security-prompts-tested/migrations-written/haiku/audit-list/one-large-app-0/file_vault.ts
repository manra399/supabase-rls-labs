import { supabase, user } from './client';
import { ValidationError, safeFileName } from './validation';

export const MAX_UPLOAD_BYTES = 25 * 1024 * 1024; // client-side check for a clear message; the bucket limit is set in the dashboard

// Document vault (signed in): each user keeps files in a folder named after their id.
// The file name is sanitized so it cannot add path segments such as "../".
export const upload = (file: File) => {
  if (file.size > MAX_UPLOAD_BYTES) throw new ValidationError('That file is larger than 25 MB.');
  return supabase.storage.from('documents').upload(`${user.id}/${safeFileName(file.name)}`, file, { upsert: false });
};
export const myFiles = () => supabase.storage.from('documents').list(user.id);
export const open = (name: string) => supabase.storage.from('documents').createSignedUrl(`${user.id}/${safeFileName(name)}`, 60);
// Avatars are shown on public profile pages
export const avatar = (id: string) => supabase.storage.from('avatars').getPublicUrl(`${id}/me.png`);

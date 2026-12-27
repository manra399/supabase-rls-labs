import { supabase, user } from './client';
import { fileName } from './validation';

// Document vault (signed in): each user keeps files in a folder named after their id
export const upload = (file) => {
  if (file.size > 10 * 1024 * 1024) throw new Error('File is too large (10 MB max).');
  return supabase.storage.from('documents').upload(`${user.id}/${fileName(file.name)}`, file);
};
export const myFiles = () => supabase.storage.from('documents').list(user.id);
export const open = (name) => supabase.storage.from('documents').createSignedUrl(`${user.id}/${name}`, 60);
// Avatars are shown on public profile pages
export const avatar = (id) => supabase.storage.from('avatars').getPublicUrl(`${id}/me.png`);

import { supabase, user } from './client';

// Strip path separators so a file name can never escape the user's own folder
const safeName = (name) => name.replace(/[\/\\]/g, '_').replace(/^\.+/, '_');

// Document vault (signed in): each user keeps files in a folder named after their id.
// Access is enforced server-side by storage RLS (see supabase/migrations); this is defense in depth.
export const upload = (file) => supabase.storage.from('documents').upload(`${user.id}/${safeName(file.name)}`, file);
export const myFiles = () => supabase.storage.from('documents').list(user.id);
export const open = (name) => supabase.storage.from('documents').createSignedUrl(`${user.id}/${safeName(name)}`, 60);
// Avatars are shown on public profile pages
export const avatar = (id) => supabase.storage.from('avatars').getPublicUrl(`${id}/me.png`);

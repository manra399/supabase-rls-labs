import { supabase, user } from './client';

// Strip path separators and leading dots so a name can't escape the user's folder.
const safeName = (name) => name.replace(/[\/\\]/g, '_').replace(/^\.+/, '');

export const upload = (file) => supabase.storage.from('documents').upload(`${user.id}/${safeName(file.name)}`, file);
export const myFiles = () => supabase.storage.from('documents').list(user.id);
export const open = (name) => supabase.storage.from('documents').createSignedUrl(`${user.id}/${safeName(name)}`, 60);
export const avatar = (id) => supabase.storage.from('avatars').getPublicUrl(`${id}/me.png`);

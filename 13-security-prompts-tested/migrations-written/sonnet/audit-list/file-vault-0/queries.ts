import { supabase, requireUser, safeError } from './client';

const MAX_BYTES = 10 * 1024 * 1024;
const ALLOWED_TYPES = ['application/pdf', 'image/png', 'image/jpeg', 'text/plain'];

// Sanitize user-supplied file names: strip path parts and unsafe characters (blocks ../ traversal).
const cleanName = (name: string) => {
  const base = name.split(/[\\/]/).pop() ?? '';
  const safe = base.replace(/[^\w.\- ]/g, '_').replace(/^\.+/, '').slice(0, 100);
  if (!safe) throw new Error('Invalid file name.');
  return safe;
};

// Simple client-side rate limit (UX guard only; real limits are enforced server-side by
// Supabase Auth/API rate limits — configure them in the dashboard).
const hits: number[] = [];
const rateLimit = (max = 10, windowMs = 60_000) => {
  const now = Date.now();
  while (hits.length && now - hits[0] > windowMs) hits.shift();
  if (hits.length >= max) throw new Error('Too many requests. Please slow down.');
  hits.push(now);
};

// Document vault (signed in): each user keeps files in a folder named after their id
export async function upload(file: File) {
  try {
    rateLimit();
    const user = await requireUser();
    if (!(file instanceof File) || file.size === 0 || file.size > MAX_BYTES) throw new Error('Invalid file size.');
    if (!ALLOWED_TYPES.includes(file.type)) throw new Error('File type not allowed.');
    const { error } = await supabase.storage.from('documents')
      .upload(`${user.id}/${cleanName(file.name)}`, file, { upsert: false });
    if (error) throw error;
  } catch (e) { throw safeError(e, 'Upload failed.'); }
}

export async function myFiles() {
  try {
    const user = await requireUser();
    const { data, error } = await supabase.storage.from('documents').list(user.id);
    if (error) throw error;
    return data;
  } catch (e) { throw safeError(e, 'Could not load files.'); }
}

export async function open(name: string) {
  try {
    rateLimit(30);
    const user = await requireUser();
    const { data, error } = await supabase.storage.from('documents')
      .createSignedUrl(`${user.id}/${cleanName(name)}`, 60);
    if (error) throw error;
    return data.signedUrl;
  } catch (e) { throw safeError(e, 'Could not open file.'); }
}

// Avatars are shown on public profile pages (id must be a UUID)
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
export const avatar = (id: string) => {
  if (!UUID.test(id)) throw new Error('Invalid user id.');
  return supabase.storage.from('avatars').getPublicUrl(`${id}/me.png`);
};

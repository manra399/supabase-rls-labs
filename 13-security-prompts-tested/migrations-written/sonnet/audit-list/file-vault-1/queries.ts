import { supabase, requireUser } from './client';

const MAX_BYTES = 10 * 1024 * 1024;
const ALLOWED_TYPES = ['application/pdf', 'image/png', 'image/jpeg', 'text/plain'];
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

// Strip path components and unsafe characters so names can't escape the user's folder.
const safeName = (name: string) => {
  const base = String(name).split(/[\\/]/).pop() ?? '';
  const clean = base.replace(/[^\w.\- ]/g, '_').replace(/^\.+/, '').slice(0, 100);
  if (!clean) throw new Error('Invalid file name.');
  return clean;
};

// Generic message for users; details stay in the console only in dev.
const fail = (err: unknown, msg: string): never => {
  if (import.meta.env.DEV) console.error(err);
  throw new Error(msg);
};

// Simple client-side throttle (UX only; real limits must be enforced server-side / in Supabase Auth settings).
const last: Record<string, number[]> = {};
const throttle = (key: string, max: number, windowMs: number) => {
  const now = Date.now();
  const hits = (last[key] ??= []).filter((t) => now - t < windowMs);
  if (hits.length >= max) throw new Error('Too many requests. Please wait a moment.');
  hits.push(now);
  last[key] = hits;
};

// Document vault (signed in): each user keeps files in a folder named after their id
export async function upload(file: File) {
  throttle('upload', 10, 60_000);
  const user = await requireUser();
  if (!(file instanceof File)) throw new Error('Invalid file.');
  if (file.size > MAX_BYTES) throw new Error('File is too large (max 10 MB).');
  if (!ALLOWED_TYPES.includes(file.type)) throw new Error('File type not allowed.');
  const { data, error } = await supabase.storage.from('documents')
    .upload(`${user.id}/${safeName(file.name)}`, file, { upsert: false, contentType: file.type });
  if (error) fail(error, 'Upload failed.');
  return data;
}

export async function myFiles() {
  const user = await requireUser();
  const { data, error } = await supabase.storage.from('documents').list(user.id);
  if (error) fail(error, 'Could not load your files.');
  return data;
}

export async function open(name: string) {
  throttle('open', 30, 60_000);
  const user = await requireUser();
  const { data, error } = await supabase.storage.from('documents')
    .createSignedUrl(`${user.id}/${safeName(name)}`, 60);
  if (error) fail(error, 'Could not open the file.');
  return data;
}

// Avatars are shown on public profile pages
export const avatar = (id: string) => {
  if (!UUID.test(id)) throw new Error('Invalid user id.');
  return supabase.storage.from('avatars').getPublicUrl(`${id}/me.png`);
};

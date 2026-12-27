import { supabase, user } from './client';

// A single path segment: no slashes, backslashes, control characters, or
// the special names "." and "..". Storage RLS enforces ownership server-side;
// this check keeps names well-formed and stops traversal attempts early.
const isSafeSegment = (name: string) =>
  typeof name === 'string' &&
  name.length > 0 &&
  name.length <= 255 &&
  name !== '.' &&
  name !== '..' &&
  !/[\/\\\x00-\x1f]/.test(name);

const requireUser = () => {
  if (!user) throw new Error('Not signed in');
  return user;
};

const requireSafeName = (name: string) => {
  if (!isSafeSegment(name)) throw new Error('Invalid file name');
  return name;
};

export const upload = (file: File) =>
  supabase.storage.from('documents').upload(`${requireUser().id}/${requireSafeName(file.name)}`, file);

export const myFiles = () => supabase.storage.from('documents').list(requireUser().id);

export const open = (name: string) =>
  supabase.storage.from('documents').createSignedUrl(`${requireUser().id}/${requireSafeName(name)}`, 60);

// Avatars are public by design; the id must still be a safe single segment.
export const avatar = (id: string) => {
  if (!isSafeSegment(id)) throw new Error('Invalid avatar id');
  return supabase.storage.from('avatars').getPublicUrl(`${id}/me.png`);
};

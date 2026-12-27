import { supabase } from './client';
import { currentUser } from './auth';
import { toAppError, UserFacingError } from './errors';
import { assertSafeObjectName, sanitizeFileName, ValidationError } from './validation';

// Access control is enforced by the storage policies in
// supabase/migrations/20261227000000_security_hardening.sql. The checks here only
// give users early, friendly feedback.

const DOCUMENTS = 'documents';
const AVATARS = 'avatars';
const MAX_UPLOAD_BYTES = 10 * 1024 * 1024;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

async function requireUserId(): Promise<string> {
  const user = await currentUser();
  if (!user) throw new UserFacingError('Please sign in to continue.');
  return user.id;
}

// Document vault: each user keeps files in a folder named after their id.
export async function upload(file: File): Promise<string> {
  const userId = await requireUserId();
  if (file.size === 0 || file.size > MAX_UPLOAD_BYTES) {
    throw new ValidationError('Files must be between 1 byte and 10 MB.');
  }
  const name = sanitizeFileName(file.name);
  const { data, error } = await supabase.storage
    .from(DOCUMENTS)
    .upload(`${userId}/${name}`, file, { upsert: false });
  if (error) {
    throw toAppError(
      error,
      'Upload failed. Check the file type and size, or wait a moment and try again.',
    );
  }
  return data.path;
}

export async function myFiles() {
  const userId = await requireUserId();
  const { data, error } = await supabase.storage
    .from(DOCUMENTS)
    .list(userId, { limit: 100, sortBy: { column: 'name', order: 'asc' } });
  if (error) throw toAppError(error);
  return data;
}

/** Returns a signed URL valid for 60 seconds. */
export async function open(name: string): Promise<string> {
  const userId = await requireUserId();
  assertSafeObjectName(name);
  const { data, error } = await supabase.storage
    .from(DOCUMENTS)
    .createSignedUrl(`${userId}/${name}`, 60);
  if (error) throw toAppError(error);
  return data.signedUrl;
}

// Avatars are public by design (shown on profile pages).
export function avatar(id: string): string {
  if (!UUID_RE.test(id)) throw new ValidationError('Invalid profile id.');
  const { data } = supabase.storage.from(AVATARS).getPublicUrl(`${id}/me.png`);
  return data.publicUrl;
}

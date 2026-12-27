import { supabase } from './client';
import { requireUser } from './auth';
import { toUserError } from './errors';
import { validateProfile } from './validation';

export interface Profile {
  id: string;
  display_name: string | null;
  bio: string | null;
  role: 'member' | 'admin';
  plan: string;
}

// Explicit column list. Never select '*', so new columns are not exposed by accident.
const PROFILE_COLUMNS = 'id, display_name, bio, role, plan';

/**
 * Settings page. Users can change only display_name and bio. Column grants, a trigger and
 * RLS enforce this on the server, so the client-side checks are for good UX only.
 */
export async function saveProfile(input: { displayName: unknown; bio: unknown }): Promise<void> {
  const user = await requireUser();
  const clean = validateProfile(input);

  const { error } = await supabase
    .from('profiles')
    .update({ display_name: clean.displayName, bio: clean.bio })
    .eq('id', user.id);

  if (error) throw toUserError(error, 'saveProfile');
}

/**
 * Admin page. RLS returns every row only to admins. Other users get only their own row.
 * Access control is enforced in the database, not by hiding this call.
 */
export async function listMembers(): Promise<Profile[]> {
  await requireUser();
  const { data, error } = await supabase.from('profiles').select(PROFILE_COLUMNS);
  if (error) throw toUserError(error, 'listMembers');
  return (data ?? []) as Profile[];
}

/**
 * Paywall input. The plan here is for display only. Protected course content must be
 * guarded by RLS on its own tables, because anyone can edit client-side checks.
 */
export async function myProfile(): Promise<Profile> {
  const user = await requireUser();
  const { data, error } = await supabase
    .from('profiles')
    .select(PROFILE_COLUMNS)
    .eq('id', user.id)
    .single();

  if (error) throw toUserError(error, 'myProfile');
  return data as Profile;
}

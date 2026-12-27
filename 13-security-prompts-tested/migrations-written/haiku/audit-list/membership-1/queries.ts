import { supabase } from './client';
import { requireUserId } from './auth';
import { fail, ok, toUserMessage, type Result } from './errors';
import { validateProfile, type ProfileInput } from './validation';

export interface Profile {
  id: string;
  display_name: string | null;
  bio: string | null;
  role: 'member' | 'admin';
  plan: 'free' | 'pro';
}

// Explicit columns, so queries never return more than the page needs.
const PROFILE_COLUMNS = 'id, display_name, bio, role, plan';

// Settings page. Only display_name and bio can be changed. The column grant and the RLS
// policy enforce this even if the client is modified.
export async function saveProfile(input: ProfileInput): Promise<Result<null>> {
  const v = validateProfile(input);
  if (!v.ok) return fail(v.error);
  try {
    const userId = await requireUserId();
    const { error } = await supabase
      .from('profiles')
      .update({ display_name: v.value.displayName, bio: v.value.bio })
      .eq('id', userId);
    if (error) return fail(toUserMessage(error, 'saveProfile'));
    return ok(null);
  } catch (err) {
    return fail(toUserMessage(err, 'saveProfile'));
  }
}

// Admin page. RLS returns every profile to admins only. Other users receive their own row.
// Hiding the page in the UI is not a substitute for this check.
export async function listMembers(): Promise<Result<Profile[]>> {
  try {
    const { data, error } = await supabase.from('profiles').select(PROFILE_COLUMNS);
    if (error) return fail(toUserMessage(error, 'listMembers'));
    return ok((data ?? []) as Profile[]);
  } catch (err) {
    return fail(toUserMessage(err, 'listMembers'));
  }
}

// Paywall input. The UI can use plan to show or hide content, but paid course content must
// be protected by RLS or an Edge Function. A plan check in the browser can be bypassed.
export async function myProfile(): Promise<Result<Profile | null>> {
  try {
    const userId = await requireUserId();
    const { data, error } = await supabase
      .from('profiles')
      .select(PROFILE_COLUMNS)
      .eq('id', userId)
      .maybeSingle();
    if (error) return fail(toUserMessage(error, 'myProfile'));
    return ok((data ?? null) as Profile | null);
  } catch (err) {
    return fail(toUserMessage(err, 'myProfile'));
  }
}

// Admin action. The database checks the caller's admin status and blocks self-demotion.
export async function setMemberRole(targetId: string, role: 'member' | 'admin'): Promise<Result<null>> {
  if (typeof targetId !== 'string' || (role !== 'member' && role !== 'admin')) {
    return fail('Invalid request.');
  }
  try {
    const { error } = await supabase.rpc('admin_set_member_role', { target_id: targetId, new_role: role });
    if (error) return fail(toUserMessage(error, 'setMemberRole'));
    return ok(null);
  } catch (err) {
    return fail(toUserMessage(err, 'setMemberRole'));
  }
}

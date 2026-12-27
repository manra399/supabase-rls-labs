import { supabase, getCurrentUser } from './client';
import { validateLead } from './validation';
import { toUserError, UserFacingError } from './errors';

// Contact form (signed out). Validated here for UX and again in the database
// (constraints + rate-limit trigger), which is the real enforcement.
const SUBMIT_COOLDOWN_MS = 5000;
let lastSubmitAt = 0;

export async function submitLead(raw: Record<string, unknown>): Promise<void> {
  if (Date.now() - lastSubmitAt < SUBMIT_COOLDOWN_MS) {
    throw new UserFacingError('Please wait a moment before submitting again.');
  }
  let lead;
  try {
    lead = validateLead(raw);
  } catch (err) {
    throw toUserError(err);
  }
  lastSubmitAt = Date.now();
  const { error } = await supabase.from('leads').insert(lead);
  if (error) throw toUserError(error);
}

// Staff dashboard. Customers have accounts too; this is a UI convenience only.
// The real access control is the RLS policy "Only staff can read leads".
export async function isStaff(): Promise<boolean> {
  const user = await getCurrentUser();
  if (!user) return false;
  const { data, error } = await supabase
    .from('staff')
    .select('user_id')
    .eq('user_id', user.id)
    .maybeSingle();
  if (error) return false;
  return !!data;
}

// Staff only (enforced by RLS). Explicit columns and a cap keep responses small.
export async function listLeads() {
  const { data, error } = await supabase
    .from('leads')
    .select('id, name, email, message, created_at')
    .order('created_at', { ascending: false })
    .limit(500);
  if (error) throw toUserError(error);
  return data ?? [];
}

// integrations is read only by the send-mail Edge Function with the service role key.
// It is not reachable from the browser at all (RLS on, no policies, no grants).

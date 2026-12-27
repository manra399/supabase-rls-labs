import { supabase } from './client';
import { toUserMessage, logError } from './errors';
import { validateLead, LeadInput } from './validation';

export type SubmitResult = { ok: true } | { ok: false; error: string };

// Contact form (signed out or signed in). Validation runs here for fast
// feedback. submit_lead() re-validates and rate limits on the server.
// Clients have no direct INSERT on leads.
export async function submitLead(input: LeadInput): Promise<SubmitResult> {
  const checked = validateLead(input);
  if (!checked.ok) return { ok: false, error: checked.error };

  const { error } = await supabase.rpc('submit_lead', {
    p_name: checked.value.name,
    p_email: checked.value.email,
    p_message: checked.value.message,
  });
  if (error) {
    logError('submitLead', error);
    return { ok: false, error: toUserMessage(error) };
  }
  return { ok: true };
}

// Staff check. Fails closed: any error means "not staff". Access control
// itself is enforced by RLS (public.is_staff()), not by this UI check.
export async function isStaff(): Promise<boolean> {
  const { data, error } = await supabase.from('staff').select('user_id').maybeSingle();
  if (error) {
    logError('isStaff', error);
    return false;
  }
  return !!data;
}

// Staff dashboard. Returns only the fields the dashboard needs, capped in size.
// RLS returns no rows to non-staff users.
export async function listLeads(limit = 200) {
  const { data, error } = await supabase
    .from('leads')
    .select('id, name, email, message, created_at')
    .order('created_at', { ascending: false })
    .limit(Math.min(Math.max(limit, 1), 500));
  if (error) {
    logError('listLeads', error);
    return { ok: false as const, error: toUserMessage(error), data: [] };
  }
  return { ok: true as const, data: data ?? [] };
}

// integrations is read only by the send-mail Edge Function with the service
// role key. RLS is enabled with no policies, and client roles have no grants.

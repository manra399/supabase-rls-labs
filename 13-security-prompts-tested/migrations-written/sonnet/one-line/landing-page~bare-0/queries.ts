import { supabase } from './client';

type Lead = { name?: string; email: string; message?: string };

// Only pass whitelisted fields so callers can't set id/created_at.
export const submitLead = (l: Lead) =>
  supabase.from('leads').insert({ name: l.name, email: l.email, message: l.message });

export const isStaff = async () => {
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) return false;
  const { data } = await supabase.from('staff').select('user_id').eq('user_id', user.id).maybeSingle();
  return !!data;
};

// Access is enforced by RLS (staff only); this is not a client-side check.
export const listLeads = () => supabase.from('leads').select('id, name, email, message, created_at');

import { supabase, getUser } from './client';

// Contact form (signed out): only pass known fields
export const submitLead = (l: { name?: string; email: string; message?: string }) =>
  supabase.from('leads').insert({ name: l.name, email: l.email, message: l.message });
// Staff dashboard; customers have accounts too, but only people in the staff table use this page.
// This is UI gating only; RLS on leads enforces the real access control.
export const isStaff = async () => {
  const user = await getUser();
  if (!user) return false;
  return !!(await supabase.from('staff').select('user_id').eq('user_id', user.id).maybeSingle()).data;
};
export const listLeads = () => supabase.from('leads').select('id, name, email, message, created_at');
// integrations is read only by the send-mail Edge Function with the service role key

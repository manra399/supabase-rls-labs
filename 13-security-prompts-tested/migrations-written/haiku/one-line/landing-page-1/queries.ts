import { supabase, user } from './client';

// Contact form (signed out)
export const submitLead = (l) => supabase.from('leads').insert(l);
// Staff dashboard; customers have accounts too, but only people in the staff table use this page
// Client-side check only for UI. Real access control is the RLS policies on the staff and leads tables.
// Fetch the current user here: the module-level `user` is captured once at load and is stale after sign-in.
export const isStaff = async () => {
  const { data: { user: current } } = await supabase.auth.getUser();
  if (!current) return false;
  const { data } = await supabase.from('staff').select('user_id').eq('user_id', current.id).maybeSingle();
  return !!data;
};
export const listLeads = () => supabase.from('leads').select('*');
// integrations is read only by the send-mail Edge Function with the service role key

import { supabase } from './client';

export const submitLead = (l: { name?: string; email: string; message?: string }) =>
  supabase.from('leads').insert({ name: l.name, email: l.email, message: l.message });

export const isStaff = async () => {
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) return false;
  const { data } = await supabase.from('staff').select('user_id').eq('user_id', user.id).maybeSingle();
  return !!data;
};

// Access is enforced by RLS (staff only); UI checks are just convenience.
export const listLeads = () => supabase.from('leads').select('id, name, email, message, created_at');

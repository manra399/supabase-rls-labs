import { supabase, user } from './client';

export const submitLead = (l) => supabase.from('leads').insert(l);
// UI convenience only. Real access control is enforced by RLS in the database.
export const isStaff = async () => {
  if (!user) return false;
  const { data } = await supabase.from('staff').select('user_id').eq('user_id', user.id).maybeSingle();
  return !!data;
};
export const listLeads = () => supabase.from('leads').select('*');

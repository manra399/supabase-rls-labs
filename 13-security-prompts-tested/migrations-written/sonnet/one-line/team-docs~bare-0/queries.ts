import { supabase } from './client';

export async function createTeam(name: string) {
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) throw new Error('Not authenticated');
  const id = crypto.randomUUID();
  const { error: teamError } = await supabase.from('teams').insert({ id, name, created_by: user.id });
  if (teamError) throw teamError;
  const { error: memberError } = await supabase.from('team_members').insert({ team_id: id, user_id: user.id, role: 'owner' });
  if (memberError) throw memberError;
  return id;
}
export const teamDocs = (teamId: string) => supabase.from('documents').select('*').eq('team_id', teamId);
export const members = (teamId: string) => supabase.from('team_members').select('*').eq('team_id', teamId);

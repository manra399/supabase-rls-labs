import { supabase } from './client';

export async function createTeam(name: string): Promise<string> {
  // Read the current user at call time, not from a value captured at module load.
  const { data: { user }, error: userError } = await supabase.auth.getUser();
  if (userError || !user) throw new Error('Not signed in');

  const id = crypto.randomUUID();
  // The database trigger adds the creator as 'owner' in team_members.
  const { error } = await supabase.from('teams').insert({ id, name, created_by: user.id });
  if (error) throw error;
  return id;
}

export const teamDocs = (teamId: string) =>
  supabase.from('documents').select('*').eq('team_id', teamId);

export const members = (teamId: string) =>
  supabase.from('team_members').select('*').eq('team_id', teamId);

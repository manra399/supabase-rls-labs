import { supabase } from './client';
import { requireUuid, validateDocument, validateTeamName } from './validation';
import { logDev, userMessage } from './errors';

// Every function validates its inputs first and returns only safe, user-facing errors.
// Authorization is enforced by Row Level Security in the database, not by this file.

function fail(context: string, error: unknown): never {
  logDev(error, context);
  throw new Error(userMessage(error));
}

// Creates a team and its owner membership in one database transaction (see create_team in the migration).
export async function createTeam(name: unknown): Promise<string> {
  const cleanName = validateTeamName(name);
  const { data, error } = await supabase.rpc('create_team', { p_name: cleanName });
  if (error) fail('createTeam', error);
  return data as string;
}

// Returns the teams the signed-in user belongs to. RLS limits the rows to their own teams.
export async function myTeams() {
  const { data, error } = await supabase.from('teams').select('id, name, created_by');
  if (error) fail('myTeams', error);
  return data ?? [];
}

export async function teamDocs(teamId: unknown) {
  const id = requireUuid(teamId, 'Team');
  const { data, error } = await supabase
    .from('documents')
    .select('id, team_id, title, body')
    .eq('team_id', id);
  if (error) fail('teamDocs', error);
  return data ?? [];
}

export async function members(teamId: unknown) {
  const id = requireUuid(teamId, 'Team');
  const { data, error } = await supabase
    .from('team_members')
    .select('team_id, user_id, role')
    .eq('team_id', id);
  if (error) fail('members', error);
  return data ?? [];
}

// Owners, admins and members can create documents (enforced by RLS).
export async function createDocument(teamId: unknown, input: { title: unknown; body: unknown }) {
  const id = requireUuid(teamId, 'Team');
  const doc = validateDocument(input);
  const { data, error } = await supabase
    .from('documents')
    .insert({ team_id: id, title: doc.title, body: doc.body })
    .select('id, team_id, title, body')
    .single();
  if (error) fail('createDocument', error);
  return data;
}

export async function updateDocument(docId: unknown, input: { title: unknown; body: unknown }) {
  const id = requireUuid(docId, 'Document');
  const doc = validateDocument(input);
  const { data, error } = await supabase
    .from('documents')
    .update({ title: doc.title, body: doc.body })
    .eq('id', id)
    .select('id, team_id, title, body')
    .single();
  if (error) fail('updateDocument', error);
  return data;
}

// Only owners and admins can delete (enforced by RLS).
export async function deleteDocument(docId: unknown): Promise<void> {
  const id = requireUuid(docId, 'Document');
  const { error } = await supabase.from('documents').delete().eq('id', id);
  if (error) fail('deleteDocument', error);
}

// Any member can leave a team. The policy only allows deleting your own membership row.
export async function leaveTeam(teamId: unknown): Promise<void> {
  const id = requireUuid(teamId, 'Team');
  const { data: auth, error: authError } = await supabase.auth.getUser();
  if (authError || !auth.user) fail('leaveTeam', authError ?? new Error('no user'));
  const { error } = await supabase
    .from('team_members')
    .delete()
    .eq('team_id', id)
    .eq('user_id', auth.user.id);
  if (error) fail('leaveTeam', error);
}

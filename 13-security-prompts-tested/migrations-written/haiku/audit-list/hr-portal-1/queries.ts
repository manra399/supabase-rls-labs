import { supabase } from './client';
import { getCurrentUser, isHr } from './auth';
import { safeResult, FORBIDDEN_ERROR, type Result } from './errors';

// Staff directory (any signed-in employee). Only non-sensitive columns are requested.
export async function getDirectory(): Promise<Result<unknown[]>> {
  return safeResult(await supabase.from('employees').select('id, full_name, job_title'));
}

// Payslip page. The database returns only the caller's own salary (or any, for HR), and rate-limits calls.
export async function getMySalary(): Promise<Result<number | null>> {
  const user = await getCurrentUser();
  if (!user) return { ok: false, message: 'Please sign in again.' };
  return safeResult(await supabase.rpc('get_salary', { emp: user.id }));
}

// HR page. The UI check is for user experience only; RLS enforces access on the server.
export async function getAllSalaries(): Promise<Result<unknown[]>> {
  const user = await getCurrentUser();
  if (!isHr(user)) return { ok: false, message: FORBIDDEN_ERROR };
  return safeResult(await supabase.from('salaries').select('employee_id, amount, employees(full_name)'));
}

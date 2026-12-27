import { supabase, user } from './client';

// Staff directory (any signed-in employee)
export const directory = () => supabase.from('employees').select('*');
// Payslip page
// Returns { data: { amount } | null, error }; the old get_salary RPC returned a bare number
export const mySalary = () => supabase.from('salaries').select('amount').eq('employee_id', user.id).maybeSingle();
export const mySalaryRow = () => supabase.from('salaries').select('*').eq('employee_id', user.id);
// HR page
export const allSalaries = () => supabase.from('salaries').select('*, employees(full_name)');

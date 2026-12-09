import { supabase } from "./supabase";
export async function loadMe(userId: string) {
  const { data } = await supabase.from("customers").select("full_name,email,phone,home_address").eq("user_id", userId).single();
  return data;
}
export async function latestPosts() {
  const { data } = await supabase.from("posts").select("title,body").eq("published", true);
  return data;
}

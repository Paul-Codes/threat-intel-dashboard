// Supabase project for sign-in and teams. Both values are public by design: the
// publishable key only works together with the row-level security rules in
// supabase/schema.sql. Leave them empty to run the site without accounts.
export const SUPABASE = {
  url: "",   // e.g. "https://abcdefghijkl.supabase.co"
  key: "",   // publishable key, e.g. "sb_publishable_..."
};

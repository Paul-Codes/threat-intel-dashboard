// Supabase project for sign-in and teams. Both values are public by design: the
// publishable key only works together with the row-level security rules in
// supabase/schema.sql. Accounts only switch on when the site is served from `host` (or
// localhost), so a copy of this site never signs people in to someone else's project.
export const SUPABASE = {
  host: "paul-codes.github.io",
  url: "https://lwdoghwnrpmsrcypzyaf.supabase.co",
  key: "sb_publishable_VdodgXeAcCjC2-eVpzxZwg_FiHB6KtM",
};

# Accounts and teams: one-time setup

Sign-in is optional and the dashboard works without it. These steps switch on
GitHub sign-in, teams and synced settings using a free Supabase project. You
enter every password and secret yourself; the only values that go into the site
are the project URL and the **publishable** key, both public by design.

## 1. Create the Supabase project
1. Sign up at supabase.com and create a project on the **Free** plan.
2. Pick a nearby region. Save the database password in your password manager
   (the site never needs it).
3. Note: free projects pause after a week with no activity. Restore them from
   the Supabase dashboard if that happens.

## 2. Create a GitHub OAuth app
1. GitHub > Settings > Developer settings > OAuth Apps > **New OAuth App**.
2. Homepage URL: `https://paul-codes.github.io/threat-intel-dashboard/`
3. Authorization callback URL: `https://<your-project-ref>.supabase.co/auth/v1/callback`
   (Supabase shows this exact URL on the GitHub provider page.)
4. Register, then copy the **Client ID** and generate a **Client secret**.

## 3. Turn on GitHub sign-in in Supabase
1. Authentication > Sign In / Providers > **GitHub**: enable it and paste the
   Client ID and Client secret. Save.
2. Authentication > URL Configuration:
   - Site URL: `https://paul-codes.github.io/threat-intel-dashboard/`
   - Redirect URLs: add `https://paul-codes.github.io/threat-intel-dashboard/`
     and, for local testing, `http://localhost:8765/`

## 4. Create the tables and access rules
SQL Editor > New query > paste all of `supabase/schema.sql` > **Run**.
It is safe to re-run. It allows the GitHub account with ID 29272003
(Paul-Codes) to create teams; add others in the `allowed_creators` table.

## 5. Connect the site
Project Settings > API Keys: copy the **Project URL** and the **publishable
key** (`sb_publishable_...`). Put them in `site/supabase-config.js` (or share
them so they can be added). Never use the secret key in the site.

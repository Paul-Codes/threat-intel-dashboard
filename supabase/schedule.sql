-- Threat Intel Kit · starts the dashboard updates at 08:05, 13:05 and 18:05 UK time
-- Run once in Supabase: Dashboard > SQL Editor > New query > paste > Run. Safe to re-run.
--
-- First save the GitHub token in Vault (Dashboard > Integrations > Vault) under the name
--   github_dispatch_token
-- Use a fine-grained token limited to this repository with Actions: Read and write.
-- Never paste the token into this file or the SQL editor.
--
-- To pause:   select cron.unschedule('tik-update');
-- To check:   select status_code, content, error_msg, created from net._http_response order by created desc limit 5;
--             (204 means GitHub accepted it)

create extension if not exists pg_cron;
create extension if not exists pg_net;

create schema if not exists private;          -- not exposed through the API
revoke all on schema private from public;

create or replace function private.start_update(force boolean default false)
returns text language plpgsql security definer set search_path = '' as $$
declare
  repo text := 'Paul-Codes/threat-intel-dashboard';   -- change to yours: OWNER/REPO
  uk_hour int := extract(hour from now() at time zone 'Europe/London');
  token text;
begin
  -- The job fires at both the summer and winter UTC times; only the right one continues.
  if not force and uk_hour not in (8, 13, 18) then
    return 'skipped: not an update hour in the UK';
  end if;
  select decrypted_secret into token from vault.decrypted_secrets where name = 'github_dispatch_token';
  if token is null then
    raise exception 'Vault secret github_dispatch_token is missing';
  end if;
  perform net.http_post(
    url := 'https://api.github.com/repos/' || repo || '/actions/workflows/update.yml/dispatches',
    headers := jsonb_build_object(
      'Authorization', 'Bearer ' || trim(token),
      'Accept', 'application/vnd.github+json',
      'Content-Type', 'application/json',
      'User-Agent', 'threat-intel-kit'),
    body := jsonb_build_object('ref', 'main', 'inputs', jsonb_build_object(
      -- 08:00 is the main run: bigger Claude budget, and it sets the "since yesterday" baseline.
      'max_new', case when uk_hour = 8 then '120' else '40' end,
      'morning', case when uk_hour = 8 then 'true' else 'false' end)),
    timeout_milliseconds := 15000);
  return 'update requested';
end $$;
revoke all on function private.start_update(boolean) from public;

select cron.schedule('tik-update', '5 7,8,12,13,17,18 * * *', 'select private.start_update()');

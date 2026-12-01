-- Threat Intel Kit · accounts and teams (phase 4)
-- Run once in Supabase: Dashboard > SQL Editor > New query > paste > Run.
-- Safe to re-run: everything is "create or replace" / "if not exists".
--
-- Design
-- * The browser only ever uses the publishable key plus the signed-in user's token.
-- * Row-level security: you can only read teams you belong to.
-- * Every write goes through the functions at the bottom (security definer), which
--   check roles, size limits and write the audit log. Tables have no direct
--   insert/update/delete grants for browser users.
-- * Identity comes from auth.identities (set by GitHub, not editable by the user),
--   never from user_metadata (which users can edit).

create extension if not exists pgcrypto with schema extensions;

-- ------------------------------------------------------------------ tables --

-- Who may create teams: GitHub numeric user IDs. Manage this list here, in SQL only.
create table if not exists public.allowed_creators (
  github_id text primary key,
  note text
);
insert into public.allowed_creators (github_id, note) values ('29272003', 'Paul-Codes (project owner)')
  on conflict (github_id) do nothing;

create table if not exists public.teams (
  id uuid primary key default gen_random_uuid(),
  name text not null check (char_length(name) between 2 and 60),
  created_by uuid references auth.users (id) on delete set null,
  created_at timestamptz not null default now(),
  briefings_enabled boolean not null default false   -- phase 5; switched on by the project owner only
);

create table if not exists public.team_members (
  team_id uuid not null references public.teams (id) on delete cascade,
  user_id uuid not null references auth.users (id) on delete cascade,
  role text not null check (role in ('owner', 'editor', 'viewer')),
  github_login text,
  added_at timestamptz not null default now(),
  primary key (team_id, user_id)
);
create index if not exists team_members_user on public.team_members (user_id);

create table if not exists public.team_profiles (
  team_id uuid primary key references public.teams (id) on delete cascade,
  profile jsonb not null default '{}'::jsonb check (pg_column_size(profile) < 65536),
  updated_by uuid references auth.users (id) on delete set null,
  updated_at timestamptz not null default now()
);

create table if not exists public.invites (
  id uuid primary key default gen_random_uuid(),
  team_id uuid not null references public.teams (id) on delete cascade,
  token_hash text not null unique,            -- sha256 of the token; the token itself is never stored
  role text not null check (role in ('editor', 'viewer')),
  expires_at timestamptz not null,
  max_uses int not null check (max_uses between 1 and 50),
  uses int not null default 0,
  revoked boolean not null default false,
  created_by uuid references auth.users (id) on delete set null,
  created_at timestamptz not null default now()
);

create table if not exists public.audit_log (
  id bigint generated always as identity primary key,
  team_id uuid not null references public.teams (id) on delete cascade,
  actor uuid,
  actor_login text,
  action text not null,
  detail jsonb not null default '{}'::jsonb,
  at timestamptz not null default now()
);
create index if not exists audit_log_team on public.audit_log (team_id, at desc);

create table if not exists public.user_settings (
  user_id uuid primary key references auth.users (id) on delete cascade,
  settings jsonb not null default '{}'::jsonb check (pg_column_size(settings) < 16384),
  updated_at timestamptz not null default now()
);

-- ------------------------------------------------------- access control ----

alter table public.allowed_creators enable row level security;
alter table public.teams enable row level security;
alter table public.team_members enable row level security;
alter table public.team_profiles enable row level security;
alter table public.invites enable row level security;
alter table public.audit_log enable row level security;
alter table public.user_settings enable row level security;

-- Start from nothing, then grant read access only. All writes go through functions.
revoke all on public.allowed_creators, public.teams, public.team_members, public.team_profiles,
  public.invites, public.audit_log, public.user_settings from anon, authenticated;
grant select on public.teams, public.team_members, public.team_profiles, public.invites,
  public.audit_log, public.user_settings to authenticated;

-- Helpers used by the policies (security definer avoids recursive policy checks).
create or replace function public.my_role(p_team uuid) returns text
language sql stable security definer set search_path = '' as $$
  select role from public.team_members where team_id = p_team and user_id = (select auth.uid())
$$;
revoke all on function public.my_role(uuid) from public, anon;
grant execute on function public.my_role(uuid) to authenticated;

drop policy if exists teams_read on public.teams;
create policy teams_read on public.teams for select to authenticated
  using (public.my_role(id) is not null);

drop policy if exists members_read on public.team_members;
create policy members_read on public.team_members for select to authenticated
  using (public.my_role(team_id) is not null);

drop policy if exists profiles_read on public.team_profiles;
create policy profiles_read on public.team_profiles for select to authenticated
  using (public.my_role(team_id) is not null);

drop policy if exists invites_read on public.invites;
create policy invites_read on public.invites for select to authenticated
  using (public.my_role(team_id) = 'owner');

drop policy if exists audit_read on public.audit_log;
create policy audit_read on public.audit_log for select to authenticated
  using (public.my_role(team_id) is not null);

drop policy if exists settings_read on public.user_settings;
create policy settings_read on public.user_settings for select to authenticated
  using (user_id = (select auth.uid()));

-- --------------------------------------------------------------- helpers ----

-- The signed-in user's GitHub ID and login, from the provider record (not user-editable).
create or replace function public._me() returns table (uid uuid, github_id text, login text)
language sql stable security definer set search_path = '' as $$
  select u.id, i.provider_id, coalesce(i.identity_data ->> 'user_name', i.identity_data ->> 'preferred_username')
  from auth.users u
  left join auth.identities i on i.user_id = u.id and i.provider = 'github'
  where u.id = (select auth.uid())
  limit 1
$$;
revoke all on function public._me() from public, anon, authenticated;

create or replace function public._audit(p_team uuid, p_action text, p_detail jsonb) returns void
language plpgsql security definer set search_path = '' as $$
declare me record;
begin
  select * into me from public._me();
  insert into public.audit_log (team_id, actor, actor_login, action, detail)
  values (p_team, me.uid, me.login, p_action, coalesce(p_detail, '{}'::jsonb));
end $$;
revoke all on function public._audit(uuid, text, jsonb) from public, anon, authenticated;

create or replace function public._require(p_team uuid, p_roles text[]) returns text
language plpgsql stable security definer set search_path = '' as $$
declare r text;
begin
  if (select auth.uid()) is null then raise exception 'Sign in first.'; end if;
  select role into r from public.team_members where team_id = p_team and user_id = (select auth.uid());
  if r is null or not (r = any (p_roles)) then raise exception 'You do not have permission to do that in this team.'; end if;
  return r;
end $$;
revoke all on function public._require(uuid, text[]) from public, anon, authenticated;

-- ------------------------------------------------------------- functions ----

-- Who am I, and may I create teams?
create or replace function public.whoami() returns jsonb
language plpgsql stable security definer set search_path = '' as $$
declare me record;
begin
  select * into me from public._me();
  if me.uid is null then raise exception 'Sign in first.'; end if;
  return jsonb_build_object('user_id', me.uid, 'login', me.login, 'github_id', me.github_id,
    'can_create_teams', exists (select 1 from public.allowed_creators where github_id = me.github_id));
end $$;

create or replace function public.create_team(p_name text) returns uuid
language plpgsql security definer set search_path = '' as $$
declare me record; t uuid;
begin
  select * into me from public._me();
  if me.uid is null then raise exception 'Sign in first.'; end if;
  if not exists (select 1 from public.allowed_creators where github_id = me.github_id) then
    raise exception 'Your GitHub account is not allowed to create teams. Ask the project owner, or join with an invite.';
  end if;
  if (select count(*) from public.teams where created_by = me.uid) >= 5 then
    raise exception 'You can create at most 5 teams.';
  end if;
  insert into public.teams (name, created_by) values (trim(p_name), me.uid) returning id into t;
  insert into public.team_members (team_id, user_id, role, github_login) values (t, me.uid, 'owner', me.login);
  insert into public.team_profiles (team_id, updated_by) values (t, me.uid);
  perform public._audit(t, 'team.create', jsonb_build_object('name', trim(p_name)));
  return t;
end $$;

create or replace function public.save_team_profile(p_team uuid, p_profile jsonb) returns void
language plpgsql security definer set search_path = '' as $$
begin
  perform public._require(p_team, array['owner', 'editor']);
  if jsonb_typeof(p_profile) <> 'object' or pg_column_size(p_profile) >= 65536 then
    raise exception 'Profile is not valid or is too large.';
  end if;
  update public.team_profiles set profile = p_profile, updated_by = (select auth.uid()), updated_at = now()
  where team_id = p_team;
  perform public._audit(p_team, 'profile.update', jsonb_build_object(
    'products', jsonb_array_length(coalesce(p_profile -> 'products', '[]'::jsonb)),
    'sectors', coalesce(p_profile -> 'sectors', '[]'::jsonb),
    'countries', coalesce(p_profile -> 'countries', '[]'::jsonb),
    'actors', jsonb_array_length(coalesce(p_profile -> 'actors', '[]'::jsonb))));
end $$;

-- Returns the invite token once; only its hash is stored.
create or replace function public.create_invite(p_team uuid, p_role text, p_days int, p_max_uses int) returns text
language plpgsql security definer set search_path = '' as $$
declare tok text;
begin
  perform public._require(p_team, array['owner']);
  if p_role not in ('editor', 'viewer') then raise exception 'Role must be editor or viewer.'; end if;
  if p_days not between 1 and 30 then raise exception 'Invites last 1 to 30 days.'; end if;
  if p_max_uses not between 1 and 50 then raise exception 'Invites allow 1 to 50 uses.'; end if;
  if (select count(*) from public.invites where team_id = p_team and not revoked and expires_at > now()) >= 20 then
    raise exception 'Too many active invites; revoke some first.';
  end if;
  tok := encode(extensions.gen_random_bytes(24), 'hex');
  insert into public.invites (team_id, token_hash, role, expires_at, max_uses, created_by)
  values (p_team, encode(extensions.digest(tok, 'sha256'), 'hex'), p_role, now() + make_interval(days => p_days),
          p_max_uses, (select auth.uid()));
  perform public._audit(p_team, 'invite.create', jsonb_build_object('role', p_role, 'days', p_days, 'max_uses', p_max_uses));
  return tok;
end $$;

create or replace function public.revoke_invite(p_invite uuid) returns void
language plpgsql security definer set search_path = '' as $$
declare t uuid;
begin
  select team_id into t from public.invites where id = p_invite;
  if t is null then raise exception 'Invite not found.'; end if;
  perform public._require(t, array['owner']);
  update public.invites set revoked = true where id = p_invite;
  perform public._audit(t, 'invite.revoke', jsonb_build_object('invite', p_invite));
end $$;

create or replace function public.accept_invite(p_token text) returns uuid
language plpgsql security definer set search_path = '' as $$
declare me record; inv public.invites%rowtype;
begin
  select * into me from public._me();
  if me.uid is null then raise exception 'Sign in first.'; end if;
  select * into inv from public.invites
  where token_hash = encode(extensions.digest(coalesce(p_token, ''), 'sha256'), 'hex')
  for update;
  if inv.id is null or inv.revoked or inv.expires_at < now() or inv.uses >= inv.max_uses then
    raise exception 'This invite link is invalid, expired or used up.';
  end if;
  if exists (select 1 from public.team_members where team_id = inv.team_id and user_id = me.uid) then
    return inv.team_id;  -- already a member; don't spend a use
  end if;
  if (select count(*) from public.team_members where team_id = inv.team_id) >= 50 then
    raise exception 'This team is full (50 members).';
  end if;
  insert into public.team_members (team_id, user_id, role, github_login) values (inv.team_id, me.uid, inv.role, me.login);
  update public.invites set uses = uses + 1 where id = inv.id;
  perform public._audit(inv.team_id, 'member.join', jsonb_build_object('login', me.login, 'role', inv.role));
  return inv.team_id;
end $$;

create or replace function public.set_member_role(p_team uuid, p_user uuid, p_role text) returns void
language plpgsql security definer set search_path = '' as $$
declare old text; login text;
begin
  perform public._require(p_team, array['owner']);
  if p_role not in ('owner', 'editor', 'viewer') then raise exception 'Unknown role.'; end if;
  select role, github_login into old, login from public.team_members where team_id = p_team and user_id = p_user;
  if old is null then raise exception 'Not a member of this team.'; end if;
  if old = 'owner' and p_role <> 'owner'
     and (select count(*) from public.team_members where team_id = p_team and role = 'owner') = 1 then
    raise exception 'A team needs at least one owner.';
  end if;
  update public.team_members set role = p_role where team_id = p_team and user_id = p_user;
  perform public._audit(p_team, 'member.role', jsonb_build_object('login', login, 'from', old, 'to', p_role));
end $$;

-- Owners can remove anyone; anyone can remove themselves (leave).
create or replace function public.remove_member(p_team uuid, p_user uuid) returns void
language plpgsql security definer set search_path = '' as $$
declare r text; login text;
begin
  if p_user <> (select auth.uid()) then perform public._require(p_team, array['owner']); end if;
  select role, github_login into r, login from public.team_members where team_id = p_team and user_id = p_user;
  if r is null then raise exception 'Not a member of this team.'; end if;
  if r = 'owner' and (select count(*) from public.team_members where team_id = p_team and role = 'owner') = 1 then
    raise exception 'The last owner cannot leave. Make someone else an owner, or delete the team.';
  end if;
  delete from public.team_members where team_id = p_team and user_id = p_user;
  perform public._audit(p_team, case when p_user = (select auth.uid()) then 'member.leave' else 'member.remove' end,
                        jsonb_build_object('login', login));
end $$;

create or replace function public.delete_team(p_team uuid, p_confirm_name text) returns void
language plpgsql security definer set search_path = '' as $$
begin
  perform public._require(p_team, array['owner']);
  if not exists (select 1 from public.teams where id = p_team and name = p_confirm_name) then
    raise exception 'Type the team name exactly to confirm.';
  end if;
  delete from public.teams where id = p_team;  -- members, profile, invites and audit log go with it
end $$;

create or replace function public.save_settings(p_settings jsonb) returns void
language plpgsql security definer set search_path = '' as $$
begin
  if (select auth.uid()) is null then raise exception 'Sign in first.'; end if;
  if jsonb_typeof(p_settings) <> 'object' or pg_column_size(p_settings) >= 16384 then
    raise exception 'Settings are not valid or too large.';
  end if;
  insert into public.user_settings (user_id, settings, updated_at) values ((select auth.uid()), p_settings, now())
  on conflict (user_id) do update set settings = excluded.settings, updated_at = now();
end $$;

-- Removes your memberships and settings. Teams where you are the only member are deleted.
-- (Deleting the sign-in account itself is done by the project owner in Authentication > Users.)
create or replace function public.delete_my_data() returns void
language plpgsql security definer set search_path = '' as $$
declare m record; me uuid := (select auth.uid());
begin
  if me is null then raise exception 'Sign in first.'; end if;
  for m in select team_id, role from public.team_members where user_id = me loop
    if (select count(*) from public.team_members where team_id = m.team_id) = 1 then
      delete from public.teams where id = m.team_id;
    elsif m.role = 'owner' and (select count(*) from public.team_members where team_id = m.team_id and role = 'owner') = 1 then
      raise exception 'You are the last owner of a shared team. Make someone else an owner first.';
    else
      delete from public.team_members where team_id = m.team_id and user_id = me;
      perform public._audit(m.team_id, 'member.leave', '{}'::jsonb);
    end if;
  end loop;
  delete from public.user_settings where user_id = me;
end $$;

-- Only signed-in users may call the public functions; nobody may call them anonymously.
do $$
declare f text;
begin
  foreach f in array array['whoami()', 'create_team(text)', 'save_team_profile(uuid, jsonb)',
    'create_invite(uuid, text, integer, integer)', 'revoke_invite(uuid)', 'accept_invite(text)',
    'set_member_role(uuid, uuid, text)', 'remove_member(uuid, uuid)', 'delete_team(uuid, text)',
    'save_settings(jsonb)', 'delete_my_data()'] loop
    execute format('revoke all on function public.%s from public, anon', f);
    execute format('grant execute on function public.%s to authenticated', f);
  end loop;
end $$;

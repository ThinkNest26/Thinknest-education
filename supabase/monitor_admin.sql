-- ThinkNest platform monitor: data for the hidden Admin page.
-- Supabase project: spelling-bee (xpbkdnkfufkahaszfycd).
-- Migration name: monitor_admin_page
--
-- Who can see it: only signed-in users whose email is in monitor_admins
-- and whose email is confirmed. Everyone else (anonymous visitors and
-- ordinary pupils/teachers) gets zero rows and cannot change anything.
--
-- The monitoring skill writes results through the Supabase connector
-- (database owner role), which is not limited by these rules.
-- Admins can only change an alert through monitor_decide().

-- 1. Admin allow-list (never readable through the API)
create table if not exists public.monitor_admins (
  email     text primary key check (email = lower(email)),
  added_at  timestamptz not null default now()
);
alter table public.monitor_admins enable row level security;
revoke all on public.monitor_admins from public, anon, authenticated;

-- 2. Is the signed-in user a monitor Admin?
create or replace function public.monitor_is_admin()
returns boolean
language sql stable security definer
set search_path = ''
as $$
  select exists (
    select 1
    from auth.users u
    join public.monitor_admins a on a.email = lower(u.email)
    where u.id = (select auth.uid())
      and u.email_confirmed_at is not null
  );
$$;
revoke execute on function public.monitor_is_admin() from public, anon;
grant execute on function public.monitor_is_admin() to authenticated;

-- 3. Latest status of each platform
create table if not exists public.monitor_platforms (
  id               text primary key,            -- slug, e.g. 'nestory'
  name             text not null,
  url              text not null,
  repo             text,
  supabase_project text,
  status           text not null default 'unknown'
                   check (status in ('up','degraded','down','unknown')),
  response_ms      integer,
  last_checked     timestamptz,
  summary          text,
  sort             integer not null default 100
);

-- 4. Alerts, one row per problem
create table if not exists public.monitor_alerts (
  id              bigint generated always as identity primary key,
  code            text unique,                   -- e.g. 'TN-20261220-01', used in emails
  platform_id     text references public.monitor_platforms(id),
  page_url        text,
  flow            text,                          -- step or flow, if any
  category        text not null
                  check (category in ('downtime','error','slow','bug','ux','certificate','supabase','other')),
  severity        text not null
                  check (severity in ('critical','high','medium','low')),
  title           text not null,
  what_user_sees  text,
  evidence        text,
  likely_cause    text,
  suggested_fix   text,
  fix_risk        text,
  undo_plan       text,
  status          text not null default 'open'
                  check (status in ('open','fix_suggested','approved','rejected',
                                    'deploying','deployed','rolled_back','resolved')),
  first_seen      timestamptz not null default now(),
  last_seen       timestamptz not null default now(),
  decided_by      text,
  decided_at      timestamptz,
  decision_note   text,
  result_note     text,
  updated_at      timestamptz not null default now()
);
create index if not exists monitor_alerts_status_idx on public.monitor_alerts (status, severity);
create index if not exists monitor_alerts_platform_idx on public.monitor_alerts (platform_id);

-- 5. Check runs (hourly / daily)
create table if not exists public.monitor_runs (
  id           bigint generated always as identity primary key,
  kind         text not null check (kind in ('hourly','daily','manual')),
  started_at   timestamptz not null default now(),
  finished_at  timestamptz,
  ok           boolean,
  summary      text
);

-- 6. Read access: Admins only. No write access through the API.
alter table public.monitor_platforms enable row level security;
alter table public.monitor_alerts    enable row level security;
alter table public.monitor_runs      enable row level security;

revoke all on public.monitor_platforms, public.monitor_alerts, public.monitor_runs from public, anon;
revoke insert, update, delete, truncate on public.monitor_platforms, public.monitor_alerts, public.monitor_runs from authenticated;
grant select on public.monitor_platforms, public.monitor_alerts, public.monitor_runs to authenticated;

drop policy if exists monitor_platforms_admin_read on public.monitor_platforms;
create policy monitor_platforms_admin_read on public.monitor_platforms
  for select to authenticated using ((select public.monitor_is_admin()));

drop policy if exists monitor_alerts_admin_read on public.monitor_alerts;
create policy monitor_alerts_admin_read on public.monitor_alerts
  for select to authenticated using ((select public.monitor_is_admin()));

drop policy if exists monitor_runs_admin_read on public.monitor_runs;
create policy monitor_runs_admin_read on public.monitor_runs
  for select to authenticated using ((select public.monitor_is_admin()));

-- 7. Approve or reject a suggested fix (the only write Admins can make)
create or replace function public.monitor_decide(p_alert bigint, p_decision text, p_note text default null)
returns public.monitor_alerts
language plpgsql security definer
set search_path = ''
as $$
declare
  v_email text;
  v_row   public.monitor_alerts;
begin
  if not public.monitor_is_admin() then
    raise exception 'Not allowed' using errcode = '42501';
  end if;
  if p_decision not in ('approve','reject') then
    raise exception 'Decision must be approve or reject';
  end if;

  select lower(email) into v_email from auth.users where id = (select auth.uid());

  select * into v_row from public.monitor_alerts where id = p_alert for update;
  if not found then
    raise exception 'Alert not found';
  end if;
  if v_row.status not in ('open','fix_suggested') then
    raise exception 'This alert was already decided (status: %)', v_row.status;
  end if;
  if p_decision = 'approve' and coalesce(btrim(v_row.suggested_fix), '') = '' then
    raise exception 'There is no suggested fix to approve yet';
  end if;

  update public.monitor_alerts
     set status        = case when p_decision = 'approve' then 'approved' else 'rejected' end,
         decided_by    = v_email,
         decided_at    = now(),
         decision_note = nullif(btrim(left(p_note, 1000)), ''),
         updated_at    = now()
   where id = p_alert
  returning * into v_row;

  return v_row;
end;
$$;
revoke execute on function public.monitor_decide(bigint, text, text) from public, anon;
grant execute on function public.monitor_decide(bigint, text, text) to authenticated;

-- 8. Platforms (from thinknest-monitor/platforms.yml)
insert into public.monitor_platforms (id, name, url, repo, supabase_project, sort) values
  ('hub',          'ThinkNest Hub',        'https://thinknest.education',              'ThinkNest26/Thinknest-education', null, 10),
  ('skills',       'ThinkNest Skills',     'https://skills.thinknest.education',       'ThinkNest26/thinknest-skills',    'xpbkdnkfufkahaszfycd', 20),
  ('nestory',      'Nestory',              'https://nestory.thinknest.education',      'ThinkNest26/nestory',             'zmncqutjtgwxlvrdgwiq', 30),
  ('maths-quest',  'Maths Quest',          'https://school-mathquest.com',             'ThinkNest26/maths-quest',         'xpbkdnkfufkahaszfycd', 40),
  ('spelling-bee', 'The Big Spelling Bee', 'https://school-spellingbee.com',           'ThinkNest26/spelling-bee',        'xpbkdnkfufkahaszfycd', 50),
  ('science-quest','Science Quest',        'https://science.thinknest.education',      'ThinkNest26/science-quest',       'xpbkdnkfufkahaszfycd', 60),
  ('wondernest',   'WonderNest',           'https://wondernest.thinknest.education',   'ThinkNest26/WonderNest',          'zmncqutjtgwxlvrdgwiq', 70),
  ('versenest',    'VerseNest',            'https://verse.thinknest.education',        'ThinkNest26/versenest',           'xpbkdnkfufkahaszfycd', 80),
  ('nestopia',     'Nestopia',             'https://nestopia.school',                  'twignest-app/school-platform',    'gvhzbxpgebgjnegdiijp, oivsizxgekpiltrmrmqh', 90),
  ('online',       'Think Nest Online',    'https://thinknestonline.com',              'ThinkNest26/ThinkNest26.github.io','hbyzzivwfrcytcnqivqi', 100)
on conflict (id) do nothing;

-- 9. Admin emails (confirmed by Zahra)
insert into public.monitor_admins (email) values ('thinknest2026@gmail.com')
on conflict do nothing;

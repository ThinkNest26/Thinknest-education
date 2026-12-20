-- ThinkNest Admin page: require 2-step sign-in (authenticator app) for Admin data.
-- Supabase project: spelling-bee (xpbkdnkfufkahaszfycd). Migration name: monitor_admin_mfa
-- Changes only the two monitor_* functions below. No table or row is touched.
--
-- monitor_is_listed(): is the signed-in user on the Admin list? (used by the page
--   to decide whether to offer 2-step setup; reveals nothing else)
-- monitor_is_admin(): on the list AND signed in with 2-step (aal2). RLS on the
--   monitor_* tables and monitor_decide() use this, so a password alone is not enough.
--
-- Undo: run monitor_admin.sql's version of monitor_is_admin() again (without the aal check).

create or replace function public.monitor_is_listed()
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
revoke execute on function public.monitor_is_listed() from public, anon;
grant execute on function public.monitor_is_listed() to authenticated;

create or replace function public.monitor_is_admin()
returns boolean
language sql stable security definer
set search_path = ''
as $$
  select coalesce((select auth.jwt() ->> 'aal'), '') = 'aal2'
     and public.monitor_is_listed();
$$;

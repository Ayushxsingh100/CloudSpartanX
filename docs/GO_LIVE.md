# Going live with the CloudSpartanX website

Follow these steps after Phase 3 is merged to `main`.

1. **Create a Supabase project.** Sign in at Supabase, create a free project, open the SQL editor, and run `web/supabase/schema.sql`.
2. **Set up GitHub sign-in.** Create a GitHub OAuth app with the callback URL:
   `https://<project-ref>.supabase.co/auth/v1/callback`
   Enter the app's Client ID and Client Secret in Supabase under **Authentication → Providers → GitHub**.
3. **Deploy on Vercel.** Import the repository in Vercel with `web` as the root directory. Building needs files outside `web`, so keep the option to include files outside the root directory turned on. Add these two environment variables:
   - `NEXT_PUBLIC_SUPABASE_URL`
   - `NEXT_PUBLIC_SUPABASE_PUBLISHABLE_KEY`
4. **Configure redirects.** In Supabase, set the Site URL to `https://<my-site>` and add the redirect URL `https://<my-site>/runs`.
5. **Test the live site.** Open the demo in a private window (no login needed). Then sign in with GitHub, upload a run file created by `cloudspartanx export`, confirm it appears in your list, and delete it.

## Notes

- A free Supabase project pauses after a week without use. That stops sign-in and saved runs, but the public demo keeps working.
- The free Vercel plan is for non-commercial use.

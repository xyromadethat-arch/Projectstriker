# PROJECT: STRIKER — Supabase backend

The game HTML remains at the repository root. This backend replaces SQLite account storage with Supabase Auth and Postgres.

## Supabase setup

1. Run `supabase-setup.sql` in the Supabase SQL Editor.
2. In the backend host environment, set:
   - `SUPABASE_URL` = your project URL
   - `SUPABASE_SERVICE_ROLE_KEY` = the secret/service-role key from Supabase API settings
   - `NODE_ENV` = `production`
3. Keep the service-role key private. Never put it in the HTML or commit it to GitHub.

## Deploy

Use Node.js 20 or newer. In Render, set the root directory to `backend`, build command to `npm install`, and start command to `npm start`.

The current game calls relative `/api/*` routes, so the frontend and API must share an origin or the frontend must be updated for credentialed cross-origin requests.

## Current scope

Username/password registration, login, recovery codes, logout, cloud saves, equip, spin, and configured redeem codes. Live multiplayer simulation is not implemented yet.

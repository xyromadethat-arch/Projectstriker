# PROJECT: STRIKER backend

The account API is implemented in `server.js`. The existing game HTML remains at the repository root and has not been modified.

## Included

- Username/password registration and login (no email field)
- One-time recovery code on registration
- Password recovery using the recovery code
- HttpOnly session cookie
- SQLite account and cloud-save storage
- Server-side character ownership, spins, equip, and redeem-code handling
- `GET /health` health check

## Run locally

From this directory:

```sh
npm install
npm start
```

Set `DATA_DIR` to a persistent directory before deployment. Set `NODE_ENV=production` to enable secure cookies. Optional redeem codes are configured as a JSON object in `REDEEM_CODES`, for example `{"WELCOME":5}`.

## Important deployment notes

The game currently calls relative `/api/...` URLs, so the game page and account API must share the same origin for the session cookie to work without changing the frontend. Do not deploy this API on a separate hostname unless the frontend is also updated for credentialed cross-origin requests.

This is the account API phase only. The WebSocket multiplayer server and authoritative match simulation are not implemented yet. Do not treat online matches as ready.

Before deploying, run `npm install` and `npm run check`, then configure persistent disk storage for SQLite. Keep the existing game file and its current deployment/database intact.

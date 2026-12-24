# PROJECT: STRIKER backend

This directory will contain the separate account API and multiplayer server. The existing game HTML is intentionally left unchanged.

## Planned deployment

- Node.js service
- Username/password accounts (no email signup)
- Server-side save data and gacha operations
- Persistent database storage
- Multiplayer WebSocket service in a separate implementation phase

The account API must be deployed on the same origin as the game page, or the frontend must be configured to use the backend origin with appropriate credentialed CORS and cookie settings.

**Status:** Documentation scaffold only. Do not deploy this directory until `server.js` and `package.json` have been added and tested.

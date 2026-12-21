# English Arena Online

A deployable full-stack version of English Arena with username/password accounts and a genuinely shared leaderboard.

## Run locally
1. Install Node.js 20 or newer.
2. In this folder run `npm install`.
3. Set a strong random `SESSION_SECRET` environment variable.
4. Run `npm start` and open `http://localhost:3000`.

## Deploy
Deploy this folder to a Node.js host that supports persistent disk storage (for example, a small VPS or a platform with a persistent volume). Set:
- `NODE_ENV=production`
- `SESSION_SECRET` to a long random secret
- `DB_PATH` to a file on the persistent volume, e.g. `/var/data/arena.sqlite`
- `SESSION_DIR` to a directory on the persistent volume, e.g. `/var/data`
- `UPLOAD_DIR` to a persistent directory for avatars, e.g. `/var/data/avatars`

The app must be served over HTTPS in production. Do not use ephemeral storage: the SQLite database contains accounts, password hashes and scores.

## Accounts and leaderboard
- Username: 3–20 letters, numbers or underscores.
- Password: 8–128 characters.
- Passwords are stored as scrypt hashes, never as plain text.
- Players can upload a PNG/JPG/WebP avatar (up to 2 MB) and choose a public display name.
- The global board shows avatar, display name, best full-exam result out of 60, and Reading, Listening and Writing breakdowns.
- Users can only submit full-exam scores through the server; the server validates section totals.

## Important
This project provides a working backend source code, but it is not publicly hosted by creating these files. Deploy it to a server and keep its persistent database volume to make accounts and the leaderboard available to everyone.

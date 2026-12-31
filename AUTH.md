# Accounts, sessions and admin: migration and deployment

## What this release adds (server)
- `users` table: id, full_name, email (unique), mobile_number, password_hash (Argon2id), role (user/admin), account_status (active/inactive), created_at, updated_at, last_login.
- Sessions: 15-minute JWT access tokens in the `Authorization` header. Refresh tokens are random, stored only as SHA-256 digests, rotated on every use, and sent in an HttpOnly, SameSite=Strict cookie scoped to `/api/auth`. Reusing a rotated refresh token ends every session for that user. "Remember me" keeps a session for 30 days; otherwise 12 hours.
- Endpoints: `POST /api/auth/register`, `login`, `refresh`, `logout`, `GET /api/auth/me`, `password/forgot`, `password/reset`.
- Admin (role admin only): `GET /api/admin/users` (stats, search, status filter), `POST /api/admin/users` (invitation link), `GET/PATCH/DELETE /api/admin/users/{id}`, `GET /api/admin/users/{id}/activity`, `POST /api/admin/users/{id}/reset-link`.
- Owner-scoped data: `devices.user_id`. Devices created with an account token belong to that account. `GET /api/me/reminders` returns only the caller's reminders.
- Existing endpoints (`/api/devices` without a token, `/api/reminders`, `/api/push/*`) keep their contract. Devices created before this release are assigned to the first administrator.
- Audit trail in `audit_events`. Secrets are never logged.

## Environment variables (production)
| Variable | Purpose |
|---|---|
| `JWT_SECRET` | 32+ random characters. Generate with `python3 -c "import secrets;print(secrets.token_urlsafe(48))"`. Without it, sessions end on every restart. |
| `PUBLIC_URL` | `https://reminder.yourdomain.com`. Used in reset and invitation links. |
| `BOOTSTRAP_ADMIN_EMAIL`, `BOOTSTRAP_ADMIN_NAME`, `BOOTSTRAP_ADMIN_PASSWORD` | Creates the first administrator on first start, when no administrator exists. Remove the password from the environment afterwards. |
| `COOKIE_SECURE` | Leave unset (defaults to Secure cookies). Set `0` only for local http testing. |
| `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASSWORD`, `SMTP_FROM` | Email delivery. Without `SMTP_HOST`, messages are only queued in memory and nothing is sent. |
| `DATABASE_URL` | Keep the SQLite file outside the code folder, with a backup schedule. |

## Migration steps
1. Stop the service and back up the database: `cp /opt/office-reminder/data/reminder.db /opt/office-reminder/data/reminder.db.bak-$(date +%F)`.
2. Install the new requirements: `./venv/bin/pip install -r server/requirements.txt`.
3. Set `JWT_SECRET`, `PUBLIC_URL`, the `BOOTSTRAP_ADMIN_*` values, and SMTP settings in `/etc/office-reminder.env`.
4. Start the service. On first start the schema gains `users`, `refresh_tokens`, `reset_tokens`, `audit_events`, and `devices.user_id`. The first administrator is created and existing devices are assigned to them.
5. Sign in as the administrator (after the sign-in page is deployed), then delete `BOOTSTRAP_ADMIN_PASSWORD` from `/etc/office-reminder.env` and restart.
6. Development only: `APP_ENV=development ./venv/bin/python server/dev_seed.py` creates `alice@test.local`, `bob@test.local` and `admin@test.local` with a development password. Never run this on the public server.

## Tests
`./venv/bin/python -m pytest -q server/tests` runs 35 server tests, covering registration validation, password hashing, duplicate emails, login timing and error parity, rate limiting, token expiry, refresh rotation and reuse detection, logout, deactivation, RBAC, IDOR-style isolation of reminders, admin safeguards, invitations, reset links, session revocation on reset, audit entries, and log hygiene.

## Not done in this release
- The web app has no sign-in, registration, forgot-password, reset or admin screens yet. The Liquid Glass UI still runs without accounts.
- Tasks, notes, calendar events and productivity statistics still live in each browser's localStorage. They are not on the server, so they cannot yet be isolated per user across devices. They need server tables and user-scoped endpoints before "private workspace" holds.
- The schema change is applied by a small idempotent startup step. Adopt Alembic before the next schema change.
- Rate limits are in memory, which holds for one worker process only.
- Password reset and invitation emails depend on SMTP being configured.

# Office Reminder: PWA deployment and iPhone install

## What is in this project

```
web/                     the app (served at the site root)
  index.html             your existing Liquid Glass app, upgraded in place
  config.js              runtime config; apiBase is empty in production
  manifest.webmanifest   name, short name, icons, standalone, portrait, theme colour
  sw.js                  service worker: offline shell, offline fallback, Web Push display
  offline.html           offline screen
  icons/                 192, 512, maskable 512, 180 apple-touch-icon
server/
  app.py                 FastAPI: device tokens, reminder sync, Web Push scheduler, static hosting
  requirements.txt
  tests/test_api.py      9 tests (run: pytest server/tests)
.env.example
```

## What changed in the app

- Manifest and iOS home screen tags (`apple-mobile-web-app-capable`, status bar style, icon).
- Safe-area padding at the top of the screen and for the bottom bar and sheets. Inputs use 16px text so iOS does not zoom on focus.
- Settings → Install card with iPhone instructions when not already running from the home screen.
- Settings → "Turn on reminders" button. It calls `Notification.requestPermission()` directly from the tap, then subscribes to Web Push and registers the device with the server.
- Every change to tasks syncs reminder times to the server (debounced by 0.8 s). The server sends the push at the reminder time and repeats every 15 minutes until the task is done or removed.
- Offline: the app shell is cached and the app keeps working on local data. API calls are never cached.

## Existing FastAPI APIs and database

The project you gave me did not include a FastAPI backend or database. The app stored everything in browser localStorage, so there were no endpoints to preserve. The server here is new. It stores device tokens (hashed), push subscriptions, and reminder schedules in SQLite. Tasks and notes stay in localStorage on each device, which survives closing and reopening the app. They are not backed up to the server, and they do not sync between devices.

## Production configuration (never localhost)

1. Keep `web/config.js` as `window.APP_CONFIG = { apiBase: '' };`. The app then calls `/api` on its own HTTPS origin.
2. Set the server environment from `.env.example`. Generate the VAPID keys once, on the server:

```bash
cd /opt/office-reminder
./venv/bin/pip install py-vapid
./venv/bin/vapid --gen                     # writes private_key.pem and public_key.pem
./venv/bin/vapid --applicationServerKey    # prints the public key for VAPID_PUBLIC_KEY
```

Keep `private_key.pem` out of version control and readable only by the service user.

## Server setup (Ubuntu 22.04+, HTTPS through Caddy)

1. Point a DNS A record (for example `reminder.yourdomain.com`) at the server.
2. Install Python 3.11+ and Caddy. Create the service user:
   `sudo useradd --system --home /opt/office-reminder reminder`
3. Copy the project to `/opt/office-reminder`, then:

```bash
cd /opt/office-reminder
python3 -m venv venv && ./venv/bin/pip install -r server/requirements.txt
mkdir -p data keys && chown -R reminder: data keys
sudo cp .env.example /etc/office-reminder.env   # then edit the values
sudo chmod 600 /etc/office-reminder.env
```

4. `/etc/systemd/system/office-reminder.service`:

```ini
[Unit]
Description=Office Reminder
After=network.target

[Service]
User=reminder
WorkingDirectory=/opt/office-reminder
EnvironmentFile=/etc/office-reminder.env
ExecStart=/opt/office-reminder/venv/bin/uvicorn server.app:app --host 127.0.0.1 --port 8000 --workers 1
Restart=always

[Install]
WantedBy=multi-user.target
```

Use `--workers 1`. The scheduler runs inside the process, and SQLite does not support several writers.

5. `/etc/caddy/Caddyfile`:

```
reminder.yourdomain.com {
    reverse_proxy 127.0.0.1:8000
}
```

Caddy obtains and renews the TLS certificate automatically. Web Push and service workers on iOS require HTTPS with a valid certificate.

6. Start the services and check them:

```bash
sudo systemctl daemon-reload && sudo systemctl enable --now office-reminder && sudo systemctl reload caddy
curl -s https://reminder.yourdomain.com/api/health        # {"ok":true}
curl -s https://reminder.yourdomain.com/api/push/public-key
```

## Install and test on iPhone (Safari)

Requirements: iPhone with iOS 16.4 or later. Web Push works only for apps installed to the Home Screen.

1. Open `https://reminder.yourdomain.com` in Safari. The padlock must be shown and the certificate must be valid.
2. Tap Share → **Add to Home Screen**. Check that the name is "Reminder" and the icon is the blue check.
3. Close Safari. Open **Reminder** from the Home Screen icon. It should open full screen with no Safari toolbar.
4. Confirm the top and bottom content clears the notch, Dynamic Island, and home indicator.
5. Go to Settings → **Turn on reminders** → Allow. Check that the success message appears.
6. Create a task with a reminder two minutes ahead. Close the app completely (swipe it away).
7. Wait for the time. The notification should arrive on the lock screen. Tap it; the app should open.
8. Mark the task done, then reopen the app and confirm the reminder is gone from Reminders.
9. Turn on Airplane Mode, reopen the app, and confirm tasks still show. Turn the network back on and confirm "Back online".
10. Check the Liquid Glass animations (tile press, ring fill, tab switch) on the device. Check the scroll is smooth.

These steps have not been run on a real iPhone. They are the test plan.

## Limits to know about

- Web Push needs the app installed to the Home Screen, iOS 16.4 or later, and a permission tap. It does not work in a normal Safari tab.
- Reminders are delivered by the server at roughly 30-second granularity, not on the second.
- A task marked done while offline keeps sending pushes until the app syncs again.
- Notifications open the app. iOS does not show snooze buttons on notifications, so snooze happens inside the app.
- While the app is open, the in-app alert and a server push can both appear. Notifications are tagged per reminder, so the lock screen shows one entry per reminder.
- iOS may clear a web app's storage when it runs low on space. Keep a backup if tasks matter; the app has no export yet.
- There are no user accounts. Each device holds a secret token, shown once, that only its hash is stored for. Anyone with the token can change that device's reminders. Add accounts before sharing the app.
- The test suite covers the server logic and the service worker in desktop Chromium only. Installation, notifications, and performance on iOS Safari are untested.

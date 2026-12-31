import os
import secrets
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
DB = ROOT / "test_reminder.db"
if DB.exists():
    DB.unlink()
os.environ.update({
    "DATABASE_URL": f"sqlite:///{DB}",
    "DISABLE_SCHEDULER": "1",
    "VAPID_PUBLIC_KEY": "TEST_PUBLIC_KEY",
    "WEB_DIR": str(ROOT / "web"),
})

from fastapi.testclient import TestClient  # noqa: E402
from sqlalchemy import select  # noqa: E402

import server.app as srv  # noqa: E402

client = TestClient(srv.app)


def new_device():
    token = client.post("/api/devices").json()["token"]
    return {"Authorization": f"Bearer {token}"}


def subscribe(headers):
    endpoint = f"https://push.example.test/{secrets.token_hex(8)}"
    r = client.post("/api/push/subscribe", headers=headers,
                    json={"endpoint": endpoint, "keys": {"p256dh": "P", "auth": "A"}})
    assert r.status_code == 204
    return endpoint


def recorder(code=201):
    calls = []

    def send(sub, payload):
        calls.append((sub, payload))
        return code
    return send, calls


def sent_to(calls, endpoint):
    return [c for c in calls if c[0]["endpoint"] == endpoint]


def test_health_and_public_key():
    assert client.get("/api/health").json() == {"ok": True}
    assert client.get("/api/push/public-key").json() == {"publicKey": "TEST_PUBLIC_KEY"}


def test_sync_requires_a_device_token():
    assert client.put("/api/reminders", json={"reminders": []}).status_code == 401
    assert client.put("/api/reminders", headers={"Authorization": "Bearer nope"}, json={"reminders": []}).status_code == 401


def test_sync_adds_updates_and_removes():
    h = new_device()
    now = srv.now_ms()
    r = client.put("/api/reminders", headers=h, json={"reminders": [
        {"id": "a", "title": "A", "fireAt": now + 60_000},
        {"id": "b", "title": "B", "fireAt": now + 120_000}]})
    assert r.status_code == 200 and r.json() == {"count": 2}
    client.put("/api/reminders", headers=h, json={"reminders": [{"id": "a", "title": "A renamed", "fireAt": now + 60_000}]})
    rows = client.get("/api/reminders", headers=h).json()
    assert rows == [{"id": "a", "title": "A renamed", "fireAt": now + 60_000}]


def test_subscribe_rejects_non_https_endpoints():
    h = new_device()
    r = client.post("/api/push/subscribe", headers=h,
                    json={"endpoint": "http://insecure.example", "keys": {"p256dh": "P", "auth": "A"}})
    assert r.status_code == 422


def test_due_reminder_is_pushed_then_repeats_every_15_minutes():
    h = new_device()
    endpoint = subscribe(h)
    client.put("/api/reminders", headers=h, json={"reminders": [
        {"id": "sched-1", "title": "Call supplier", "fireAt": srv.now_ms() - 1000}]})
    send, calls = recorder()
    with srv.SessionLocal() as db:
        assert srv.run_due(db, srv.now_ms(), sender=send) >= 1
    mine = sent_to(calls, endpoint)
    assert len(mine) == 1
    assert mine[0][1]["title"] == "Reminder: Call supplier"
    with srv.SessionLocal() as db:
        srv.run_due(db, srv.now_ms(), sender=send)
    assert len(sent_to(calls, endpoint)) == 1
    with srv.SessionLocal() as db:
        srv.run_due(db, srv.now_ms() + srv.REPEAT_MS + 1000, sender=send)
    assert len(sent_to(calls, endpoint)) == 2


def test_resync_keeps_server_schedule_but_snooze_moves_it():
    h = new_device()
    endpoint = subscribe(h)
    past = srv.now_ms() - 1000
    client.put("/api/reminders", headers=h, json={"reminders": [{"id": "r", "title": "R", "fireAt": past}]})
    send, calls = recorder()
    with srv.SessionLocal() as db:
        srv.run_due(db, srv.now_ms(), sender=send)
    client.put("/api/reminders", headers=h, json={"reminders": [{"id": "r", "title": "R", "fireAt": past}]})
    with srv.SessionLocal() as db:
        srv.run_due(db, srv.now_ms(), sender=send)
    assert len(sent_to(calls, endpoint)) == 1  # re-sending the old time did not cause a duplicate
    later = srv.now_ms() + 2 * 3_600_000
    client.put("/api/reminders", headers=h, json={"reminders": [{"id": "r", "title": "R", "fireAt": later}]})
    with srv.SessionLocal() as db:
        srv.run_due(db, srv.now_ms() + 3_600_000, sender=send)
    assert len(sent_to(calls, endpoint)) == 1  # snoozed to two hours from now: not due yet
    with srv.SessionLocal() as db:
        srv.run_due(db, later + 1000, sender=send)
    assert len(sent_to(calls, endpoint)) == 2


def test_expired_browser_subscription_is_removed():
    h = new_device()
    endpoint = subscribe(h)
    client.put("/api/reminders", headers=h, json={"reminders": [{"id": "gone", "title": "G", "fireAt": srv.now_ms() - 1000}]})
    send, calls = recorder(code=410)
    with srv.SessionLocal() as db:
        srv.run_due(db, srv.now_ms(), sender=send)
        remaining = db.scalar(select(srv.Device).where(srv.Device.endpoint == endpoint))
    assert remaining is None


def test_failed_push_is_retried_on_the_next_cycle():
    h = new_device()
    endpoint = subscribe(h)
    client.put("/api/reminders", headers=h, json={"reminders": [{"id": "retry", "title": "T", "fireAt": srv.now_ms() - 1000}]})

    def broken(sub, payload):
        raise ConnectionError("push service unreachable")
    with srv.SessionLocal() as db:
        srv.run_due(db, srv.now_ms(), sender=broken)
    send, calls = recorder()
    with srv.SessionLocal() as db:
        srv.run_due(db, srv.now_ms(), sender=send)
    assert len(sent_to(calls, endpoint)) == 1


def test_security_headers_and_no_cache_for_shell():
    r = client.get("/sw.js")
    assert r.headers["x-content-type-options"] == "nosniff"
    assert r.headers["cache-control"] == "no-cache"
    m = client.get("/manifest.webmanifest")
    assert m.status_code == 200
    assert "manifest" in m.headers["content-type"]

import logging
import os
import re
import secrets
import sys
from datetime import timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
os.environ.setdefault("DATABASE_URL", f"sqlite:///{ROOT / 'test_reminder.db'}")
os.environ.setdefault("DISABLE_SCHEDULER", "1")
os.environ.setdefault("COOKIE_SECURE", "0")  # TestClient runs over http, so Secure cookies would not be sent back

import jwt  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
from sqlalchemy import select  # noqa: E402

import server.app as srv  # noqa: E402
from server.security import ACCESS_TTL, JWT_SECRET, login_limiter, register_limiter  # noqa: E402

srv.register_limiter.limit = 100_000  # many sign-ups per test run come from one client address
PW = "Correct-horse-42"
client = TestClient(srv.app)
_n = [0]


def unique_email(prefix="person"):
    _n[0] += 1
    return f"{prefix}{_n[0]}_{secrets.token_hex(3)}@example.test"


def register(email=None, name="Test Person", pw=PW):
    email = email or unique_email()
    r = client.post("/api/auth/register", json={"fullName": name, "email": email, "password": pw, "confirmPassword": pw})
    return r, email


def login(email, pw=PW, remember=False, c=None):
    return (c or client).post("/api/auth/login", json={"email": email, "password": pw, "remember": remember})


def bearer(token):
    return {"Authorization": f"Bearer {token}"}


def make_user(role="user", status="active", name="Stored Person"):
    email = unique_email("stored")
    with srv.SessionLocal() as db:
        u = srv.User(full_name=name, email=email, password_hash=srv.hash_password(PW), role=role, account_status=status)
        db.add(u)
        db.commit()
        return u.id, email


def admin_token():
    _, email = make_user(role="admin", name="Admin Person")
    return login(email).json()["accessToken"]


def fresh_client():
    return TestClient(srv.app)


def reset_token_from_outbox(email):
    msg = [m for m in srv.OUTBOX if m["to"] == email][-1]
    return re.search(r"token=([A-Za-z0-9_\-]+)", msg["body"]).group(1)


# ----- registration -----

def test_register_stores_an_argon2_hash_and_never_the_password():
    r, email = register()
    assert r.status_code == 201
    assert "password" not in r.text.lower()
    with srv.SessionLocal() as db:
        u = db.scalar(select(srv.User).where(srv.User.email == email))
        assert u.password_hash.startswith("$argon2")
        assert PW not in u.password_hash


def test_register_validates_every_field():
    assert client.post("/api/auth/register", json={"fullName": "", "email": "x", "password": PW, "confirmPassword": PW}).status_code == 422
    assert register(email="not-an-email")[0].status_code == 422
    assert register(pw="short1")[0].status_code == 422
    assert register(pw="allletters")[0].status_code == 422
    r, _ = register(email=unique_email())
    assert r.status_code == 201
    email = unique_email()
    bad = client.post("/api/auth/register", json={"fullName": "A B", "email": email, "password": PW, "confirmPassword": "different-42"})
    assert bad.status_code == 422 and "do not match" in bad.text
    phone = client.post("/api/auth/register", json={"fullName": "A B", "email": email, "mobileNumber": "call me",
                                                    "password": PW, "confirmPassword": PW})
    assert phone.status_code == 422


def test_duplicate_email_is_rejected_regardless_of_case():
    r, email = register()
    assert r.status_code == 201
    dup = client.post("/api/auth/register", json={"fullName": "Other", "email": email.upper(), "password": PW, "confirmPassword": PW})
    assert dup.status_code == 409


# ----- login, tokens, sessions -----

def test_login_returns_access_token_and_sets_an_httponly_refresh_cookie():
    _, email = register()
    r = login(email, remember=True)
    assert r.status_code == 200
    assert r.json()["accessToken"] and "passwordHash" not in r.text
    cookie = r.headers["set-cookie"].lower()
    assert "refresh_token=" in cookie and "httponly" in cookie and "samesite=strict" in cookie


def test_wrong_password_and_unknown_email_look_the_same():
    _, email = register()
    a = login(email, pw="Wrong-password-1")
    b = login(unique_email("ghost"), pw="Wrong-password-1")
    assert a.status_code == b.status_code == 401
    assert a.json() == b.json()


def test_five_failed_logins_lock_the_address_even_for_the_right_password():
    _, email = register()
    for _ in range(5):
        assert login(email, pw="Wrong-password-1").status_code == 401
    assert login(email).status_code == 429


def test_protected_routes_require_a_valid_access_token():
    _, email = register()
    assert client.get("/api/auth/me").status_code == 401
    assert client.get("/api/auth/me", headers={"Authorization": "Bearer nonsense"}).status_code == 401
    token = login(email).json()["accessToken"]
    me = client.get("/api/auth/me", headers=bearer(token))
    assert me.status_code == 200 and me.json()["user"]["email"] == email


def test_expired_access_token_is_rejected():
    uid, _ = make_user()
    expired = jwt.encode({"sub": str(uid), "role": "user", "typ": "access", "iat": 1, "exp": 2}, JWT_SECRET, algorithm="HS256")
    assert client.get("/api/auth/me", headers=bearer(expired)).status_code == 401


def test_refresh_rotates_the_token_and_reuse_ends_every_session():
    _, email = register()
    c = fresh_client()
    login(email, c=c)
    first = c.cookies.get("refresh_token", path="/api/auth")
    assert c.post("/api/auth/refresh").status_code == 200
    second = c.cookies.get("refresh_token", path="/api/auth")
    assert second and second != first
    replay = fresh_client()
    replay.cookies.set("refresh_token", first, path="/api/auth")
    assert replay.post("/api/auth/refresh").status_code == 401
    assert c.post("/api/auth/refresh").status_code == 401  # the legitimate session was ended too


def test_logout_revokes_the_refresh_token():
    _, email = register()
    c = fresh_client()
    login(email, c=c)
    assert c.post("/api/auth/logout").status_code == 204
    assert c.post("/api/auth/refresh").status_code == 401


def test_deactivated_account_loses_access_and_cannot_sign_in():
    uid, email = make_user()
    token = login(email).json()["accessToken"]
    assert client.get("/api/auth/me", headers=bearer(token)).status_code == 200
    with srv.SessionLocal() as db:
        db.get(srv.User, uid).account_status = "inactive"
        db.commit()
    assert client.get("/api/auth/me", headers=bearer(token)).status_code == 401
    assert login(email).status_code == 403


# ----- roles and isolation -----

def test_non_admins_cannot_reach_admin_endpoints_or_other_users_details():
    uid_a, email_a = make_user()
    uid_b, _ = make_user()
    token_a = login(email_a).json()["accessToken"]
    assert client.get("/api/admin/users", headers=bearer(token_a)).status_code == 403
    assert client.get(f"/api/admin/users/{uid_b}", headers=bearer(token_a)).status_code == 403
    assert client.delete(f"/api/admin/users/{uid_b}", headers=bearer(token_a)).status_code == 403


def test_admin_lists_users_with_consistent_counts_and_search():
    token = admin_token()
    make_user(status="inactive", name="Dormant Person")
    r = client.get("/api/admin/users", headers=bearer(token))
    assert r.status_code == 200
    stats = r.json()["stats"]
    assert stats["total"] == stats["active"] + stats["inactive"] and stats["inactive"] >= 1
    found = client.get("/api/admin/users?q=dormant", headers=bearer(token)).json()["users"]
    assert found and all("dormant" in (u["fullName"] + u["email"]).lower() for u in found)


def test_admin_cannot_deactivate_or_delete_their_own_account():
    token = admin_token()
    me = client.get("/api/auth/me", headers=bearer(token)).json()["user"]
    assert client.patch(f"/api/admin/users/{me['id']}", headers=bearer(token), json={"accountStatus": "inactive"}).status_code == 400
    assert client.delete(f"/api/admin/users/{me['id']}", headers=bearer(token)).status_code == 400


def test_user_reminders_are_isolated_between_accounts():
    uid_a, email_a = make_user()
    uid_b, email_b = make_user()
    dev_a = client.post("/api/devices", headers=bearer(login(email_a).json()["accessToken"])).json()["token"]
    dev_b = client.post("/api/devices", headers=bearer(login(email_b).json()["accessToken"])).json()["token"]
    now = srv.now_ms()
    client.put("/api/reminders", headers={"Authorization": f"Bearer {dev_a}"}, json={"reminders": [{"id": "a1", "title": "A private", "fireAt": now + 60000}]})
    client.put("/api/reminders", headers={"Authorization": f"Bearer {dev_b}"}, json={"reminders": [{"id": "b1", "title": "B private", "fireAt": now + 60000}]})
    mine_a = client.get("/api/me/reminders", headers=bearer(login(email_a).json()["accessToken"])).json()
    mine_b = client.get("/api/me/reminders", headers=bearer(login(email_b).json()["accessToken"])).json()
    assert [r["title"] for r in mine_a] == ["A private"]
    assert [r["title"] for r in mine_b] == ["B private"]
    assert client.get("/api/me/reminders").status_code == 401


def test_device_registered_with_a_token_belongs_to_that_account():
    uid, email = make_user()
    token = login(email).json()["accessToken"]
    dev = client.post("/api/devices", headers=bearer(token)).json()["token"]
    with srv.SessionLocal() as db:
        row = db.scalar(select(srv.Device).where(srv.Device.token_hash == srv.digest(dev)))
        assert row.user_id == uid


def test_legacy_devices_are_claimed_by_the_owner_account():
    legacy = client.post("/api/devices").json()["token"]  # created before accounts existed
    with srv.SessionLocal() as db:
        owner_id, _ = make_user(role="admin")
        assert srv.claim_legacy_devices(db, owner_id) >= 1
        db.commit()
        row = db.scalar(select(srv.Device).where(srv.Device.token_hash == srv.digest(legacy)))
        assert row.user_id == owner_id


# ----- password reset and invitations -----

def test_password_reset_link_works_once_and_then_expires_the_old_password():
    uid, email = make_user()
    assert client.post("/api/auth/password/forgot", json={"email": email}).status_code == 202
    token = reset_token_from_outbox(email)
    new_pw = "Brand-new-pass-99"
    assert client.post("/api/auth/password/reset", json={"token": token, "password": new_pw, "confirmPassword": new_pw}).status_code == 204
    assert login(email, pw=new_pw).status_code == 200
    assert login(email, pw=PW).status_code == 401
    again = client.post("/api/auth/password/reset", json={"token": token, "password": new_pw, "confirmPassword": new_pw})
    assert again.status_code == 400


def test_forgot_password_gives_the_same_answer_for_unknown_emails():
    unknown = client.post("/api/auth/password/forgot", json={"email": unique_email("nobody")})
    _, email = make_user()
    known = client.post("/api/auth/password/forgot", json={"email": email})
    assert unknown.status_code == known.status_code == 202 and unknown.json() == known.json()


def test_expired_reset_link_is_rejected():
    uid, email = make_user()
    client.post("/api/auth/password/forgot", json={"email": email})
    token = reset_token_from_outbox(email)
    with srv.SessionLocal() as db:
        row = db.scalar(select(srv.ResetToken).where(srv.ResetToken.token_hash == srv.digest(token)))
        row.expires_at = srv.utcnow() - timedelta(minutes=1)
        db.commit()
    r = client.post("/api/auth/password/reset", json={"token": token, "password": "Another-pass-77", "confirmPassword": "Another-pass-77"})
    assert r.status_code == 400


def test_password_reset_signs_out_existing_sessions():
    _, email = make_user()
    c = fresh_client()
    login(email, c=c)
    client.post("/api/auth/password/forgot", json={"email": email})
    token = reset_token_from_outbox(email)
    client.post("/api/auth/password/reset", json={"token": token, "password": "Rotated-pass-55", "confirmPassword": "Rotated-pass-55"})
    assert c.post("/api/auth/refresh").status_code == 401


def test_admin_invitation_creates_an_account_without_sending_a_password():
    token = admin_token()
    email = unique_email("invited")
    r = client.post("/api/admin/users", headers=bearer(token), json={"fullName": "Invited Person", "email": email})
    assert r.status_code == 201
    msg = [m for m in srv.OUTBOX if m["to"] == email][-1]
    assert "password" in msg["subject"].lower() or "invited" in msg["subject"].lower()
    assert re.search(r"[A-Za-z0-9]{12,}", msg["body"]) and "Your password is never sent" in msg["body"]
    assert login(email).status_code == 401  # no usable password until the invitation link is used
    link = reset_token_from_outbox(email)
    assert client.post("/api/auth/password/reset", json={"token": link, "password": "Invite-pass-2026", "confirmPassword": "Invite-pass-2026"}).status_code == 204
    assert login(email, pw="Invite-pass-2026").status_code == 200


def test_admin_deletion_removes_the_account_and_its_reminders():
    uid, email = make_user()
    dev = client.post("/api/devices", headers=bearer(login(email).json()["accessToken"])).json()["token"]
    client.put("/api/reminders", headers={"Authorization": f"Bearer {dev}"}, json={"reminders": [{"id": "gone", "title": "Gone", "fireAt": srv.now_ms() + 60000}]})
    token = admin_token()
    assert client.delete(f"/api/admin/users/{uid}", headers=bearer(token)).status_code == 204
    assert login(email).status_code == 401
    with srv.SessionLocal() as db:
        assert db.scalar(select(srv.Device).where(srv.Device.token_hash == srv.digest(dev))) is None


def test_audit_trail_records_sign_in_activity():
    uid, email = make_user()
    login(email)
    token = admin_token()
    events = client.get(f"/api/admin/users/{uid}/activity", headers=bearer(token)).json()
    assert any(e["event"] == "login" for e in events)


# ----- logging and input handling -----

def test_secrets_never_appear_in_logs(caplog):
    caplog.set_level(logging.DEBUG)
    email = unique_email("logcheck")
    client.post("/api/auth/register", json={"fullName": "Log Check", "email": email, "password": PW, "confirmPassword": PW})
    login(email, pw="Wrong-password-1")
    r = login(email)
    token = r.json()["accessToken"]
    client.post("/api/auth/password/forgot", json={"email": email})
    reset = reset_token_from_outbox(email)
    text = caplog.text
    for secret in (PW, "Wrong-password-1", token, reset):
        assert secret not in text


def test_sql_style_input_is_rejected_or_treated_as_data():
    r = login("' OR 1=1 --@x.com")
    assert r.status_code in (401, 422)
    assert client.get("/api/admin/users?q=' OR 1=1 --", headers=bearer("x")).status_code == 401

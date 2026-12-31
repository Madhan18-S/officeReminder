"""Office Reminder server: accounts, sessions, admin, owner-scoped reminders, Web Push, static hosting."""
import asyncio
import json
import logging
import mimetypes
import os
import secrets
import smtplib
import time
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from pathlib import Path
from typing import Optional

import jwt
from fastapi import Depends, FastAPI, Header, HTTPException, Request, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from sqlalchemy import (BigInteger, Column, DateTime, ForeignKey, Integer, String, create_engine, delete, func,
                        inspect, or_, select, text, update)
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from server.security import (ACCESS_TTL, JWT_SECRET_IS_EPHEMERAL, REFRESH_TTL_REMEMBER, REFRESH_TTL_SESSION, RESET_TTL,
                             digest, hash_password, login_limiter, make_access_token, new_secret, password_problems,
                             read_access_token, register_limiter, verify_password, EMAIL_RE, PHONE_RE)

log = logging.getLogger("reminder")
DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:///./reminder.db")
WEB_DIR = Path(os.getenv("WEB_DIR", Path(__file__).resolve().parent.parent / "web"))
PUBLIC_URL = os.getenv("PUBLIC_URL", "http://localhost:8000").rstrip("/")  # set to your https domain in production
VAPID_PRIVATE_KEY = os.getenv("VAPID_PRIVATE_KEY", "")
VAPID_PUBLIC_KEY = os.getenv("VAPID_PUBLIC_KEY", "")
VAPID_SUBJECT = os.getenv("VAPID_SUBJECT", "mailto:admin@example.com")
REPEAT_MS = 15 * 60_000
INVITE_TTL = 72 * 3600
COOKIE = "refresh_token"
SHELL_PATHS = {"/", "/index.html", "/sw.js", "/config.js", "/manifest.webmanifest"}
mimetypes.add_type("application/manifest+json", ".webmanifest")
OUTBOX: list = []  # emails are kept here when SMTP is not configured (development and tests only)

engine = create_engine(DATABASE_URL, connect_args={"check_same_thread": False} if DATABASE_URL.startswith("sqlite") else {})
SessionLocal = sessionmaker(bind=engine, expire_on_commit=False)


def utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


class Base(DeclarativeBase):
    pass


class User(Base):
    __tablename__ = "users"
    id = Column(Integer, primary_key=True)
    full_name = Column(String(120), nullable=False)
    email = Column(String(254), unique=True, index=True, nullable=False)
    mobile_number = Column(String(20), nullable=True)
    password_hash = Column(String(255), nullable=False)
    role = Column(String(10), nullable=False, default="user")
    account_status = Column(String(10), nullable=False, default="active")
    created_at = Column(DateTime, nullable=False, default=utcnow)
    updated_at = Column(DateTime, nullable=False, default=utcnow, onupdate=utcnow)
    last_login = Column(DateTime, nullable=True)


class RefreshToken(Base):
    __tablename__ = "refresh_tokens"
    id = Column(Integer, primary_key=True)
    user_id = Column(Integer, ForeignKey("users.id"), index=True, nullable=False)
    token_hash = Column(String(64), unique=True, index=True, nullable=False)
    expires_at = Column(DateTime, nullable=False)
    revoked_at = Column(DateTime, nullable=True)


class ResetToken(Base):
    __tablename__ = "reset_tokens"
    id = Column(Integer, primary_key=True)
    user_id = Column(Integer, ForeignKey("users.id"), index=True, nullable=False)
    token_hash = Column(String(64), unique=True, index=True, nullable=False)
    purpose = Column(String(10), nullable=False)  # "reset" or "invite"
    expires_at = Column(DateTime, nullable=False)
    used_at = Column(DateTime, nullable=True)


class AuditEvent(Base):
    __tablename__ = "audit_events"
    id = Column(Integer, primary_key=True)
    user_id = Column(Integer, ForeignKey("users.id"), index=True, nullable=True)
    event = Column(String(40), nullable=False)
    detail = Column(String(200), nullable=False, default="")
    created_at = Column(DateTime, nullable=False, default=utcnow)


class Device(Base):
    __tablename__ = "devices"
    id = Column(Integer, primary_key=True)
    token_hash = Column(String(64), unique=True, index=True, nullable=False)
    user_id = Column(Integer, ForeignKey("users.id"), index=True, nullable=True)
    endpoint = Column(String, nullable=True)
    p256dh = Column(String, nullable=True)
    auth = Column(String, nullable=True)


class Reminder(Base):
    __tablename__ = "reminders"
    id = Column(Integer, primary_key=True)
    device_id = Column(Integer, ForeignKey("devices.id"), index=True, nullable=False)
    rid = Column(String(80), nullable=False)
    title = Column(String(200), nullable=False)
    fire_at = Column(BigInteger, nullable=False)
    next_at = Column(BigInteger, nullable=False)


Base.metadata.create_all(engine)


def migrate() -> None:
    """Idempotent upgrade for databases created before accounts existed. Use Alembic for larger changes."""
    with engine.begin() as conn:
        cols = {c["name"] for c in inspect(conn).get_columns("devices")}
        if "user_id" not in cols:
            conn.execute(text("ALTER TABLE devices ADD COLUMN user_id INTEGER REFERENCES users(id)"))


migrate()


def now_ms() -> int:
    return int(time.time() * 1000)


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def audit(db: Session, user_id: Optional[int], event: str, detail: str = "") -> None:
    db.add(AuditEvent(user_id=user_id, event=event, detail=detail[:200]))


def revoke_sessions(db: Session, user_id: int) -> None:
    db.execute(update(RefreshToken).where(RefreshToken.user_id == user_id, RefreshToken.revoked_at.is_(None))
               .values(revoked_at=utcnow()))


def issue_token(db: Session, user: User, purpose: str, ttl: int) -> str:
    raw = new_secret()
    db.add(ResetToken(user_id=user.id, token_hash=digest(raw), purpose=purpose,
                      expires_at=utcnow() + timedelta(seconds=ttl)))
    return raw


def send_email(to: str, subject: str, body: str) -> None:
    """Send through SMTP when SMTP_HOST is set; otherwise queue in OUTBOX. Never log the body."""
    masked = to[0] + "***@" + to.split("@")[1]
    host = os.getenv("SMTP_HOST")
    if not host:
        OUTBOX.append({"to": to, "subject": subject, "body": body})
        log.info("email queued for %s (SMTP not configured)", masked)
        return
    msg = EmailMessage()
    msg["From"], msg["To"], msg["Subject"] = os.getenv("SMTP_FROM", "no-reply@example.com"), to, subject
    msg.set_content(body)
    with smtplib.SMTP(host, int(os.getenv("SMTP_PORT", "587")), timeout=15) as smtp:
        smtp.starttls()
        smtp.login(os.getenv("SMTP_USER", ""), os.getenv("SMTP_PASSWORD", ""))
        smtp.send_message(msg)
    log.info("email sent to %s", masked)


def clean_email(value: str) -> str:
    email = value.strip().lower()
    if not EMAIL_RE.match(email):
        raise HTTPException(422, "Enter a valid email address.")
    return email


def public_user(u: User) -> dict:
    return {"id": u.id, "fullName": u.full_name, "email": u.email, "mobileNumber": u.mobile_number, "role": u.role,
            "accountStatus": u.account_status, "createdAt": u.created_at.isoformat(),
            "lastLogin": u.last_login.isoformat() if u.last_login else None}


def current_user(authorization: Optional[str] = Header(None), db: Session = Depends(get_db)) -> User:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(401, "Sign in to continue.")
    try:
        claims = read_access_token(authorization[7:])
    except jwt.PyJWTError:
        raise HTTPException(401, "Your session has ended. Sign in again.")
    user = db.get(User, int(claims["sub"]))
    if user is None or user.account_status != "active":
        raise HTTPException(401, "Your session has ended. Sign in again.")
    return user


def admin_user(user: User = Depends(current_user)) -> User:
    if user.role != "admin":
        raise HTTPException(403, "Administrators only.")
    return user


def optional_user(authorization: Optional[str] = Header(None), db: Session = Depends(get_db)) -> Optional[User]:
    return current_user(authorization, db) if authorization else None


def get_device(authorization: Optional[str] = Header(None), db: Session = Depends(get_db)) -> Device:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(401, "missing bearer token")
    device = db.scalar(select(Device).where(Device.token_hash == digest(authorization[7:])))
    if device is None:
        raise HTTPException(401, "unknown token")
    return device


def real_sender(sub: dict, payload: dict) -> int:
    from pywebpush import WebPushException, webpush
    if not VAPID_PRIVATE_KEY:
        raise RuntimeError("VAPID_PRIVATE_KEY is not set")
    try:
        webpush(subscription_info=sub, data=json.dumps(payload), vapid_private_key=VAPID_PRIVATE_KEY,
                vapid_claims={"sub": VAPID_SUBJECT}, ttl=3600)
        return 201
    except WebPushException as exc:
        return exc.response.status_code if exc.response is not None else 500


def run_due(db: Session, now: int, sender=None) -> int:
    sender = sender or real_sender
    sent = 0
    for r in db.scalars(select(Reminder).where(Reminder.next_at <= now)).all():
        dev = db.get(Device, r.device_id)
        if dev is None or not dev.endpoint:
            r.next_at = now + REPEAT_MS
            continue
        sub = {"endpoint": dev.endpoint, "keys": {"p256dh": dev.p256dh, "auth": dev.auth}}
        payload = {"title": f"Reminder: {r.title}", "body": "Open Reminder to mark it done or snooze.",
                   "tag": f"{r.device_id}-{r.rid}", "url": "/"}
        try:
            code = sender(sub, payload)
        except Exception:
            log.exception("push failed; will retry next cycle")
            continue
        if code in (404, 410):
            dev.endpoint = None
        else:
            sent += 1
        r.next_at = now + REPEAT_MS
    db.commit()
    return sent


def _tick() -> None:
    if not VAPID_PRIVATE_KEY:
        return
    with SessionLocal() as db:
        run_due(db, now_ms())


async def scheduler_loop() -> None:
    while True:
        try:
            await asyncio.to_thread(_tick)
        except Exception:
            log.exception("scheduler cycle failed")
        await asyncio.sleep(30)


def claim_legacy_devices(db: Session, owner_id: int) -> int:
    """Assign devices created before accounts existed to the owner account."""
    result = db.execute(update(Device).where(Device.user_id.is_(None)).values(user_id=owner_id))
    return result.rowcount or 0


def bootstrap_admin() -> None:
    """Create the first administrator from environment variables, then remove them from the environment."""
    email = os.getenv("BOOTSTRAP_ADMIN_EMAIL", "").strip().lower()
    password = os.getenv("BOOTSTRAP_ADMIN_PASSWORD", "")
    if not email or not password:
        return
    with SessionLocal() as db:
        if db.scalar(select(User.id).where(User.role == "admin")):
            return
        problems = password_problems(password, email)
        if problems:
            raise RuntimeError("BOOTSTRAP_ADMIN_PASSWORD is too weak: " + " ".join(problems))
        admin = User(full_name=os.getenv("BOOTSTRAP_ADMIN_NAME", "Administrator"), email=email,
                     password_hash=hash_password(password), role="admin")
        db.add(admin)
        db.flush()
        claimed = claim_legacy_devices(db, admin.id)
        audit(db, admin.id, "bootstrap_admin", f"claimed {claimed} legacy devices")
        db.commit()
        log.info("administrator account created; %d legacy devices assigned", claimed)


bootstrap_admin()


class ReminderIn(BaseModel):
    id: str = Field(min_length=1, max_length=80)
    title: str = Field(max_length=200)
    fireAt: int


class SyncIn(BaseModel):
    reminders: list[ReminderIn] = Field(default_factory=list, max_length=500)


class Keys(BaseModel):
    p256dh: str = Field(max_length=200)
    auth: str = Field(max_length=200)


class SubIn(BaseModel):
    endpoint: str = Field(max_length=2000)
    keys: Keys


class RegisterIn(BaseModel):
    fullName: str = Field(min_length=2, max_length=120)
    email: str = Field(max_length=254)
    mobileNumber: Optional[str] = Field(default=None, max_length=20)
    password: str = Field(max_length=128)
    confirmPassword: str = Field(max_length=128)


class LoginIn(BaseModel):
    email: str = Field(max_length=254)
    password: str = Field(max_length=128)
    remember: bool = False


class EmailIn(BaseModel):
    email: str = Field(max_length=254)


class ResetIn(BaseModel):
    token: str = Field(min_length=10, max_length=200)
    password: str = Field(max_length=128)
    confirmPassword: str = Field(max_length=128)


class InviteIn(BaseModel):
    fullName: str = Field(min_length=2, max_length=120)
    email: str = Field(max_length=254)
    role: str = Field(default="user", pattern="^(user|admin)$")


class StatusIn(BaseModel):
    accountStatus: str = Field(pattern="^(active|inactive)$")


DUMMY_HASH = hash_password(secrets.token_urlsafe(24))  # equalises login timing for unknown emails

@asynccontextmanager
async def lifespan(_app: FastAPI):
    task = None
    if not os.getenv("DISABLE_SCHEDULER"):
        task = asyncio.create_task(scheduler_loop())
    if JWT_SECRET_IS_EPHEMERAL:
        log.warning("JWT_SECRET is not set (32+ characters). Sessions end on every restart.")
    yield
    if task:
        task.cancel()



app = FastAPI(title="Office Reminder", version="2.0.0", lifespan=lifespan)




@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "same-origin"
    response.headers["Strict-Transport-Security"] = "max-age=31536000"
    if request.url.path in SHELL_PATHS:
        response.headers["Cache-Control"] = "no-cache"
    return response


def set_refresh_cookie(response: Response, raw: str, expires_at: datetime) -> None:
    max_age = max(0, int((expires_at - utcnow()).total_seconds()))
    response.set_cookie(COOKIE, raw, max_age=max_age, httponly=True,
                        secure=os.getenv("COOKIE_SECURE", "1") != "0", samesite="strict", path="/api/auth")


@app.get("/api/health")
def health():
    return {"ok": True}


# ----- accounts and sessions -----

@app.post("/api/auth/register", status_code=201)
def register(body: RegisterIn, request: Request, db: Session = Depends(get_db)):
    ip = request.client.host if request.client else "unknown"
    if register_limiter.blocked(ip):
        raise HTTPException(429, "Too many sign-up attempts. Try again later.")
    register_limiter.fail(ip)
    email = clean_email(body.email)
    if body.mobileNumber and not PHONE_RE.match(body.mobileNumber.strip()):
        raise HTTPException(422, "Enter a valid mobile number.")
    if body.password != body.confirmPassword:
        raise HTTPException(422, "The passwords do not match.")
    problems = password_problems(body.password, email)
    if problems:
        raise HTTPException(422, " ".join(problems))
    if db.scalar(select(User.id).where(User.email == email)):
        raise HTTPException(409, "An account with this email already exists.")
    user = User(full_name=body.fullName.strip(), email=email, mobile_number=(body.mobileNumber or "").strip() or None,
                password_hash=hash_password(body.password))
    db.add(user)
    db.flush()
    audit(db, user.id, "register")
    db.commit()
    return {"user": public_user(user)}


@app.post("/api/auth/login")
def login(body: LoginIn, request: Request, response: Response, db: Session = Depends(get_db)):
    email = clean_email(body.email)
    ip = request.client.host if request.client else "unknown"
    key = f"{ip}|{email}"
    if login_limiter.blocked(key):
        raise HTTPException(429, "Too many sign-in attempts. Try again in 15 minutes.")
    user = db.scalar(select(User).where(User.email == email))
    password_ok = verify_password(user.password_hash if user else DUMMY_HASH, body.password)
    if user is None or not password_ok:
        login_limiter.fail(key)
        if user:
            audit(db, user.id, "login_failed")
            db.commit()
        raise HTTPException(401, "The email or password is incorrect.")
    if user.account_status != "active":
        raise HTTPException(403, "This account is inactive. Contact an administrator.")
    login_limiter.reset(key)
    user.last_login = utcnow()
    raw = new_secret()
    expires_at = utcnow() + timedelta(seconds=REFRESH_TTL_REMEMBER if body.remember else REFRESH_TTL_SESSION)
    db.add(RefreshToken(user_id=user.id, token_hash=digest(raw), expires_at=expires_at))
    audit(db, user.id, "login")
    db.commit()
    set_refresh_cookie(response, raw, expires_at)
    return {"accessToken": make_access_token(user.id, user.role), "expiresIn": ACCESS_TTL, "user": public_user(user)}


@app.post("/api/auth/refresh")
def refresh(request: Request, response: Response, db: Session = Depends(get_db)):
    raw = request.cookies.get(COOKIE)
    row = db.scalar(select(RefreshToken).where(RefreshToken.token_hash == digest(raw))) if raw else None
    if row is None:
        raise HTTPException(401, "Your session has ended. Sign in again.")
    if row.revoked_at is not None:
        revoke_sessions(db, row.user_id)  # a used token came back: assume it was copied, end every session
        audit(db, row.user_id, "refresh_reuse_detected")
        db.commit()
        raise HTTPException(401, "Your session has ended. Sign in again.")
    user = db.get(User, row.user_id)
    if row.expires_at < utcnow() or user is None or user.account_status != "active":
        raise HTTPException(401, "Your session has ended. Sign in again.")
    row.revoked_at = utcnow()
    new_raw = new_secret()
    db.add(RefreshToken(user_id=user.id, token_hash=digest(new_raw), expires_at=row.expires_at))
    db.commit()
    set_refresh_cookie(response, new_raw, row.expires_at)
    return {"accessToken": make_access_token(user.id, user.role), "expiresIn": ACCESS_TTL, "user": public_user(user)}


@app.post("/api/auth/logout", status_code=204)
def logout(request: Request, response: Response, db: Session = Depends(get_db)):
    raw = request.cookies.get(COOKIE)
    if raw:
        row = db.scalar(select(RefreshToken).where(RefreshToken.token_hash == digest(raw)))
        if row and row.revoked_at is None:
            row.revoked_at = utcnow()
            audit(db, row.user_id, "logout")
            db.commit()
    response.delete_cookie(COOKIE, path="/api/auth")


@app.get("/api/auth/me")
def me(user: User = Depends(current_user)):
    return {"user": public_user(user)}


@app.post("/api/auth/password/forgot", status_code=202)
def forgot_password(body: EmailIn, db: Session = Depends(get_db)):
    email = clean_email(body.email)
    user = db.scalar(select(User).where(User.email == email))
    if user and user.account_status == "active":
        raw = issue_token(db, user, "reset", RESET_TTL)
        audit(db, user.id, "password_reset_requested")
        db.commit()
        send_email(user.email, "Reset your Office Reminder password",
                   f"Choose a new password within 30 minutes:\n{PUBLIC_URL}/reset?token={raw}\n\n"
                   "If you did not ask for this, ignore this email.")
    return {"status": "If an account exists for that email, a reset link has been sent."}


@app.post("/api/auth/password/reset", status_code=204)
def reset_password(body: ResetIn, db: Session = Depends(get_db)):
    if body.password != body.confirmPassword:
        raise HTTPException(422, "The passwords do not match.")
    row = db.scalar(select(ResetToken).where(ResetToken.token_hash == digest(body.token)))
    if row is None or row.used_at is not None or row.expires_at < utcnow():
        raise HTTPException(400, "This link is invalid or has expired. Request a new one.")
    user = db.get(User, row.user_id)
    if user is None or user.account_status != "active":
        raise HTTPException(400, "This link is invalid or has expired. Request a new one.")
    problems = password_problems(body.password, user.email)
    if problems:
        raise HTTPException(422, " ".join(problems))
    user.password_hash = hash_password(body.password)
    row.used_at = utcnow()
    revoke_sessions(db, user.id)
    audit(db, user.id, "password_changed")
    db.commit()


# ----- administration -----

@app.get("/api/admin/users")
def admin_list_users(q: str = "", status: str = "", admin: User = Depends(admin_user), db: Session = Depends(get_db)):
    stmt = select(User)
    if q.strip():
        like = f"%{q.strip().lower()}%"
        stmt = stmt.where(or_(func.lower(User.email).like(like), func.lower(User.full_name).like(like)))
    if status in ("active", "inactive"):
        stmt = stmt.where(User.account_status == status)
    users = db.scalars(stmt.order_by(User.created_at.desc()).limit(200)).all()
    total = db.scalar(select(func.count(User.id)))
    active = db.scalar(select(func.count(User.id)).where(User.account_status == "active"))
    return {"stats": {"total": total, "active": active, "inactive": total - active},
            "users": [public_user(u) for u in users]}


@app.post("/api/admin/users", status_code=201)
def admin_invite_user(body: InviteIn, admin: User = Depends(admin_user), db: Session = Depends(get_db)):
    email = clean_email(body.email)
    if db.scalar(select(User.id).where(User.email == email)):
        raise HTTPException(409, "An account with this email already exists.")
    user = User(full_name=body.fullName.strip(), email=email, password_hash=hash_password(new_secret()), role=body.role)
    db.add(user)
    db.flush()
    raw = issue_token(db, user, "invite", INVITE_TTL)
    audit(db, user.id, "invited", f"by admin {admin.id}")
    db.commit()
    send_email(email, "You are invited to Office Reminder",
               f"Create your password within 72 hours:\n{PUBLIC_URL}/reset?token={raw}\n\n"
               "Your password is never sent by email.")
    return {"user": public_user(user)}


def _user_or_404(db: Session, user_id: int) -> User:
    user = db.get(User, user_id)
    if user is None:
        raise HTTPException(404, "User not found.")
    return user


@app.get("/api/admin/users/{user_id}")
def admin_user_detail(user_id: int, admin: User = Depends(admin_user), db: Session = Depends(get_db)):
    user = _user_or_404(db, user_id)
    devices = db.scalar(select(func.count(Device.id)).where(Device.user_id == user.id))
    reminders = db.scalar(select(func.count(Reminder.id)).join(Device, Reminder.device_id == Device.id)
                          .where(Device.user_id == user.id))
    return {"user": public_user(user), "devices": devices, "reminders": reminders}


@app.get("/api/admin/users/{user_id}/activity")
def admin_user_activity(user_id: int, admin: User = Depends(admin_user), db: Session = Depends(get_db)):
    _user_or_404(db, user_id)
    rows = db.scalars(select(AuditEvent).where(AuditEvent.user_id == user_id)
                      .order_by(AuditEvent.created_at.desc()).limit(50)).all()
    return [{"event": r.event, "at": r.created_at.isoformat(), "detail": r.detail} for r in rows]


@app.patch("/api/admin/users/{user_id}")
def admin_set_status(user_id: int, body: StatusIn, admin: User = Depends(admin_user), db: Session = Depends(get_db)):
    user = _user_or_404(db, user_id)
    if user.id == admin.id and body.accountStatus == "inactive":
        raise HTTPException(400, "You cannot deactivate your own account.")
    user.account_status = body.accountStatus
    if body.accountStatus == "inactive":
        revoke_sessions(db, user.id)
    audit(db, user.id, f"account_{body.accountStatus}", f"by admin {admin.id}")
    db.commit()
    return {"user": public_user(user)}


@app.post("/api/admin/users/{user_id}/reset-link", status_code=202)
def admin_send_reset(user_id: int, admin: User = Depends(admin_user), db: Session = Depends(get_db)):
    user = _user_or_404(db, user_id)
    raw = issue_token(db, user, "reset", RESET_TTL)
    audit(db, user.id, "reset_link_sent", f"by admin {admin.id}")
    db.commit()
    send_email(user.email, "Reset your Office Reminder password",
               f"Choose a new password within 30 minutes:\n{PUBLIC_URL}/reset?token={raw}")
    return {"status": "sent"}


@app.delete("/api/admin/users/{user_id}", status_code=204)
def admin_delete_user(user_id: int, admin: User = Depends(admin_user), db: Session = Depends(get_db)):
    user = _user_or_404(db, user_id)
    if user.id == admin.id:
        raise HTTPException(400, "You cannot delete your own account.")
    device_ids = [d.id for d in db.scalars(select(Device).where(Device.user_id == user.id)).all()]
    if device_ids:
        db.execute(delete(Reminder).where(Reminder.device_id.in_(device_ids)))
    db.execute(delete(Device).where(Device.user_id == user.id))
    db.execute(delete(RefreshToken).where(RefreshToken.user_id == user.id))
    db.execute(delete(ResetToken).where(ResetToken.user_id == user.id))
    db.execute(update(AuditEvent).where(AuditEvent.user_id == user.id).values(user_id=None))
    db.delete(user)
    audit(db, None, "account_deleted", f"user {user_id} by admin {admin.id}")
    db.commit()


# ----- owner-scoped data -----

@app.get("/api/me/reminders")
def my_reminders(user: User = Depends(current_user), db: Session = Depends(get_db)):
    rows = db.scalars(select(Reminder).join(Device, Reminder.device_id == Device.id)
                      .where(Device.user_id == user.id)).all()
    return [{"id": r.rid, "title": r.title, "fireAt": r.fire_at} for r in rows]


# ----- devices, push, reminder sync (unchanged contract; devices can now be linked to an account) -----

@app.post("/api/devices", status_code=201)
def create_device(owner: Optional[User] = Depends(optional_user), db: Session = Depends(get_db)):
    token = new_secret()
    db.add(Device(token_hash=digest(token), user_id=owner.id if owner else None))
    db.commit()
    return {"token": token}


@app.get("/api/push/public-key")
def public_key():
    return {"publicKey": VAPID_PUBLIC_KEY}


@app.post("/api/push/subscribe", status_code=204)
def subscribe(body: SubIn, device: Device = Depends(get_device), db: Session = Depends(get_db)):
    if not body.endpoint.startswith("https://"):
        raise HTTPException(422, "push endpoint must use https")
    device.endpoint, device.p256dh, device.auth = body.endpoint, body.keys.p256dh, body.keys.auth
    db.commit()


@app.delete("/api/push/subscribe", status_code=204)
def unsubscribe(device: Device = Depends(get_device), db: Session = Depends(get_db)):
    device.endpoint = device.p256dh = device.auth = None
    db.commit()


@app.get("/api/reminders")
def list_reminders(device: Device = Depends(get_device), db: Session = Depends(get_db)):
    rows = db.scalars(select(Reminder).where(Reminder.device_id == device.id)).all()
    return [{"id": r.rid, "title": r.title, "fireAt": r.fire_at} for r in rows]


@app.put("/api/reminders")
def sync_reminders(body: SyncIn, device: Device = Depends(get_device), db: Session = Depends(get_db)):
    incoming = {r.id: r for r in body.reminders}
    existing = {r.rid: r for r in db.scalars(select(Reminder).where(Reminder.device_id == device.id)).all()}
    for rid, row in existing.items():
        if rid not in incoming:
            db.delete(row)
    for rid, inc in incoming.items():
        row = existing.get(rid)
        if row is None:
            db.add(Reminder(device_id=device.id, rid=rid, title=inc.title, fire_at=inc.fireAt, next_at=inc.fireAt))
        else:
            row.title = inc.title
            if inc.fireAt > row.fire_at:
                row.fire_at, row.next_at = inc.fireAt, inc.fireAt
    db.commit()
    return {"count": len(incoming)}


app.mount("/", StaticFiles(directory=WEB_DIR, html=True), name="web")

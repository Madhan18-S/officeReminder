"""Create development test accounts. Refuses to run unless APP_ENV=development."""
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
if os.getenv("APP_ENV") != "development":
    sys.exit("dev_seed.py only runs with APP_ENV=development. Never seed test accounts in production.")

import server.app as srv  # noqa: E402

PASSWORD = os.getenv("DEV_TEST_PASSWORD", "Dev-only-pass-2026")  # change before sharing a dev server
ACCOUNTS = [("Alice Test", "alice@test.local", "user"), ("Bob Test", "bob@test.local", "user"),
            ("Admin Test", "admin@test.local", "admin")]

with srv.SessionLocal() as db:
    for name, email, role in ACCOUNTS:
        if db.query(srv.User).filter_by(email=email).first():
            continue
        db.add(srv.User(full_name=name, email=email, password_hash=srv.hash_password(PASSWORD), role=role))
        print(f"created {role} {email}")
    db.commit()

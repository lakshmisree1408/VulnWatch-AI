"""Explicit local administration; registration never creates an administrator."""

import argparse

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from app.auth.service import now
from app.core.config import Settings
from app.db.models import Alert, AuthSession, Software, User
from app.db.session import build_engine


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["promote", "claim-legacy", "revoke"])
    parser.add_argument("--username", required=True)
    args = parser.parse_args()
    settings = Settings()
    if not settings.database_url:
        parser.error("DATABASE_URL is required.")
    engine = build_engine(settings.database_url.get_secret_value())
    try:
        with Session(engine) as session, session.begin():
            user = session.scalar(
                select(User).where(User.username == args.username.lower())
            )
            if not user:
                parser.error("Register the account in the UI first.")
            if args.action == "promote":
                user.is_admin = True
            elif args.action == "claim-legacy":
                if not user.is_admin:
                    parser.error("Promote the designated owner first.")
                for model in (Software, Alert):
                    session.execute(
                        update(model)
                        .where(model.owner_id.is_(None))
                        .values(owner_id=user.id)
                    )
            else:
                session.execute(
                    update(AuthSession)
                    .where(AuthSession.user_id == user.id)
                    .values(revoked_at=now())
                )
        print("Local administration completed. No credentials displayed.")
    finally:
        engine.dispose()


if __name__ == "__main__":
    main()

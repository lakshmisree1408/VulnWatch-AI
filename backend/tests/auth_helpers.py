"""Explicit auth dependency replacement for legacy feature-unit tests ONLY.
Production auth is never disabled. test_auth.py exercises real cookies/ownership.
"""

from types import SimpleNamespace

from sqlalchemy.orm import Session

from app.auth.service import current_user
from app.db.models import User
from app.main import create_app

TEST_USER_ID = "00000000-0000-0000-0000-000000000007"


def create_feature_app(*args, **kwargs):
    app = create_app(*args, **kwargs)

    def identity():
        if app.state.db_engine is not None:
            with Session(app.state.db_engine) as session:
                if session.get(User, TEST_USER_ID) is None:
                    session.add(
                        User(
                            id=TEST_USER_ID,
                            username="feature_test_user",
                            password_hash="not-a-login-hash",
                            is_admin=True,
                            is_active=True,
                        )
                    )
                    session.commit()
        return SimpleNamespace(
            id=TEST_USER_ID, username="feature_test_user", is_admin=True
        )

    app.dependency_overrides[current_user] = identity
    return app

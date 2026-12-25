from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, ConfigDict, Field, field_validator
from sqlalchemy import select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.auth.service import (
    DUMMY_HASH,
    auth_attempt,
    cookie_name,
    csrf,
    current_user,
    hasher,
    issue,
    lookup,
    new_user,
    now,
    public_user,
    verify_password,
)
from app.db.models import AuthSession, User
from app.db.session import get_session

router = APIRouter(tags=["authentication"])


class Credentials(BaseModel):
    model_config = ConfigDict(extra="forbid")
    username: str = Field(
        min_length=3, max_length=50, pattern=r"^[a-zA-Z0-9_][a-zA-Z0-9_.-]{2,49}$"
    )
    password: str = Field(min_length=12, max_length=128)

    @field_validator("username")
    @classmethod
    def normalized(cls, value):
        return value.lower()


@router.get("/session")
def bootstrap(
    request: Request, response: Response, session: Session = Depends(get_session)
):
    response.headers["Cache-Control"] = "no-store"
    value = lookup(request, session)
    if value:
        user = session.get(User, value.user_id) if value.user_id else None
        if value.user_id and (not user or not user.is_active):
            raise HTTPException(401, "Account unavailable.")
        return {
            "user": public_user(user),
            "csrf_token": value.csrf_token,
            "expires_at": value.expires_at,
        }
    with auth_attempt(request):
        return issue(request, response, session)


@router.post("/register", status_code=201)
def register(
    body: Credentials,
    request: Request,
    response: Response,
    session: Session = Depends(get_session),
):
    previous = lookup(request, session)
    csrf(request, previous)
    with auth_attempt(request):
        if session.scalar(select(User.id).where(User.username == body.username)):
            raise HTTPException(409, "Unable to register this account.")
        user = new_user(body.username, body.password)
        session.add(user)
        try:
            session.flush()
        except IntegrityError:
            session.rollback()
            raise HTTPException(409, "Unable to register this account.") from None
        return issue(request, response, session, user, previous)


@router.post("/login")
def login(
    body: Credentials,
    request: Request,
    response: Response,
    session: Session = Depends(get_session),
):
    previous = lookup(request, session)
    csrf(request, previous)
    with auth_attempt(request, body.username):
        user = session.scalar(select(User).where(User.username == body.username))
        valid = verify_password(
            user.password_hash if user else DUMMY_HASH, body.password
        )
        if not valid or not user or not user.is_active:
            raise HTTPException(401, "Invalid username or password.")
        if hasher.check_needs_rehash(user.password_hash):
            user.password_hash = hasher.hash(body.password)
        return issue(request, response, session, user, previous)


@router.get("/me")
def me(user: User = Depends(current_user)):
    return public_user(user)


@router.post("/logout", status_code=204)
def logout(
    request: Request,
    response: Response,
    user: User = Depends(current_user),
    session: Session = Depends(get_session),
):
    lookup(request, session).revoked_at = now()
    session.commit()
    response.delete_cookie(
        cookie_name(request.app.state.settings),
        path="/",
        secure=request.app.state.settings.environment == "production"
        or request.app.state.settings.session_cookie_secure,
        httponly=True,
        samesite="lax",
    )
    response.headers["Cache-Control"] = "no-store"


@router.post("/revoke-all", status_code=204)
def revoke_all(
    request: Request,
    response: Response,
    user: User = Depends(current_user),
    session: Session = Depends(get_session),
):
    session.execute(
        update(AuthSession)
        .where(AuthSession.user_id == user.id)
        .values(revoked_at=now())
    )
    session.commit()
    response.delete_cookie(
        cookie_name(request.app.state.settings),
        path="/",
        secure=request.app.state.settings.environment == "production"
        or request.app.state.settings.session_cookie_secure,
        httponly=True,
        samesite="lax",
    )
    response.headers["Cache-Control"] = "no-store"

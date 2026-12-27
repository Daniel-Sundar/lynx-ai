"""Authentication & user profile endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy.orm import Session

from app.core.deps import get_current_user, record_audit_log
from app.core.security import (
    create_access_token,
    create_refresh_token,
    decode_token,
    ensure_utc,
    hash_password,
    hash_token,
    utcnow,
    verify_password,
)
from app.database.session import get_db
from app.models.entities import RefreshToken, Role, User
from app.schemas import (
    LoginRequest,
    LogoutRequest,
    RefreshRequest,
    RegisterRequest,
    TokenResponse,
    UserOut,
    UserUpdateRequest,
)

router = APIRouter(prefix="/auth", tags=["Authentication"])


def _user_out(user: User) -> UserOut:
    return UserOut(
        id=user.id,
        email=user.email,
        full_name=user.full_name,
        role=user.role.name if user.role else "viewer",
        department=user.department,
        is_active=user.is_active,
        theme_preference=user.theme_preference,
        notifications_enabled=user.notifications_enabled,
        last_login_at=user.last_login_at,
        created_at=user.created_at,
    )


def _issue_tokens(db: Session, user: User) -> TokenResponse:
    role_name = user.role.name if user.role else "analyst"
    access_token, expires_in = create_access_token(
        subject=user.id, role=role_name, email=user.email
    )
    raw_refresh, jti, expires_at = create_refresh_token(subject=user.id)
    db.add(
        RefreshToken(
            user_id=user.id,
            jti=jti,
            token_hash=hash_token(raw_refresh),
            expires_at=expires_at,
        )
    )
    db.commit()
    return TokenResponse(
        access_token=access_token,
        refresh_token=raw_refresh,
        expires_in=expires_in,
        user=_user_out(user),
    )


@router.post("/register", response_model=TokenResponse, status_code=status.HTTP_201_CREATED)
def register(payload: RegisterRequest, request: Request, db: Session = Depends(get_db)):
    email = payload.email.lower().strip()
    if db.query(User).filter(User.email == email).first() is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="An account with this email address already exists.",
        )

    analyst_role = db.query(Role).filter(Role.name == "analyst").first()
    if analyst_role is None:
        analyst_role = Role(name="analyst", description="Security Analyst", permissions={"scan": True, "incidents": True})
        db.add(analyst_role)
        db.flush()

    user = User(
        email=email,
        full_name=payload.full_name.strip(),
        password_hash=hash_password(payload.password),
        role_id=analyst_role.id,
        department=payload.department.strip() or "Security Operations",
        last_login_at=utcnow(),
    )
    db.add(user)
    db.commit()
    db.refresh(user)

    record_audit_log(
        db, "auth.register", user=user, resource_type="user", resource_id=user.id, request=request
    )
    return _issue_tokens(db, user)


@router.post("/login", response_model=TokenResponse)
def login(payload: LoginRequest, request: Request, db: Session = Depends(get_db)):
    email = payload.email.lower().strip()
    user = db.query(User).filter(User.email == email).first()
    if user is None or not verify_password(payload.password, user.password_hash):
        record_audit_log(
            db,
            "auth.login_failed",
            resource_type="user",
            request=request,
            status_value="failure",
            details={"email_domain": email.split("@")[-1] if "@" in email else "unknown"},
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password.",
        )
    if not user.is_active:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Account is disabled.")

    user.last_login_at = utcnow()
    db.commit()
    record_audit_log(
        db, "auth.login", user=user, resource_type="user", resource_id=user.id, request=request
    )
    return _issue_tokens(db, user)


@router.post("/refresh", response_model=TokenResponse)
def refresh(payload: RefreshRequest, db: Session = Depends(get_db)):
    try:
        decoded = decode_token(payload.refresh_token, expected_type="refresh")
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=str(exc)) from exc

    jti = decoded.get("jti")
    user_id = decoded.get("sub")
    stored = db.query(RefreshToken).filter(RefreshToken.jti == jti).first()
    if stored is None or stored.revoked_at is not None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED, detail="Refresh token is invalid or revoked."
        )
    if stored.token_hash != hash_token(payload.refresh_token):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED, detail="Refresh token mismatch."
        )
    exp = ensure_utc(stored.expires_at)
    if exp is not None and exp < utcnow():
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Refresh token expired.")

    user = db.query(User).filter(User.id == user_id).first()
    if user is None or not user.is_active:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="User not active.")

    # Rotate refresh token
    stored.revoked_at = utcnow()
    db.commit()
    return _issue_tokens(db, user)


@router.post("/logout")
def logout(
    payload: LogoutRequest,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    if payload.refresh_token:
        thash = hash_token(payload.refresh_token)
        token_row = (
            db.query(RefreshToken)
            .filter(RefreshToken.user_id == current_user.id, RefreshToken.token_hash == thash)
            .first()
        )
        if token_row and token_row.revoked_at is None:
            token_row.revoked_at = utcnow()
            db.commit()
    record_audit_log(
        db, "auth.logout", user=current_user, resource_type="user", resource_id=current_user.id, request=request
    )
    return {"message": "Signed out successfully."}


@router.get("/me", response_model=UserOut)
def get_me(current_user: User = Depends(get_current_user)):
    return _user_out(current_user)


@router.patch("/me", response_model=UserOut)
def update_me(
    payload: UserUpdateRequest,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    if payload.full_name is not None:
        current_user.full_name = payload.full_name.strip()
    if payload.department is not None:
        current_user.department = payload.department.strip()
    if payload.theme_preference is not None:
        current_user.theme_preference = payload.theme_preference
    if payload.notifications_enabled is not None:
        current_user.notifications_enabled = payload.notifications_enabled
    db.commit()
    db.refresh(current_user)
    record_audit_log(
        db, "user.update_profile", user=current_user, resource_type="user", resource_id=current_user.id, request=request
    )
    return _user_out(current_user)

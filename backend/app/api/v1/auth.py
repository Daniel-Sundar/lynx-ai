"""Authentication & user profile endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.deps import get_current_user, record_audit_log, require_roles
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
    AdminUserUpdate,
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


@router.get("/config")
def auth_config():
    """What the sign-in page may offer. Demo credentials appear only when demo accounts exist."""
    s = get_settings()
    demo = {"email": s.demo_analyst_email, "password": s.demo_analyst_password} if s.seed_demo_data else None
    return {"allow_registration": s.allow_registration, "signup_role": s.signup_role, "demo_account": demo}


@router.post("/register", response_model=TokenResponse, status_code=status.HTTP_201_CREATED)
def register(payload: RegisterRequest, request: Request, db: Session = Depends(get_db)):
    settings = get_settings()
    if not settings.allow_registration:
        raise HTTPException(status_code=403, detail="Sign-up is closed. Ask an administrator for an account.")
    email = payload.email.lower().strip()
    if db.query(User).filter(User.email == email).first() is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="An account with this email address already exists.",
        )

    signup_role = db.query(Role).filter(Role.name == settings.signup_role).one()

    user = User(
        email=email,
        full_name=payload.full_name.strip(),
        password_hash=hash_password(payload.password),
        role_id=signup_role.id,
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


@router.get("/users", response_model=list[UserOut])
def list_users(_admin: User = Depends(require_roles("admin")), db: Session = Depends(get_db)):
    return [_user_out(u) for u in db.query(User).order_by(User.created_at.desc()).limit(500)]


@router.patch("/users/{user_id}", response_model=UserOut)
def update_user(
    user_id: str,
    payload: AdminUserUpdate,
    request: Request,
    admin: User = Depends(require_roles("admin")),
    db: Session = Depends(get_db),
):
    target = db.get(User, user_id)
    if target is None:
        raise HTTPException(status_code=404, detail="User not found.")
    if target.id == admin.id:
        raise HTTPException(status_code=400, detail="You cannot change your own role or disable yourself.")
    if payload.role is not None:
        target.role_id = db.query(Role).filter(Role.name == payload.role).one().id
    if payload.is_active is not None:
        target.is_active = payload.is_active
        if not payload.is_active:
            db.query(RefreshToken).filter(RefreshToken.user_id == target.id, RefreshToken.revoked_at.is_(None)).update(
                {"revoked_at": utcnow()}
            )
    db.commit()
    db.refresh(target)
    record_audit_log(
        db, "user.admin_update", user=admin, resource_type="user", resource_id=target.id, request=request,
        details=payload.model_dump(exclude_none=True),
    )
    return _user_out(target)

import secrets
import time
from typing import Any, Dict, Optional

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from app.config import settings
from app.core.security import (
    LoginRateLimiter,
    build_totp_uri,
    check_admin_password_strength,
    cipher,
    consume_admin_totp_step,
    generate_totp_secret,
    get_client_ip,
    get_current_admin,
    hash_password,
    login_rate_limiter,
    request_token,
    session_digest,
    verify_dummy_password,
    verify_password,
    verify_totp_code_with_step,
)
from app.db.database import begin_sqlite_tx, get_db
from app.db.models import AdminSession, AdminUser, SystemSetting, utcnow
from app.services.audit_service import record_audit

router = APIRouter(prefix="/api/auth", tags=["认证"])
_ip_flood_limiter = LoginRateLimiter(max_attempts=35, window_seconds=300)


class LoginRequest(BaseModel):
    username: str = Field(default="admin", max_length=64)
    password: str = Field(..., max_length=256)
    totp_code: Optional[str] = Field(default=None, max_length=16)


class ChangePasswordRequest(BaseModel):
    current_password: str = Field(..., max_length=256)
    new_password: str = Field(..., max_length=256)
    confirm_password: str = Field(..., max_length=256)
    keep_session: bool = False


class TotpSetupRequest(BaseModel):
    password: str = Field(..., max_length=256)


class TotpEnableRequest(BaseModel):
    password: str = Field(..., max_length=256)
    secret: str = Field(..., min_length=16, max_length=64)
    code: str = Field(..., min_length=6, max_length=12)


class TotpDisableRequest(BaseModel):
    password: str = Field(..., max_length=256)
    code: str = Field(..., min_length=6, max_length=12)


def _issue_session_cookie(response: Response, db: Session, username: str) -> str:
    token = secrets.token_urlsafe(40)
    now = int(time.time())
    db.add(
        AdminSession(
            digest=session_digest(token),
            username=username,
            expires=now + settings.session_ttl_hours * 3600,
        )
    )
    response.set_cookie(
        key=settings.cookie_name,
        value=token,
        httponly=True,
        samesite="lax",
        secure=settings.cookie_secure,
        max_age=settings.session_ttl_hours * 3600,
        path="/",
    )
    return token


@router.post("/login")
def login(payload: LoginRequest, request: Request, response: Response, db: Session = Depends(get_db)) -> Any:
    ip = get_client_ip(request)
    username = (payload.username or "admin").strip()[:64] or "admin"
    rate_key = f"login:{ip}:{username.lower()}"
    _ip_flood_limiter.check(ip)
    login_rate_limiter.check(rate_key)

    user = db.scalar(select(AdminUser).where(AdminUser.username == username))
    if not user:
        verify_dummy_password(payload.password)
        login_rate_limiter.record_failure(rate_key)
        _ip_flood_limiter.record_failure(ip)
        record_audit("auth", "管理员登录失败", status="failed", actor=username, ip_address=ip, db=db)
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="用户名或密码错误")

    if not verify_password(payload.password, user.password_hash):
        login_rate_limiter.record_failure(rate_key)
        _ip_flood_limiter.record_failure(ip)
        record_audit("auth", "管理员登录失败", status="failed", actor=username, ip_address=ip, db=db)
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="用户名或密码错误")

    verified_hash = user.password_hash
    if user.totp_enabled and user.totp_secret_enc and (not payload.totp_code or not payload.totp_code.strip()):
        return JSONResponse(
            {"detail": "请输入 6 位两步验证动态口令", "totp_required": True},
            status_code=status.HTTP_401_UNAUTHORIZED,
        )

    # Acquire SQLite write lock before verifying/consuming TOTP step and issuing session.
    begin_sqlite_tx(db, immediate=True)
    db.refresh(user)
    if user.password_hash != verified_hash:
        db.rollback()
        raise HTTPException(401, "密码已更新，请重新登录")

    if user.totp_enabled and user.totp_secret_enc:
        if not payload.totp_code or not payload.totp_code.strip():
            db.rollback()
            return JSONResponse(
                {"detail": "请输入 6 位两步验证动态口令", "totp_required": True},
                status_code=status.HTTP_401_UNAUTHORIZED,
            )
        if not consume_admin_totp_step(db, user, payload.totp_code, commit=False):
            login_rate_limiter.record_failure(rate_key)
            _ip_flood_limiter.record_failure(ip)
            record_audit("auth", "两步验证口令错误", status="failed", actor=user.username, ip_address=ip, db=db)
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="动态口令错误或已过期")

    login_rate_limiter.reset(rate_key)
    now = int(time.time())
    db.execute(delete(AdminSession).where(AdminSession.expires <= now))
    token = _issue_session_cookie(response, db, user.username)
    record_audit("auth", "管理员登录成功", status="success", actor=user.username, ip_address=ip, db=db)
    return {
        "username": user.username,
        "is_default_password": bool(user.is_default_password),
        "totp_enabled": bool(user.totp_enabled),
        "timezone": (db.get(SystemSetting, "timezone") or SystemSetting(value=settings.timezone)).value,
        "version": settings.app_version,
        **({"token": token} if request.headers.get("x-api-client") == "bearer" else {}),
    }


@router.post("/logout")
def logout(request: Request, response: Response, db: Session = Depends(get_db)) -> Dict[str, Any]:
    tok = request_token(request)
    if tok:
        db.execute(delete(AdminSession).where(AdminSession.digest == session_digest(tok)))
        db.commit()
    response.delete_cookie(
        key=settings.cookie_name,
        path="/",
        httponly=True,
        samesite="lax",
        secure=settings.cookie_secure,
    )
    return {"ok": True}


@router.get("/me")
def me(request: Request, admin: str = Depends(get_current_admin), db: Session = Depends(get_db)) -> Dict[str, Any]:
    user = db.scalar(select(AdminUser).where(AdminUser.username == admin))
    if not user:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="账号不存在")
    tz_row = db.get(SystemSetting, "timezone")
    effective_tz = (tz_row.value.strip() if tz_row and tz_row.value else "") or settings.timezone
    now = int(time.time())
    active_sessions = (
        db.scalar(
            select(func.count(AdminSession.digest)).where(
                AdminSession.username == user.username, AdminSession.expires > now
            )
        )
        or 1
    )
    return {
        "username": user.username,
        "is_default_password": bool(user.is_default_password),
        "totp_enabled": bool(user.totp_enabled),
        "active_sessions": int(active_sessions),
        "timezone": effective_tz,
        "version": settings.app_version,
    }


@router.post("/revoke-other-sessions")
def revoke_other_sessions(
    request: Request,
    admin: str = Depends(get_current_admin),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    current_digest = session_digest(request_token(request))
    res = db.execute(
        delete(AdminSession).where(AdminSession.username == admin, AdminSession.digest != current_digest)
    )
    revoked = int(res.rowcount or 0)
    db.commit()
    record_audit(
        "auth",
        "吊销其他已登录会话",
        status="success",
        actor=admin,
        detail=f"清除 {revoked} 个其他终端会话",
        ip_address=get_client_ip(request),
        db=db,
    )
    return {"ok": True, "revoked": revoked}


@router.post("/change-password")
def change_password(
    payload: ChangePasswordRequest,
    request: Request,
    response: Response,
    admin: str = Depends(get_current_admin),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    ip = get_client_ip(request)
    rate_key = f"chgpw:{ip}:{admin}"
    login_rate_limiter.check(rate_key)

    ok, msg = check_admin_password_strength(payload.new_password)
    if not ok:
        raise HTTPException(status_code=400, detail=msg or "新密码不符合强度要求")
    if payload.new_password != payload.confirm_password:
        raise HTTPException(status_code=400, detail="两次输入的新密码不一致")

    user = db.scalar(select(AdminUser).where(AdminUser.username == admin))
    if not user or not verify_password(payload.current_password, user.password_hash):
        login_rate_limiter.record_failure(rate_key)
        record_audit("auth", "修改管理员密码验证失败", status="failed", actor=admin, ip_address=ip, db=db)
        raise HTTPException(status_code=400, detail="当前密码不正确")

    if payload.current_password == payload.new_password:
        raise HTTPException(400, "请使用不同的新密码")

    login_rate_limiter.reset(rate_key)
    user.password_hash = hash_password(payload.new_password)
    db.execute(delete(AdminSession).where(AdminSession.username == user.username))
    user.is_default_password = False
    user.updated_at = utcnow()

    session_rotated = False
    if payload.keep_session:
        _issue_session_cookie(response, db, user.username)
        session_rotated = True

    db.commit()
    record_audit(
        "auth",
        "修改管理员密码",
        status="success",
        actor=admin,
        ip_address=ip,
        db=db,
    )
    return {
        "ok": True,
        "is_default_password": bool(user.is_default_password),
        "session_rotated": session_rotated,
    }


@router.post("/totp/setup")
def totp_setup(
    payload: TotpSetupRequest,
    request: Request,
    admin: str = Depends(get_current_admin),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    ip = get_client_ip(request)
    rate_key = f"totp:{ip}:{admin}"
    login_rate_limiter.check(rate_key)
    user = db.scalar(select(AdminUser).where(AdminUser.username == admin))
    if not user or not verify_password(payload.password, user.password_hash):
        login_rate_limiter.record_failure(rate_key)
        raise HTTPException(status_code=400, detail="当前管理员密码不正确")
    login_rate_limiter.reset(rate_key)
    secret = generate_totp_secret()
    return {
        "secret": secret,
        "otpauth_uri": build_totp_uri(secret, user.username),
        "issuer": "Office365 Manager",
        "account": user.username,
    }


@router.post("/totp/enable")
def totp_enable(
    payload: TotpEnableRequest,
    request: Request,
    admin: str = Depends(get_current_admin),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    ip = get_client_ip(request)
    rate_key = f"totp:{ip}:{admin}"
    login_rate_limiter.check(rate_key)
    user = db.scalar(select(AdminUser).where(AdminUser.username == admin))
    if not user or not verify_password(payload.password, user.password_hash):
        login_rate_limiter.record_failure(rate_key)
        record_audit("auth", "启用管理员两步验证密码校验失败", status="failed", actor=admin, ip_address=ip, db=db)
        raise HTTPException(status_code=400, detail="当前管理员密码不正确")
    verified_hash = user.password_hash
    begin_sqlite_tx(db, immediate=True)
    db.refresh(user)
    if user.password_hash != verified_hash:
        db.rollback()
        raise HTTPException(status_code=401, detail="密码已更新，请重新登录")
    clean_secret = payload.secret.strip().upper()
    ok_totp, matched_step = verify_totp_code_with_step(
        clean_secret, payload.code, last_used_step=user.totp_last_used_step
    )
    if not ok_totp:
        login_rate_limiter.record_failure(rate_key)
        record_audit("auth", "启用管理员两步验证动态口令校验失败", status="failed", actor=admin, ip_address=ip, db=db)
        raise HTTPException(status_code=400, detail="动态口令校验失败，请核对验证器时间")
    login_rate_limiter.reset(rate_key)
    user.totp_secret_enc = cipher.encrypt(clean_secret)
    user.totp_enabled = True
    user.totp_last_used_step = matched_step
    user.updated_at = utcnow()
    db.commit()
    record_audit("auth", "启用管理员两步验证 (TOTP)", status="success", actor=admin, ip_address=ip, db=db)
    return {"ok": True, "totp_enabled": True}


@router.post("/totp/disable")
def totp_disable(
    payload: TotpDisableRequest,
    request: Request,
    admin: str = Depends(get_current_admin),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    ip = get_client_ip(request)
    rate_key = f"totp:{ip}:{admin}"
    login_rate_limiter.check(rate_key)
    user = db.scalar(select(AdminUser).where(AdminUser.username == admin))
    if not user or not verify_password(payload.password, user.password_hash):
        login_rate_limiter.record_failure(rate_key)
        record_audit("auth", "关闭管理员两步验证密码校验失败", status="failed", actor=admin, ip_address=ip, db=db)
        raise HTTPException(status_code=400, detail="当前管理员密码不正确")
    verified_hash = user.password_hash
    begin_sqlite_tx(db, immediate=True)
    db.refresh(user)
    if user.password_hash != verified_hash:
        db.rollback()
        raise HTTPException(status_code=401, detail="密码已更新，请重新登录")
    if user.totp_enabled and user.totp_secret_enc:
        if not consume_admin_totp_step(db, user, payload.code, commit=False):
            login_rate_limiter.record_failure(rate_key)
            record_audit("auth", "关闭管理员两步验证动态口令错误", status="failed", actor=admin, ip_address=ip, db=db)
            raise HTTPException(status_code=400, detail="动态口令不正确")
    login_rate_limiter.reset(rate_key)
    user.totp_secret_enc = None
    user.totp_enabled = False
    user.updated_at = utcnow()
    db.commit()
    record_audit("auth", "关闭管理员两步验证 (TOTP)", status="warning", actor=admin, ip_address=ip, db=db)
    return {"ok": True, "totp_enabled": False}

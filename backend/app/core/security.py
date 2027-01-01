import base64
import hashlib
import hmac
import re
import secrets
import string
import struct
import time
from collections import OrderedDict, deque
from typing import Any, Deque, Dict, Optional, Tuple
from urllib.parse import quote

from cryptography.fernet import Fernet, InvalidToken, MultiFernet
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from fastapi import HTTPException, Request, status

from app.config import settings

# Scrypt parameters compatible with Python 3.9+ stdlib
_SCRYPT_N = 16384
_SCRYPT_R = 8
_SCRYPT_P = 1
_SCRYPT_DKLEN = 64
_MAX_PASSWORD_BYTES = 256

_PASSWORD_SYMBOLS = "!@#$%^&*()-_=+[]{}.,?"
_FORMULA_PREFIX_CHARS = ("=", "+", "-", "@")
_TENANT_OR_CLIENT_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_SAFE_ODATA_ID_RE = re.compile(r"^[^\x00-\x1f\x7f/\\?#&]{1,384}$")
_SPREADSHEET_DANGEROUS_PREFIXES = ("=", "+", "-", "@", "|", "\t", "\r", "\n")


def _derive_scrypt(plain: str, salt: bytes, dklen: int = _SCRYPT_DKLEN) -> bytes:
    kdf = Scrypt(salt=salt, length=dklen, n=_SCRYPT_N, r=_SCRYPT_R, p=_SCRYPT_P)
    return kdf.derive(plain.encode("utf-8"))


def hash_password(plain: str) -> str:
    if len(plain.encode("utf-8")) > _MAX_PASSWORD_BYTES:
        raise ValueError("密码长度超出上限")
    salt = secrets.token_bytes(16)
    digest = _derive_scrypt(plain, salt, _SCRYPT_DKLEN)
    return "scrypt${}${}".format(salt.hex(), digest.hex())


_DUMMY_PASSWORD_HASH = hash_password("DummyTimingShield#2026!Office365")


def verify_password(plain: str, stored: str) -> bool:
    try:
        if not isinstance(plain, str) or len(plain.encode("utf-8")) > _MAX_PASSWORD_BYTES:
            return False
        parts = stored.split("$")
        if len(parts) != 3 or parts[0] != "scrypt":
            return False
        salt = bytes.fromhex(parts[1])
        expected = bytes.fromhex(parts[2])
        actual = _derive_scrypt(plain, salt, len(expected))
        return hmac.compare_digest(actual, expected)
    except Exception:
        return False


def verify_dummy_password(plain: str) -> None:
    """Equalize Scrypt timing when a username does not exist."""
    sample = plain[:128] if isinstance(plain, str) else ""
    verify_password(sample, _DUMMY_PASSWORD_HASH)


def check_password_complexity(password: str) -> Tuple[bool, Optional[str]]:
    """Validate Microsoft 365 password complexity requirements."""
    if not password or len(password) < 8:
        return False, "密码长度至少为 8 位"
    if len(password.encode("utf-8")) > _MAX_PASSWORD_BYTES:
        return False, "密码长度不能超过 256 字节"
    has_lower = any(c.islower() for c in password)
    has_upper = any(c.isupper() for c in password)
    has_digit = any(c.isdigit() for c in password)
    has_symbol = any(c in string.punctuation for c in password)
    if not (has_lower and has_upper and has_digit and has_symbol):
        return False, "密码需同时包含大写字母、小写字母、数字和特殊符号"
    return True, None


def check_admin_password_strength(password: str) -> Tuple[bool, Optional[str]]:
    """Validate platform administrator password strength."""
    if not password or len(password) < 8:
        return False, "管理员新密码长度至少为 8 位"
    if len(password.encode("utf-8")) > _MAX_PASSWORD_BYTES:
        return False, "密码长度不能超过 256 字节"
    if password.strip().lower() in ("admin", "admin123", "admin1234", "password", "12345678", "office365"):
        return False, "请勿使用常见弱口令作为管理员密码"
    classes = sum([
        any(c.islower() for c in password),
        any(c.isupper() for c in password),
        any(c.isdigit() for c in password),
        any(c in string.punctuation for c in password),
    ])
    if classes < 2:
        return False, "管理员新密码需至少包含字母、数字、符号中的两类字符"
    return True, None


def generate_strong_password(length: int = 14) -> str:
    length = max(12, min(length, 32))
    chars = [
        secrets.choice(string.ascii_lowercase),
        secrets.choice(string.ascii_uppercase),
        secrets.choice(string.digits),
        secrets.choice(_PASSWORD_SYMBOLS),
    ]
    alphabet = string.ascii_lowercase + string.ascii_uppercase + string.digits + _PASSWORD_SYMBOLS
    chars.extend(secrets.choice(alphabet) for _ in range(length - 4))
    secrets.SystemRandom().shuffle(chars)
    if chars[0] in _FORMULA_PREFIX_CHARS:
        for idx in range(1, len(chars)):
            if chars[idx].isalnum():
                chars[0], chars[idx] = chars[idx], chars[0]
                break
    return "".join(chars)


# ---------------------------------------------------------------------------
# Graph path segment, Tenant/Client ID, OData filter & Spreadsheet guards
# ---------------------------------------------------------------------------

def validate_tenant_or_client_id(raw: str, field_name: str = "标识") -> str:
    """Validate Tenant ID (GUID or verified domain) or Client ID against URL/OData injection."""
    clean = (raw or "").strip()
    if not clean or clean.lower() == "none" or ".." in clean or not _TENANT_OR_CLIENT_ID_RE.fullmatch(clean):
        raise ValueError(f"{field_name} 格式无效")
    return clean


_GRAPH_OBJECT_ID_RE = re.compile(r"^[A-Za-z0-9_=-]{1,384}$")


def validate_graph_ref(raw: str, field_name: str = "用户标识") -> str:
    """Validate a Graph object ID or UPN before path construction, rejecting dot-segments and traversal/query delimiters."""
    clean = (raw or "").strip()
    if (
        not clean
        or len(clean) > 384
        or clean in (".", "..")
        or ".." in clean
        or any(ch in clean for ch in ("/", "\\", "?", "&", " ", "\t", "\r", "\n"))
        or any(ord(ch) < 32 or ord(ch) == 127 for ch in clean)
    ):
        raise ValueError(f"{field_name} 包含非法字符")
    return clean


def validate_graph_object_id(raw: str, field_name: str = "对象标识") -> str:
    """Strictly validate a non-UPN Graph directory/authentication object ID against path collapse or injection."""
    clean = (raw or "").strip()
    if not clean or not _GRAPH_OBJECT_ID_RE.fullmatch(clean):
        raise ValueError(f"{field_name} 格式无效")
    return clean


def encode_graph_ref(raw: str, field_name: str = "用户标识") -> str:
    """Validate and URL-encode a Graph user/object reference as a single path segment."""
    clean = validate_graph_ref(raw, field_name=field_name)
    return quote(clean, safe="@.-_")


def odata_quote(raw: str, field_name: str = "筛选参数") -> str:
    """Safely validate and single-quote an OData string literal."""
    clean = (raw or "").strip()
    if not clean or ".." in clean or not _SAFE_ODATA_ID_RE.fullmatch(clean):
        raise ValueError(f"{field_name} 格式无效")
    escaped = clean.replace("'", "''")
    return f"'{escaped}'"


def sanitize_spreadsheet_cell(value: Any) -> Any:
    """Neutralize CSV / Excel formula injection (CWE-1236) on exported text cells."""
    if not isinstance(value, str) or not value:
        return value
    if value.startswith(_SPREADSHEET_DANGEROUS_PREFIXES) or value.lstrip().startswith(_SPREADSHEET_DANGEROUS_PREFIXES):
        return "'" + value
    return value


# ---------------------------------------------------------------------------
# RFC 6238 TOTP Two-Factor Authentication (pure Python stdlib)
# ---------------------------------------------------------------------------

def generate_totp_secret() -> str:
    """Generate a 160-bit Base32 TOTP secret compatible with Google/Microsoft Authenticator."""
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")


def build_totp_uri(secret: str, username: str, issuer: str = "Office365 Manager") -> str:
    label = quote(f"{issuer}:{username}", safe=":")
    issuer_q = quote(issuer, safe="")
    return f"otpauth://totp/{label}?secret={secret}&issuer={issuer_q}&algorithm=SHA1&digits=6&period=30"


def _compute_totp(secret: str, counter: int) -> str:
    cleaned = re.sub(r"\s+", "", (secret or "").upper())
    pad_len = (-len(cleaned)) % 8
    key = base64.b32decode(cleaned + ("=" * pad_len), casefold=True)
    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code_int = (struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF) % 1_000_000
    return f"{code_int:06d}"


def verify_totp_code_with_step(
    secret: str,
    code: Optional[str],
    last_used_step: Optional[int] = None,
    window: int = 1,
    now_ts: Optional[int] = None,
) -> Tuple[bool, Optional[int]]:
    if not secret or not code:
        return False, None
    clean_code = re.sub(r"\s+", "", str(code))
    if not re.fullmatch(r"\d{6}", clean_code):
        return False, None
    ts = int(time.time()) if now_ts is None else int(now_ts)
    step = ts // 30
    try:
        for delta in range(-window, window + 1):
            cand_step = step + delta
            if cand_step >= 0 and hmac.compare_digest(_compute_totp(secret, cand_step), clean_code):
                if last_used_step is not None and cand_step <= last_used_step:
                    return False, None
                return True, cand_step
    except Exception:
        return False, None
    return False, None


def verify_totp_code(secret: str, code: Optional[str], window: int = 1, now_ts: Optional[int] = None) -> bool:
    ok, _ = verify_totp_code_with_step(secret, code, last_used_step=None, window=window, now_ts=now_ts)
    return ok


def consume_admin_totp_step(
    db: Any,
    account: Any,
    code: Optional[str],
    *,
    commit: bool = True,
) -> bool:
    """Atomically verify and consume a single-use RFC 6238 §5.2 TOTP step under SQLite's write lock."""
    from app.db.database import begin_sqlite_tx

    begin_sqlite_tx(db, immediate=True)
    db.refresh(account)
    if not account.totp_enabled or not account.totp_secret_enc:
        return False
    secret = cipher.decrypt(account.totp_secret_enc)
    ok_totp, matched_step = verify_totp_code_with_step(
        secret, code, last_used_step=account.totp_last_used_step
    )
    if not ok_totp:
        return False
    account.totp_last_used_step = matched_step
    db.flush()
    if commit:
        db.commit()
    return True


# ---------------------------------------------------------------------------
# X.509 Certificate Generation, Validation & OAuth 2.0 client_assertion (RFC 7523)
# ---------------------------------------------------------------------------

def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def generate_self_signed_certificate(
    common_name: str = "Office365-Manager",
    validity_days: int = 365,
    expires_at: Optional[Any] = None,
) -> Dict[str, Any]:
    """Generate an RSA-2048 self-signed X.509 certificate pair suitable for Microsoft Entra App Registration."""
    from datetime import datetime, timedelta, timezone
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    now = datetime.now(timezone.utc)
    not_before = now - timedelta(minutes=5)
    if isinstance(expires_at, datetime):
        target_exp = expires_at if expires_at.tzinfo is not None else expires_at.replace(tzinfo=timezone.utc)
        target_exp = target_exp.astimezone(timezone.utc)
        if target_exp <= now + timedelta(minutes=10):
            raise ValueError("证书到期时间必须晚于当前时间")
        if target_exp.year > 2299:
            raise ValueError("证书到期年份不能超过 2299 年")
        not_after = target_exp
    else:
        days = max(1, min(int(validity_days or 365), 110000))
        not_after = now + timedelta(days=days)
        if not_after.year > 2299:
            not_after = datetime(2299, 12, 31, 23, 59, 59, tzinfo=timezone.utc)

    cleaned_cn = re.sub(r"[\x00-\x1f\x7f]+", "", (common_name or "").strip())[:64] or "Office365-Manager"
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cleaned_cn)])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(private_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before)
        .not_valid_after(not_after)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(private_key.public_key()), critical=False)
        .sign(private_key, hashes.SHA256())
    )

    cert_pem = cert.public_bytes(serialization.Encoding.PEM).decode("ascii")
    private_key_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("ascii")
    thumbprint = cert.fingerprint(hashes.SHA1()).hex().upper()
    return {
        "cert_pem": cert_pem,
        "private_key_pem": private_key_pem,
        "thumbprint": thumbprint,
        "expires_at": not_after,
    }


def validate_and_parse_certificate_pair(
    cert_pem: str,
    private_key_pem: str,
) -> Tuple[str, str, str, Any]:
    """Validate an X.509 PEM certificate and matching unencrypted RSA private key (>=2048-bit).

    Returns (normalized_cert_pem, normalized_private_key_pem, sha1_thumbprint_upper, expires_at_utc).
    """
    from datetime import timezone
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa

    raw_cert = (cert_pem or "").strip()
    raw_key = (private_key_pem or "").strip()
    if not raw_cert:
        raise ValueError("请提供公钥证书 (PEM 格式)")
    if not raw_key:
        raise ValueError("请提供对应的私钥 (PEM 格式)")

    try:
        cert = x509.load_pem_x509_certificate(raw_cert.encode("utf-8"))
    except Exception as exc:
        raise ValueError("公钥证书解析失败，请确认是有效的 PEM 格式 X.509 证书") from exc

    try:
        priv_key = serialization.load_pem_private_key(raw_key.encode("utf-8"), password=None)
    except TypeError as exc:
        raise ValueError("暂不支持带密码口令保护的私钥，请提供未加密的 PEM 私钥或使用面板一键生成") from exc
    except Exception as exc:
        raise ValueError("私钥解析失败，请确认是有效的 PEM 格式 RSA 私钥") from exc

    if not isinstance(priv_key, rsa.RSAPrivateKey):
        raise ValueError("Microsoft Entra 证书认证需使用 RSA 私钥（推荐 RSA-2048 及以上）")
    if priv_key.key_size < 2048:
        raise ValueError("RSA 密钥长度不得低于 2048 位")

    cert_pub = cert.public_key()
    if not isinstance(cert_pub, rsa.RSAPublicKey) or cert_pub.public_numbers() != priv_key.public_key().public_numbers():
        raise ValueError("公钥证书与 RSA 私钥不匹配，请检查是否选择了同一对证书与私钥")

    expires_at = getattr(cert, "not_valid_after_utc", None)
    if expires_at is None:
        expires_at = cert.not_valid_after.replace(tzinfo=timezone.utc)

    norm_cert = cert.public_bytes(serialization.Encoding.PEM).decode("ascii")
    norm_key = priv_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("ascii")
    thumbprint = cert.fingerprint(hashes.SHA1()).hex().upper()
    return norm_cert, norm_key, thumbprint, expires_at


def build_client_assertion_jwt(
    client_id: str,
    token_url: str,
    cert_pem: str,
    private_key_pem: str,
) -> str:
    """Sign an RFC 7523 RS256 JWT client_assertion for Microsoft Entra ID OAuth2 token exchange."""
    import json
    import uuid
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import padding, rsa

    cert = x509.load_pem_x509_certificate(cert_pem.encode("utf-8"))
    priv_key = serialization.load_pem_private_key(private_key_pem.encode("utf-8"), password=None)
    if not isinstance(priv_key, rsa.RSAPrivateKey):
        raise ValueError("私钥类型无效，需为 RSA 私钥")

    header = {
        "alg": "RS256",
        "typ": "JWT",
        "x5t": _b64url_encode(cert.fingerprint(hashes.SHA1())),
        "x5t#S256": _b64url_encode(cert.fingerprint(hashes.SHA256())),
    }
    now = int(time.time())
    payload = {
        "aud": token_url,
        "iss": client_id,
        "sub": client_id,
        "jti": str(uuid.uuid4()),
        "nbf": now - 60,
        "iat": now,
        "exp": now + 600,
    }
    header_b64 = _b64url_encode(json.dumps(header, separators=(",", ":")).encode("utf-8"))
    payload_b64 = _b64url_encode(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    signature = priv_key.sign(signing_input, padding.PKCS1v15(), hashes.SHA256())
    return f"{header_b64}.{payload_b64}.{_b64url_encode(signature)}"


class SecretCipher:
    """Encrypt and decrypt sensitive secrets using MultiFernet (Scrypt primary + legacy fallback)."""

    def __init__(self, key: Optional[bytes] = None) -> None:
        self._key = key
        self._cached_keys_tuple: Optional[Tuple[bytes, ...]] = None
        self._cached_multi_fernet: Optional[MultiFernet] = None

    def _fernet(self) -> MultiFernet:
        keys = (self._key,) if self._key is not None else tuple(settings.get_encryption_keys())
        if self._cached_multi_fernet is None or self._cached_keys_tuple != keys:
            self._cached_multi_fernet = MultiFernet([Fernet(k) for k in keys])
            self._cached_keys_tuple = keys
        return self._cached_multi_fernet

    def encrypt(self, value: str) -> str:
        if value is None:
            return ""
        return self._fernet().encrypt(value.encode("utf-8")).decode("ascii")

    def decrypt(self, token: str) -> str:
        if not token:
            return ""
        try:
            return self._fernet().decrypt(token.encode("ascii")).decode("utf-8")
        except InvalidToken as exc:
            raise ValueError("无法解密敏感数据，请检查 ENCRYPTION_KEY 或 .master.key 是否一致") from exc


cipher = SecretCipher()


def get_client_ip(request: Request) -> str:
    # Uvicorn processes forwarded headers only for explicitly trusted proxies.
    return request.client.host if request.client else "unknown"


def session_digest(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def request_token(request: Request) -> str:
    token = request.cookies.get(settings.cookie_name, "")
    header = request.headers.get("authorization", "")
    return token or (header[7:].strip() if header.lower().startswith("bearer ") else "")


class LoginRateLimiter:
    """Bounded LRU sliding-window rate limiter against brute-force logins and key-flood OOM."""

    def __init__(
        self,
        max_attempts: int = 10,
        window_seconds: int = 300,
        max_keys: int = 10000,
        error_detail: str = "尝试失败次数过多，请 5 分钟后再试",
    ) -> None:
        self.max_attempts = max_attempts
        self.window_seconds = window_seconds
        self.max_keys = max_keys
        self.error_detail = error_detail
        self._failures: "OrderedDict[str, Deque[float]]" = OrderedDict()
        self._last_cleanup: float = 0.0

    def _cleanup_stale(self, now: float) -> None:
        cutoff = now - self.window_seconds
        stale_keys = [k for k, q in self._failures.items() if not q or q[-1] < cutoff]
        for k in stale_keys:
            self._failures.pop(k, None)

    def _prune(self, key: str, now: float) -> Deque[float]:
        q = self._failures.get(key)
        if q is None:
            return deque()
        cutoff = now - self.window_seconds
        while q and q[0] < cutoff:
            q.popleft()
        if not q:
            self._failures.pop(key, None)
            return deque()
        return q

    def check(self, key: str, *, error_detail: Optional[str] = None) -> None:
        now = time.monotonic()
        if len(self._failures) >= self.max_keys and (now - self._last_cleanup) >= 5.0:
            self._cleanup_stale(now)
            self._last_cleanup = now
        q = self._prune(key, now)
        if q and key in self._failures:
            self._failures.move_to_end(key)
        if len(q) >= self.max_attempts:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail=error_detail or self.error_detail,
            )

    def record_failure(self, key: str) -> None:
        now = time.monotonic()
        if len(self._failures) >= self.max_keys and (now - self._last_cleanup) >= 5.0:
            self._cleanup_stale(now)
            self._last_cleanup = now
        q = self._prune(key, now)
        q.append(now)
        self._failures[key] = q
        self._failures.move_to_end(key)
        max_cap = max(1, int(self.max_keys))
        while len(self._failures) > max_cap:
            self._failures.popitem(last=False)

    def reset(self, key: str) -> None:
        self._failures.pop(key, None)


def build_content_disposition(filename: str) -> str:
    """Build an RFC 5987 Content-Disposition header safe for UTF-8/Chinese filenames."""
    clean = filename.replace('"', "").replace("\r", "").replace("\n", "").strip() or "download"
    ascii_fallback = re.sub(r"[^A-Za-z0-9._-]+", "_", clean).strip("_.") or "download"
    if "." in clean and "." not in ascii_fallback:
        ext = clean.rsplit(".", 1)[-1]
        ext_ascii = re.sub(r"[^A-Za-z0-9]+", "", ext)
        if ext_ascii:
            ascii_fallback = f"download.{ext_ascii}"
    encoded = quote(clean, safe="")
    return f"attachment; filename=\"{ascii_fallback}\"; filename*=UTF-8''{encoded}"


login_rate_limiter = LoginRateLimiter()
public_check_rate_limiter = LoginRateLimiter(
    max_attempts=20,
    window_seconds=60,
    error_detail="查重请求过于频繁，请稍后再试",
)
public_invalid_code_rate_limiter = LoginRateLimiter(
    max_attempts=10,
    window_seconds=900,
    error_detail="注册码尝试失败次数过多，请 15 分钟后再试",
)
public_submit_rate_limiter = LoginRateLimiter(
    max_attempts=10,
    window_seconds=3600,
    error_detail="提交注册过于频繁，请稍后再试",
)


def claim_operation(db, scope: str, key: Optional[str]) -> None:
    """Reject a duplicated submission even after a browser or service restart."""
    if not key:
        return  # Existing API clients can opt in by sending Idempotency-Key.
    from datetime import timedelta
    from sqlalchemy import delete
    from sqlalchemy.dialects.sqlite import insert
    from app.db.models import SubmittedOperation, utcnow
    if not re.fullmatch(r"[a-zA-Z0-9._-]{16,80}", key):
        raise HTTPException(400, "操作标识无效，请刷新后重试")
    result = db.execute(insert(SubmittedOperation).values(key=f"{scope}:{key}").on_conflict_do_nothing())
    if not result.rowcount:
        raise HTTPException(409, "此操作已提交，请先核实结果，勿重复操作")
    db.execute(delete(SubmittedOperation).where(SubmittedOperation.created_at < utcnow() - timedelta(days=7)))


def get_current_admin(request: Request) -> str:
    from sqlalchemy import select
    from app.db.database import db_session
    from app.db.models import AdminSession, AdminUser

    token = request_token(request)
    if token:
        with db_session() as db:
            account = db.scalar(
                select(AdminUser)
                .join(AdminSession, AdminSession.username == AdminUser.username)
                .where(AdminSession.digest == session_digest(token), AdminSession.expires > int(time.time()))
            )
            if account:
                if request.method in ("POST", "PUT", "PATCH", "DELETE"):
                    claim_operation(db, f"admin{account.id}", request.headers.get("idempotency-key"))
                return account.username
    raise HTTPException(401, "登录已过期，请重新登录")

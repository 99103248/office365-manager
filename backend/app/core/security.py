import base64
import hashlib
import hmac
import re
import secrets
import string
import struct
import time
from collections import defaultdict, deque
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
_TENANT_OR_CLIENT_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_SAFE_ODATA_ID_RE = re.compile(r"^[^\x00-\x1f\x7f/\\?#&]{1,256}$")
_SPREADSHEET_DANGEROUS_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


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


def validate_graph_ref(raw: str, field_name: str = "用户标识") -> str:
    """Validate a Graph object ID or UPN before path construction, rejecting traversal/query delimiters."""
    clean = (raw or "").strip()
    if (
        not clean
        or len(clean) > 256
        or ".." in clean
        or any(ch in clean for ch in ("/", "\\", "?", "&", " ", "\t", "\r", "\n"))
        or any(ord(ch) < 32 or ord(ch) == 127 for ch in clean)
    ):
        raise ValueError(f"{field_name} 包含非法字符")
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
    stripped_leading_spaces = value.lstrip(" ")
    if value.startswith(_SPREADSHEET_DANGEROUS_PREFIXES) or stripped_leading_spaces.startswith(_SPREADSHEET_DANGEROUS_PREFIXES):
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


def verify_totp_code(secret: str, code: Optional[str], window: int = 1, now_ts: Optional[int] = None) -> bool:
    if not secret or not code:
        return False
    clean_code = re.sub(r"\s+", "", str(code))
    if not re.fullmatch(r"\d{6}", clean_code):
        return False
    ts = int(time.time()) if now_ts is None else int(now_ts)
    step = ts // 30
    try:
        for delta in range(-window, window + 1):
            if step + delta >= 0 and hmac.compare_digest(_compute_totp(secret, step + delta), clean_code):
                return True
    except Exception:
        return False
    return False


class SecretCipher:
    """Encrypt and decrypt sensitive secrets using MultiFernet (Scrypt primary + legacy fallback)."""

    def __init__(self, key: Optional[bytes] = None) -> None:
        self._key = key

    def _fernet(self) -> MultiFernet:
        keys = [self._key] if self._key is not None else settings.get_encryption_keys()
        return MultiFernet([Fernet(k) for k in keys])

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
    """Simple in-memory sliding-window rate limiter against brute-force logins."""

    def __init__(self, max_attempts: int = 10, window_seconds: int = 300, max_keys: int = 10000) -> None:
        self.max_attempts = max_attempts
        self.window_seconds = window_seconds
        self.max_keys = max_keys
        self._failures: Dict[str, Deque[float]] = defaultdict(deque)

    def _cleanup_stale(self, now: float) -> None:
        cutoff = now - self.window_seconds
        stale_keys = [k for k, q in self._failures.items() if not q or q[-1] < cutoff]
        for k in stale_keys:
            self._failures.pop(k, None)

    def _prune(self, key: str, now: float) -> Deque[float]:
        if key not in self._failures:
            return deque()
        q = self._failures[key]
        cutoff = now - self.window_seconds
        while q and q[0] < cutoff:
            q.popleft()
        if not q:
            self._failures.pop(key, None)
            return deque()
        return q

    def check(self, key: str) -> None:
        now = time.monotonic()
        if len(self._failures) > self.max_keys:
            self._cleanup_stale(now)
        q = self._prune(key, now)
        if len(q) >= self.max_attempts:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="尝试失败次数过多，请 5 分钟后再试",
            )

    def record_failure(self, key: str) -> None:
        now = time.monotonic()
        if len(self._failures) > self.max_keys:
            self._cleanup_stale(now)
        q = self._prune(key, now)
        q.append(now)
        self._failures[key] = q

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
                return account.username
    raise HTTPException(401, "登录已过期，请重新登录")

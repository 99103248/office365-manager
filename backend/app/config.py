import base64
import hashlib
import os
from pathlib import Path
from typing import List, Optional

from cryptography.fernet import Fernet
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

_MASTER_KDF_SALT = b"office365-manager-master-kdf-v2"


def _derive_scrypt_fernet_key(raw_bytes: bytes) -> bytes:
    kdf = Scrypt(salt=_MASTER_KDF_SALT, length=32, n=16384, r=8, p=1)
    return base64.urlsafe_b64encode(kdf.derive(raw_bytes))


def _derive_legacy_sha256_fernet_key(raw_bytes: bytes) -> bytes:
    digest = hashlib.sha256(raw_bytes).digest()
    return base64.urlsafe_b64encode(digest)


def _normalize_fernet_keys(raw: str) -> List[bytes]:
    """Return [primary_key, ...fallback_keys] from comma-separated Fernet keys or passphrases.

    Supports seamless MultiFernet key rotation ("new_key,old_key") while retaining Scrypt and
    legacy SHA-256 KDF fallbacks (plus unsplit fallback if an older passphrase contained a comma).
    """
    cleaned_raw = raw.strip()
    segments = [p.strip() for p in cleaned_raw.split(",") if p.strip()] or [cleaned_raw]
    keys: List[bytes] = []

    def _add(k: bytes) -> None:
        if k not in keys:
            keys.append(k)

    for seg in segments:
        seg_bytes = seg.encode("utf-8")
        try:
            Fernet(seg_bytes)
            _add(seg_bytes)
        except Exception:
            _add(_derive_scrypt_fernet_key(seg_bytes))
            _add(_derive_legacy_sha256_fernet_key(seg_bytes))

    if "," in cleaned_raw:
        _add(_derive_scrypt_fernet_key(cleaned_raw.encode("utf-8")))

    return keys


def _normalize_fernet_key(raw: str) -> bytes:
    """Return the primary Fernet key bytes."""
    return _normalize_fernet_keys(raw)[0]


def _atomic_write_secret_file(path: Path, data: bytes) -> None:
    """Atomically create a mode-0600 secret file without a permissive umask window."""
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
    fd = os.open(str(path), flags, 0o600)
    try:
        os.write(fd, data)
    finally:
        os.close(fd)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


class Settings:
    """Application settings loaded from environment variables."""

    def __init__(self) -> None:
        self.app_name: str = "Office365 Manager"
        self.app_version: str = "2.10.0"

        default_data_dir = "/data"
        self.data_dir: Path = Path(os.environ.get("DATA_DIR", default_data_dir))
        self.port: int = int(os.environ.get("PORT", "5000"))
        self.timezone: str = os.environ.get("TZ", "Asia/Shanghai")

        self.admin_username: str = os.environ.get("ADMIN_USERNAME", "admin").strip() or "admin"
        self.admin_password: str = os.environ.get("ADMIN_PASSWORD", "admin")

        self.session_ttl_hours: int = int(os.environ.get("SESSION_TTL_HOURS", "24"))
        self.cookie_name: str = "o365_session"
        cookie_secure_env = os.environ.get("COOKIE_SECURE", "false").strip().lower()
        self.cookie_secure: bool = cookie_secure_env in ("1", "true", "yes", "on")

        docs_env = os.environ.get("ENABLE_API_DOCS", "false").strip().lower()
        self.enable_api_docs: bool = docs_env in ("1", "true", "yes", "on")

        # Resolve static frontend directory
        env_static = os.environ.get("STATIC_DIR")
        if env_static:
            self.static_dir: Path = Path(env_static)
        else:
            project_root = Path(__file__).resolve().parent.parent.parent
            docker_static = Path("/app/static")
            if docker_static.exists():
                self.static_dir = docker_static
            elif (project_root / "static").exists():
                self.static_dir = project_root / "static"
            else:
                self.static_dir = project_root / "frontend" / "dist"

        self.seed_sku_path: Path = Path(__file__).resolve().parent / "data" / "sku_product_mapping.json"

        self._encryption_key: Optional[bytes] = None
        self._encryption_keys: Optional[List[bytes]] = None
        self._secret_key: Optional[str] = None

    @property
    def db_path(self) -> Path:
        return self.data_dir / "app.db"

    @property
    def tasks_dir(self) -> Path:
        return self.data_dir / "tasks"

    @property
    def master_key_path(self) -> Path:
        return self.data_dir / ".master.key"

    def ensure_dirs(self) -> None:
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.tasks_dir.mkdir(parents=True, exist_ok=True)

    def get_encryption_keys(self) -> List[bytes]:
        if self._encryption_key is not None and self._encryption_keys is None:
            return [self._encryption_key]
        if self._encryption_keys is not None and self._encryption_key is not None:
            return self._encryption_keys

        env_key = os.environ.get("ENCRYPTION_KEY", "").strip()
        if env_key:
            keys = _normalize_fernet_keys(env_key)
            self._encryption_key = keys[0]
            self._encryption_keys = keys
            return keys

        self.ensure_dirs()
        key_file = self.master_key_path
        if key_file.exists():
            content = key_file.read_text(encoding="utf-8").strip()
            if content:
                keys = _normalize_fernet_keys(content)
                self._encryption_key = keys[0]
                self._encryption_keys = keys
                return keys

        new_key = Fernet.generate_key()
        _atomic_write_secret_file(key_file, new_key)
        self._encryption_key = new_key
        self._encryption_keys = [new_key]
        return self._encryption_keys

    def get_encryption_key(self) -> bytes:
        if self._encryption_key is not None:
            return self._encryption_key
        return self.get_encryption_keys()[0]

    def get_secret_key(self) -> str:
        if self._secret_key is not None:
            return self._secret_key
        env_secret = os.environ.get("SECRET_KEY", "").strip()
        if env_secret:
            self._secret_key = env_secret
            return self._secret_key
        # Deterministically derive from master encryption key so sessions survive restarts
        derived = hashlib.sha256(b"o365-session:" + self.get_encryption_key()).hexdigest()
        self._secret_key = derived
        return self._secret_key


settings = Settings()

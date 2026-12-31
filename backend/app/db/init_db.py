import json
from datetime import timedelta
from typing import Dict, List, Tuple

from sqlalchemy import func, select, text, update

from app.config import settings
from app.core.security import hash_password
from app.db import database
from app.db.models import AdminUser, BatchTask, BatchTaskItem, SkuMapping, SystemSetting, utcnow

DEFAULT_SETTINGS: Dict[str, str] = {
    "license_low_threshold": "5",
    "license_low_percent": "10",
    "license_expiry_warning_days": "30",
    "secret_expiry_warning_days": "30",
    "credential_retention_hours": "72",
    "default_concurrency": "2",
    "default_task_delay_ms": "600",
    "password_change_policy": "preserve",
    "timezone": settings.timezone,
}

_SCHEMA_MIGRATIONS: Dict[str, List[Tuple[str, str]]] = {
    "admin_users": [
        ("totp_secret_enc", "TEXT"),
        ("totp_enabled", "BOOLEAN NOT NULL DEFAULT 0"),
        ("totp_last_used_step", "INTEGER"),
    ],
    "organizations": [
        ("auth_type", "VARCHAR(16) NOT NULL DEFAULT 'secret'"),
        ("cert_pem", "TEXT"),
        ("cert_private_key_enc", "TEXT"),
        ("cert_thumbprint", "VARCHAR(64)"),
        ("perm_status", "VARCHAR(16)"),
        ("privilege_mode", "VARCHAR(24)"),
        ("perm_missing_json", "TEXT"),
        ("perm_checked_at", "DATETIME"),
        ("permission_status", "VARCHAR(16)"),
        ("permission_checked_at", "DATETIME"),
        ("secret_expires_at", "DATETIME"),
        ("cached_total_users", "INTEGER"),
        ("cached_alerts_count", "INTEGER"),
    ],
    "registration_campaigns": [
        ("password_never_expires", "BOOLEAN NOT NULL DEFAULT 0"),
    ],
}


def purge_expired_task_credentials(db) -> int:
    """Auto-shred BatchTaskItem.password_enc after configured retention TTL."""
    row = db.get(SystemSetting, "credential_retention_hours")
    try:
        hours = int(row.value) if row and row.value else 72
    except (TypeError, ValueError):
        hours = 72
    if hours <= 0:
        return 0
    cutoff = utcnow() - timedelta(hours=hours)
    expired_task_ids = list(
        db.scalars(
            select(BatchTask.id).where(
                BatchTask.status.in_(["completed", "cancelled", "failed"]),
                BatchTask.completed_at.is_not(None),
                BatchTask.completed_at <= cutoff,
            )
        ).all()
    )
    if not expired_task_ids:
        return 0
    res = db.execute(
        update(BatchTaskItem)
        .where(BatchTaskItem.task_id.in_(expired_task_ids), BatchTaskItem.password_enc.is_not(None))
        .values(password_enc=None)
    )
    return int(res.rowcount or 0)


def init_db() -> None:
    """Initialize SQLite schema, auto-migrate columns, seed defaults, and recover interrupted tasks."""
    database.configure_database()
    database.Base.metadata.create_all(bind=database.engine)

    # Ensure composite indexes and backward-compatible schema columns exist on pre-existing databases
    with database.engine.begin() as conn:
        conn.execute(text("CREATE INDEX IF NOT EXISTS ix_codes_campaign_created "
                          "ON registration_codes (campaign_id, created_at DESC, id DESC)"))
        conn.execute(text("CREATE INDEX IF NOT EXISTS ix_records_campaign_status "
                          "ON registration_records (campaign_id, status)"))
        conn.execute(
            text(
                "CREATE INDEX IF NOT EXISTS ix_task_items_task_status_seq "
                "ON batch_task_items (task_id, status, seq)"
            )
        )
        conn.execute(
            text(
                "CREATE INDEX IF NOT EXISTS ix_task_items_task_status_processed "
                "ON batch_task_items (task_id, status, processed_at)"
            )
        )
        conn.execute(
            text(
                "CREATE UNIQUE INDEX IF NOT EXISTS ix_reg_codes_campaign_code_norm "
                "ON registration_codes (campaign_id, code_norm)"
            )
        )
        for table_name, columns in _SCHEMA_MIGRATIONS.items():
            existing_cols = {
                str(r[1]) for r in conn.execute(text(f"PRAGMA table_info({table_name})")).fetchall()
            }
            for col_name, col_def in columns:
                if col_name not in existing_cols:
                    conn.execute(text(f"ALTER TABLE {table_name} ADD COLUMN {col_name} {col_def}"))

        # Idempotent backfill between fork perm_status/perm_checked_at and upstream permission_status/permission_checked_at
        conn.execute(
            text(
                "UPDATE organizations SET permission_status = perm_status "
                "WHERE permission_status IS NULL AND perm_status IS NOT NULL"
            )
        )
        conn.execute(
            text(
                "UPDATE organizations SET permission_checked_at = perm_checked_at "
                "WHERE permission_checked_at IS NULL AND perm_checked_at IS NOT NULL"
            )
        )

    with database.db_session() as db:
        # Ensure master key is initialized
        settings.get_encryption_key()

        # 1. Seed default admin user if table is empty
        admin_count = db.scalar(select(func.count(AdminUser.id))) or 0
        if admin_count == 0:
            is_default = settings.admin_password == "admin"
            db.add(
                AdminUser(
                    username=settings.admin_username,
                    password_hash=hash_password(settings.admin_password),
                    is_default_password=is_default,
                    totp_enabled=False,
                    updated_at=utcnow(),
                )
            )

        # 2. Seed or refresh built-in SKU product mappings from JSON (preserve custom overrides & insert newly added built-ins)
        sku_count = db.scalar(select(func.count(SkuMapping.sku_part_number))) or 0
        if settings.seed_sku_path.exists():
            try:
                raw_data = json.loads(settings.seed_sku_path.read_text(encoding="utf-8"))
                if isinstance(raw_data, dict):
                    now = utcnow()
                    clean_seed = {
                        str(k).strip(): str(v).strip()
                        for k, v in raw_data.items()
                        if isinstance(k, str) and isinstance(v, str) and k.strip() and v.strip()
                    }
                    if sku_count == 0:
                        objects = [
                            SkuMapping(
                                sku_part_number=k,
                                product_name=v,
                                is_custom=False,
                                updated_at=now,
                            )
                            for k, v in clean_seed.items()
                        ]
                        db.bulk_save_objects(objects)
                    else:
                        existing_rows = {
                            row.sku_part_number: row
                            for row in db.scalars(select(SkuMapping)).all()
                        }
                        new_builtins = []
                        for k, seed_val in clean_seed.items():
                            row = existing_rows.get(k)
                            if row is None:
                                new_builtins.append(
                                    SkuMapping(
                                        sku_part_number=k,
                                        product_name=seed_val,
                                        is_custom=False,
                                        updated_at=now,
                                    )
                                )
                            elif not row.is_custom and row.product_name != seed_val:
                                row.product_name = seed_val
                                row.updated_at = now
                        if new_builtins:
                            db.bulk_save_objects(new_builtins)
            except Exception as exc:
                print(f"[init_db] Failed to seed SKU mappings: {exc}")

        # 3. Seed default system settings keys if missing
        existing_keys = set(db.scalars(select(SystemSetting.key)).all())
        now = utcnow()
        for key, value in DEFAULT_SETTINGS.items():
            if key not in existing_keys:
                db.add(SystemSetting(key=key, value=value, updated_at=now))

        # 4. Restart recovery: mark any previously running tasks as paused so they can resume
        running_tasks = db.scalars(select(BatchTask).where(BatchTask.status == "running")).all()
        for task in running_tasks:
            task.status = "paused"
            task.last_error = "服务重启中断，可点击继续从断点恢复"
            task.updated_at = now

        # 5. Purge expired batch task user passwords based on retention setting
        purge_expired_task_credentials(db)

import asyncio
import hashlib
import json
import re
import secrets
import time
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, Request, UploadFile
from fastapi.responses import Response
from pydantic import BaseModel, Field
from sqlalchemy import desc, func, or_, select
from sqlalchemy.orm import Session

from app.core.security import (
    build_content_disposition,
    check_password_complexity,
    cipher,
    claim_operation,
    consume_admin_totp_step,
    get_client_ip,
    get_current_admin,
    login_rate_limiter,
    verify_password,
)
from app.db.database import begin_sqlite_tx, db_session, get_db
from app.db.models import AdminUser, BatchTask, BatchTaskItem, to_utc_iso, utcnow
from app.services.audit_service import record_audit
from app.services.cache import TTLCache
from app.services.graph_client import GraphAPIError
from app.services.org_service import get_org_domains
from app.services.task_engine import (
    create_batch_task,
    csv_create_template,
    export_task_results,
    get_task_failure_summary,
    parse_upn_list,
    preview_create_csv,
    read_task_log_tail,
    serialize_task,
    serialize_tasks,
    shred_task_credentials,
    task_engine,
    uncertain_item,
    valid_upn,
)
from app.services.user_service import list_normal_users_for_delete

previews = TTLCache(max_entries=128)
submissions = TTLCache(max_entries=1000)

router = APIRouter(prefix="/api/tasks", tags=["批量任务"])


class CreateTaskRequest(BaseModel):
    name: str
    org_id: str
    task_type: str
    concurrency: int = 2
    config: Dict[str, Any] = {}
    upn_text: Optional[str] = None
    csv_rows: Optional[List[Dict[str, Any]]] = None
    auto_start: bool = False
    review_token: Optional[str] = None
    request_id: Optional[str] = None


class UpdateTaskRequest(BaseModel):
    name: Optional[str] = None
    concurrency: Optional[int] = None
    request_interval_ms: Optional[int] = None
    config: Optional[Dict[str, Any]] = None


class PreviewDeleteRequest(BaseModel):
    org_id: str
    exclude_upns: List[str] = []
    upn_text: Optional[str] = None


@router.get("")
def list_tasks(
    org_id: Optional[str] = None,
    status: Optional[str] = None,
    task_type: Optional[str] = None,
    search: Optional[str] = None,
    limit: int = Query(100, ge=1, le=500),
    page: Optional[int] = Query(None, ge=1),
    admin: str = Depends(get_current_admin),
    db: Session = Depends(get_db),
) -> Any:
    stmt = select(BatchTask)
    if org_id:
        stmt = stmt.where(BatchTask.org_id == org_id)
    if status == "review":
        stmt = stmt.where(BatchTask.id.in_(select(BatchTaskItem.task_id).where(
            BatchTaskItem.status == "failed", uncertain_item())))
    elif status:
        stmt = stmt.where(BatchTask.status == status)
    if task_type:
        stmt = stmt.where(BatchTask.task_type == task_type)
    if search and search.strip():
        pattern = f"%{search.strip()}%"
        stmt = stmt.where(or_(BatchTask.name.ilike(pattern), BatchTask.org_name_snapshot.ilike(pattern)))
    if page:
        count = db.scalar(select(func.count()).select_from(stmt.subquery())) or 0
        tasks = db.scalars(stmt.order_by(desc(BatchTask.id)).offset((page - 1) * limit).limit(limit)).all()
        return {
            "items": serialize_tasks(db, tasks),
            "total": count,
            "page": page,
            "total_pages": max(1, (count + limit - 1) // limit),
            "page_size": limit,
        }
    tasks = db.scalars(stmt.order_by(desc(BatchTask.created_at)).limit(limit)).all()
    return serialize_tasks(db, tasks)


@router.get("/csv-template")
def get_csv_template(admin: str = Depends(get_current_admin)) -> Response:
    return Response(
        content=("\ufeff" + csv_create_template()).encode("utf-8"),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": "attachment; filename=batch_create_template.csv"},
    )


MAX_UPLOAD_BYTES = 10 * 1024 * 1024


@router.post("/preview-csv")
async def preview_csv(
    file: UploadFile = File(...),
    default_domain: str = Form(""),
    default_sku_ids: str = Form(""),
    admin: str = Depends(get_current_admin),
) -> Dict[str, Any]:
    raw = await file.read(MAX_UPLOAD_BYTES + 1)
    if len(raw) > MAX_UPLOAD_BYTES:
        raise HTTPException(status_code=413, detail="上传文件大小不能超过 10 MB")
    sku_list = [s.strip() for s in default_sku_ids.split(",") if s.strip()]
    try:
        return await asyncio.to_thread(preview_create_csv, raw, default_domain, sku_list)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@router.post("/preview-delete")
async def preview_delete(
    payload: PreviewDeleteRequest,
    admin: str = Depends(get_current_admin),
) -> Dict[str, Any]:
    for index, upn in enumerate(payload.exclude_upns, start=1):
        if not valid_upn(upn.strip()):
            raise HTTPException(400, f"白名单第 {index} 行格式不正确，请填写完整的登录名")
    wanted = None
    if payload.upn_text is not None:
        try:
            wanted = sorted(u.lower() for u in parse_upn_list(payload.upn_text))
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))

    try:
        users = await list_normal_users_for_delete(payload.org_id, exclude_upns=payload.exclude_upns)
    except ValueError as exc:
        msg = str(exc)
        raise HTTPException(status_code=404 if "未找到指定组织" in msg else 400, detail=msg)
    except GraphAPIError as exc:
        raise HTTPException(status_code=502, detail=exc.message)

    if wanted is not None:
        wanted_set = set(wanted)
        users = [u for u in users if u["user_principal_name"].lower() in wanted_set]
        if len(users) != len(wanted):
            raise HTTPException(409, "名单包含管理员、白名单或未找到的账号，请修正后重新预览")
    if not users:
        raise HTTPException(409, "没有可删除的普通用户")
    if len(users) > 5000:
        raise HTTPException(400, "超过 5000 人，请按指定账号分批处理")
    token = secrets.token_urlsafe(24)
    previews.set(token, (admin, payload.org_id, sorted(payload.exclude_upns), wanted, users), 600)
    return {"count": len(users), "sample": users, "review_token": token}


@router.post("")
async def create_task(
    payload: CreateTaskRequest,
    request: Request,
    admin: str = Depends(get_current_admin),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    prebuilt_items: List[Dict[str, Any]] = []
    config = {k: v for k, v in payload.config.items() if not k.startswith("_") and not k.endswith("_enc")}
    submission_key: Optional[str] = None
    if payload.request_id:
        submission_key = admin + ":" + payload.request_id
        if submissions.get(submission_key):
            raise HTTPException(409, "该提交已收到，请查看任务列表")
        submissions.set(submission_key, True, 300)

    def _clear_submission_key() -> None:
        if submission_key:
            submissions.delete(submission_key)

    try:
        if payload.task_type == "batch_delete":
            snap = previews.get(payload.review_token or "")
            try:
                wanted = (
                    None
                    if config.get("delete_all_normal")
                    else sorted(u.lower() for u in parse_upn_list(payload.upn_text or ""))
                )
            except ValueError as exc:
                raise HTTPException(400, str(exc))
            if not snap or snap[:4] != (admin, payload.org_id, sorted(config.get("exclude_upns") or []), wanted):
                raise HTTPException(409, "请重新预览和确认本组织的删除名单")
            previews.delete(payload.review_token or "")
            prebuilt_items = [
                {
                    "target_upn": u["user_principal_name"],
                    "display_name": u["display_name"],
                    "extra": {"user_id": u["id"]},
                }
                for u in snap[4]
            ]
            config["preview_count"] = len(prebuilt_items)
            config["_reviewed_at"] = int(time.time())
        if payload.task_type in ("batch_create_csv", "batch_create_rule"):
            try:
                domains = {d["id"].lower() for d in (await get_org_domains(payload.org_id))["domains"] if d["is_verified"]}
            except (GraphAPIError, ValueError) as exc:
                raise HTTPException(409, "当前组织域名未核实，请重新加载") from exc
            if payload.task_type == "batch_create_rule" and str(config.get("domain") or "").lower() not in domains:
                raise HTTPException(400, "请选择当前组织已验证的域名")

        if payload.task_type == "batch_create_csv":
            if not payload.csv_rows:
                raise HTTPException(status_code=400, detail="请先上传并预览 CSV 数据")
            seen = set()
            for r in payload.csv_rows:
                if not r.get("valid", True):
                    continue
                upn = (r.get("upn") or "").strip()
                if not valid_upn(upn) or upn.lower() in seen or upn.split("@")[-1].lower() not in domains:
                    raise HTTPException(400, "CSV 存在无效、重复或非本组织的登录名，请重新预览")
                seen.add(upn.lower())
                row_pw = str(r.get("password") or "").strip()
                if r.get("password") and not row_pw:
                    raise HTTPException(400, "CSV 中有密码仅包含空格")
                if row_pw and not check_password_complexity(row_pw)[0]:
                    raise HTTPException(400, "CSV 中有密码不符合规则")
                if r.get("usage_location") and not re.fullmatch("[A-Za-z]{2}", r["usage_location"]):
                    raise HTTPException(400, "地区代码应为两位字母")
                raw_pne = r.get("password_never_expires")
                row_pne = (
                    raw_pne
                    if isinstance(raw_pne, bool)
                    else str(raw_pne or "").strip().lower() in ("1", "true", "yes", "y", "是")
                )
                prebuilt_items.append(
                    {
                        "target_upn": upn,
                        "display_name": r.get("display_name") or upn.split("@")[0],
                        "given_name": r.get("given_name") or None,
                        "surname": r.get("surname") or None,
                        "password": row_pw or None,
                        "extra": {
                            "sku_ids": r.get("sku_ids") or [],
                            "usage_location": r.get("usage_location") or "",
                            "password_never_expires": row_pne,
                        },
                    }
                )

        elif payload.task_type in ("batch_reset_password", "batch_license", "batch_status"):
            try:
                upns = parse_upn_list(payload.upn_text or "")
            except ValueError as exc:
                raise HTTPException(400, str(exc))
            prebuilt_items = [{"target_upn": u} for u in upns]

        def persist_task() -> int:
            with db_session() as session:
                if submission_key:
                    # Persist the logical request ID in the same transaction as the task.
                    claim_operation(session, "task", hashlib.sha256(submission_key.encode()).hexdigest())
                return create_batch_task(
                    session,
                    org_id=payload.org_id,
                    name=payload.name,
                    task_type=payload.task_type,
                    config=config,
                    concurrency=payload.concurrency,
                    prebuilt_items=prebuilt_items or None,
                ).id

        try:
            task_id = await asyncio.to_thread(persist_task)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
    except BaseException:
        _clear_submission_key()
        raise
    task = db.get(BatchTask, task_id)
    if not task:
        raise HTTPException(409, "任务已移除，请刷新列表")

    record_audit(
        "task",
        "创建批量任务",
        actor=admin,
        org_id=task.org_id,
        org_name=task.org_name_snapshot,
        target=f"#{task.id} {task.name}",
        detail=f"type={task.task_type}, total={task.total_count}, auto_start={payload.auto_start}",
        ip_address=get_client_ip(request),
        db=db,
    )
    if payload.auto_start:
        try:
            await task_engine.start_or_resume(task.id)
            db.expire_all()
            refreshed = db.get(BatchTask, task.id)
            if refreshed:
                return serialize_task(refreshed)
        except ValueError as exc:
            db.refresh(task)
            task.last_error = str(exc)
            db.commit()
            return serialize_task(task)
    return serialize_task(task)


@router.get("/{task_id}")
def get_task_detail(
    task_id: int,
    log_limit: int = Query(120, ge=20, le=500),
    item_limit: int = Query(100, ge=10, le=500),
    item_page: int = Query(1, ge=1),
    item_search: Optional[str] = Query(None),
    failed_only: bool = False,
    item_status: Optional[str] = Query(None),
    admin: str = Depends(get_current_admin),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    task = db.get(BatchTask, task_id)
    if not task:
        raise HTTPException(status_code=404, detail="任务不存在")

    data = serialize_tasks(db, [task])[0]
    data["failures"] = get_task_failure_summary(db, task_id)
    logs, truncated = read_task_log_tail(task.task_dir, limit=log_limit)
    data["logs"] = logs
    data["log_truncated"] = truncated

    has_pw = (
        db.scalar(
            select(BatchTaskItem.id)
            .where(BatchTaskItem.task_id == task_id, BatchTaskItem.password_enc.is_not(None))
            .limit(1)
        )
        is not None
    )
    data["has_stored_passwords"] = bool(has_pw)

    if item_status == "review":
        status_filter = (BatchTaskItem.status == "failed") & uncertain_item()
    elif item_status == "retryable":
        status_filter = (BatchTaskItem.status == "failed") & ~uncertain_item()
    elif failed_only or item_status == "failed":
        status_filter = BatchTaskItem.status == "failed"
    elif item_status == "success":
        status_filter = BatchTaskItem.status == "success"
    elif item_status == "pending":
        status_filter = BatchTaskItem.status == "pending"
    else:
        status_filter = BatchTaskItem.status.in_(["success", "failed", "skipped"])

    stmt = select(BatchTaskItem).where(BatchTaskItem.task_id == task_id, status_filter)
    if item_search and item_search.strip():
        pat = f"%{item_search.strip()}%"
        stmt = stmt.where(or_(BatchTaskItem.target_upn.ilike(pat), BatchTaskItem.message.ilike(pat)))

    items_total = db.scalar(select(func.count()).select_from(stmt.subquery())) or 0
    items_total_pages = max(1, (items_total + item_limit - 1) // item_limit)
    eff_page = min(item_page, items_total_pages)

    items = list(
        db.scalars(
            stmt.order_by(desc(BatchTaskItem.processed_at), desc(BatchTaskItem.id))
            .offset((eff_page - 1) * item_limit)
            .limit(item_limit)
        ).all()
    )
    preview_items: List[Dict[str, Any]] = [
        {
            "id": it.id,
            "seq": it.seq,
            "target_upn": it.target_upn,
            "display_name": it.display_name,
            "password": None,
            "status": it.status,
            "pending_review": bool(json.loads(it.extra_json or "{}").get("uncertain")),
            "message": it.message,
            "processed_at": to_utc_iso(it.processed_at),
        }
        for it in items
    ]
    data["recent_items"] = preview_items
    data["items_total"] = items_total
    data["items_page"] = eff_page
    data["items_total_pages"] = items_total_pages
    return data


@router.get("/{task_id}/deletion-targets")
def deletion_targets(
    task_id: int,
    retry: bool = False,
    admin: str = Depends(get_current_admin),
    db: Session = Depends(get_db),
) -> List[str]:
    task = db.get(BatchTask, task_id)
    if not task or task.task_type != "batch_delete":
        raise HTTPException(404, "删除任务不存在")
    return list(
        db.scalars(
            select(BatchTaskItem.target_upn)
            .where(
                BatchTaskItem.task_id == task_id,
                BatchTaskItem.status == ("failed" if retry else "pending"),
                ~uncertain_item() if retry else True,
            )
            .order_by(BatchTaskItem.seq)
        )
    )


@router.put("/{task_id}")
def edit_task(
    task_id: int,
    payload: UpdateTaskRequest,
    request: Request,
    admin: str = Depends(get_current_admin),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    task = db.get(BatchTask, task_id)
    if not task:
        raise HTTPException(status_code=404, detail="任务不存在")
    if task.status not in ("pending", "paused"):
        raise HTTPException(status_code=400, detail="仅未启动或已暂停的任务可修改名称、并发数与间隔")
    if payload.config is not None and task.status != "pending":
        raise HTTPException(status_code=400, detail="任务启动后仅允许调整名称、并发数与操作间隔")

    if payload.name is not None and payload.name.strip():
        task.name = payload.name.strip()
    if payload.concurrency is not None:
        task.concurrency = max(1, min(int(payload.concurrency), 20))
    if payload.request_interval_ms is not None:
        if not (0 <= int(payload.request_interval_ms) <= 15000):
            raise HTTPException(status_code=400, detail="单次操作间隔需在 0 至 15000 毫秒之间")
        current_cfg = json.loads(task.config_json or "{}")
        current_cfg["request_interval_ms"] = int(payload.request_interval_ms)
        task.config_json = json.dumps(current_cfg, ensure_ascii=False)
    if payload.config is not None:
        if task.task_type == "batch_delete" or any(k.startswith("_") or k.endswith("_enc") for k in payload.config):
            raise HTTPException(400, "删除范围与内部字段不可编辑，请重新预览")
        if task.task_type == "batch_status" and any(
            key in payload.config and not isinstance(payload.config[key], bool)
            for key in ("account_enabled", "revoke_sessions")
        ):
            raise HTTPException(400, "请明确选择启用或禁用")
        current_cfg = json.loads(task.config_json or "{}")
        merged = dict(current_cfg)
        for k, v in payload.config.items():
            if k == "custom_password" and v:
                clean_pw = str(v).strip()
                if not check_password_complexity(clean_pw)[0]:
                    raise HTTPException(400, "新密码不符合复杂度要求")
                merged["custom_password_enc"] = cipher.encrypt(clean_pw)
            elif k == "request_interval_ms" and v is not None:
                try:
                    iv = int(v)
                except (TypeError, ValueError):
                    raise HTTPException(400, "单次操作间隔必须为整数（毫秒）")
                if not (0 <= iv <= 15000):
                    raise HTTPException(400, "单次操作间隔需在 0 至 15000 毫秒之间")
                merged["request_interval_ms"] = iv
            elif k != "custom_password":
                merged[k] = v
        if task.task_type in ("batch_create_rule", "batch_reset_password"):
            if merged.get("password_rule") == "random":
                merged.pop("custom_password_enc", None)
            elif merged.get("password_rule") == "same" and not merged.get("custom_password_enc"):
                raise HTTPException(400, "选择统一密码时请填写符合复杂度的新密码")
        if task.task_type == "batch_create_rule":
            if merged.get("domain") != current_cfg.get("domain"):
                raise HTTPException(400, "修改域名请重新建任务")
            if not str(merged.get("total_count")).isdigit() or not 1 <= int(merged["total_count"]) <= 5000:
                raise HTTPException(400, "数量必须在 1 至 5000 之间")
            ptype = str(merged.get("prefix_type", "name"))
            stype = str(merged.get("suffix_type", "random_digits"))
            if stype == "digits":
                stype = "random_digits"
                merged["suffix_type"] = "random_digits"
            if ptype not in ("name", "custom", "random"):
                raise HTTPException(400, "不支持的用户名规则类型")
            if stype not in ("random_digits", "sequential", "none"):
                raise HTTPException(400, "不支持的后缀规则类型")
            if ptype == "custom":
                cleaned_prefix = re.sub(r"[^a-zA-Z0-9._-]", "", str(merged.get("prefix_value") or "").strip()).strip(".")
                if not cleaned_prefix or ".." in cleaned_prefix:
                    raise HTTPException(400, "自定义前缀格式无效")
                merged["prefix_value"] = cleaned_prefix
            if ptype == "custom" and stype == "none" and int(merged["total_count"]) > 1:
                raise HTTPException(400, "多个账号使用相同前缀时，请添加后缀")
            task.total_count = int(merged["total_count"])
        if task.task_type == "batch_status" and not isinstance(merged.get("account_enabled"), bool):
            raise HTTPException(400, "请明确选择启用或禁用")
        if task.task_type == "batch_license":
            add_s = [s for s in (merged.get("add_sku_ids") or []) if s]
            rem_s = [s for s in (merged.get("remove_sku_ids") or []) if s]
            if not add_s and not rem_s:
                raise HTTPException(400, "请至少选择一个要添加或移除的许可证")
        if set(merged.get("add_sku_ids", [])) & set(merged.get("remove_sku_ids", [])):
            raise HTTPException(400, "同一许可不可同时分配与回收")
        task.config_json = json.dumps(merged, ensure_ascii=False)
    task.updated_at = utcnow()
    db.commit()
    db.refresh(task)
    eff_cfg = json.loads(task.config_json or "{}")
    record_audit(
        "task",
        "编辑批量任务配置",
        actor=admin,
        org_id=task.org_id,
        org_name=task.org_name_snapshot,
        target=f"#{task.id} {task.name}",
        detail=f"concurrency={task.concurrency}, interval_ms={eff_cfg.get('request_interval_ms', 0)}",
        ip_address=get_client_ip(request),
        db=db,
    )
    return serialize_task(task)


@router.post("/{task_id}/start")
async def start_task(task_id: int, request: Request, admin: str = Depends(get_current_admin)) -> Dict[str, Any]:
    try:
        await task_engine.start_or_resume(task_id)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    record_audit("task", "启动批量任务", actor=admin, target=f"#{task_id}", ip_address=get_client_ip(request))
    return {"ok": True}


@router.post("/{task_id}/pause")
async def pause_task(task_id: int, request: Request, admin: str = Depends(get_current_admin)) -> Dict[str, Any]:
    try:
        await task_engine.pause(task_id)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    record_audit("task", "暂停批量任务", actor=admin, target=f"#{task_id}", ip_address=get_client_ip(request))
    return {"ok": True}


@router.post("/{task_id}/resume")
async def resume_task(task_id: int, request: Request, admin: str = Depends(get_current_admin)) -> Dict[str, Any]:
    try:
        await task_engine.start_or_resume(task_id)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    record_audit("task", "继续批量任务", actor=admin, target=f"#{task_id}", ip_address=get_client_ip(request))
    return {"ok": True}


@router.post("/{task_id}/cancel")
async def cancel_task(task_id: int, request: Request, admin: str = Depends(get_current_admin)) -> Dict[str, Any]:
    try:
        await task_engine.cancel(task_id)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    record_audit("task", "终止批量任务", actor=admin, target=f"#{task_id}", ip_address=get_client_ip(request))
    return {"ok": True}


@router.post("/{task_id}/retry-failed")
async def retry_failed_task(task_id: int, request: Request, admin: str = Depends(get_current_admin)) -> Dict[str, Any]:
    try:
        count = await task_engine.retry_failed_items(task_id)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    record_audit(
        "task",
        "重试失败任务项",
        actor=admin,
        target=f"#{task_id}",
        detail=f"重置失败项 {count} 条并启动重试",
        ip_address=get_client_ip(request),
    )
    return {"ok": True, "retried": count}


@router.delete("/{task_id}")
async def delete_task(task_id: int, request: Request, admin: str = Depends(get_current_admin)) -> Dict[str, Any]:
    try:
        await task_engine.delete_task_artifacts(task_id)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    record_audit("task", "删除批量任务", actor=admin, target=f"#{task_id}", ip_address=get_client_ip(request))
    return {"ok": True}


@router.get("/{task_id}/export")
def export_task(
    task_id: int,
    fmt: str = Query("txt"),
    separator: str = Query(" ---- "),
    admin: str = Depends(get_current_admin),
    db: Session = Depends(get_db),
) -> Response:
    try:
        content, media_type, filename = export_task_results(db, task_id, fmt=fmt, separator=separator)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    return Response(
        content=content,
        media_type=media_type,
        headers={"Content-Disposition": build_content_disposition(filename)},
    )


class CredentialRequest(BaseModel):
    password: str = Field(..., max_length=256)
    totp_code: Optional[str] = Field(default=None, max_length=16)
    fmt: str = "txt"
    separator: str = " ---- "
    burn_after_reading: bool = False


@router.post("/{task_id}/credentials")
def get_credentials(
    task_id: int,
    payload: CredentialRequest,
    request: Request,
    admin: str = Depends(get_current_admin),
    db: Session = Depends(get_db),
):
    client_ip = get_client_ip(request)
    rate_key = f"credentials:{client_ip}:{admin}"
    login_rate_limiter.check(rate_key)
    account = db.scalar(select(AdminUser).where(AdminUser.username == admin))
    if not account or not verify_password(payload.password, account.password_hash):
        login_rate_limiter.record_failure(rate_key)
        record_audit(
            "task",
            "领取账密验证失败",
            status="failed",
            actor=admin,
            target=f"#{task_id}",
            ip_address=client_ip,
            db=db,
        )
        raise HTTPException(400, "管理员密码不正确")
    verified_hash = account.password_hash
    begin_sqlite_tx(db, immediate=True)
    db.refresh(account)
    if account.password_hash != verified_hash:
        db.rollback()
        raise HTTPException(401, "密码已更新，请重新登录")
    if account.totp_enabled and account.totp_secret_enc:
        if not consume_admin_totp_step(db, account, payload.totp_code, commit=True):
            login_rate_limiter.record_failure(rate_key)
            record_audit(
                "task",
                "领取账密两步验证失败",
                status="failed",
                actor=admin,
                target=f"#{task_id}",
                ip_address=client_ip,
                db=db,
            )
            raise HTTPException(400, "请输入有效的 6 位两步验证动态口令")
    else:
        db.commit()

    login_rate_limiter.reset(rate_key)
    task = db.get(BatchTask, task_id)
    if not task or task.task_type not in ("batch_create_rule", "batch_create_csv", "batch_reset_password"):
        raise HTTPException(400, "该任务没有可领取的凭据")
    has_pw = (
        db.scalar(
            select(BatchTaskItem.id)
            .where(BatchTaskItem.task_id == task_id, BatchTaskItem.password_enc.is_not(None))
            .limit(1)
        )
        is not None
    )
    if not has_pw:
        raise HTTPException(400, "该任务保存的密码已被擦除或已过留存期")
    try:
        cfg = json.loads(task.config_json or "{}")
    except Exception:
        cfg = {}
    wants_burn = bool(payload.burn_after_reading or cfg.get("burn_after_reading"))
    is_terminal_status = task.status in ("completed", "cancelled", "failed")
    if wants_burn and is_terminal_status and task_engine.is_running(task_id):
        raise HTTPException(400, "任务正在收尾，请稍后再领取并销毁账密")

    try:
        content, media_type, filename = export_task_results(
            db, task_id, payload.fmt, payload.separator, sensitive=True
        )
    except ValueError as exc:
        raise HTTPException(400, str(exc))

    should_shred = wants_burn and is_terminal_status
    shredded = shred_task_credentials(db, task_id, force_all=False) if should_shred else 0

    record_audit(
        "task",
        "领取任务账密（阅后即焚）" if should_shred else "领取任务账密",
        actor=admin,
        org_id=task.org_id,
        org_name=task.org_name_snapshot,
        target=f"#{task_id}",
        detail=f"格式 {payload.fmt}，已处理 {task.processed_count}" + (f"，已销毁 {shredded} 条密码" if should_shred else ""),
        ip_address=client_ip,
        db=db,
    )
    return Response(content, media_type=media_type, headers={"Content-Disposition": build_content_disposition(filename)})


@router.delete("/{task_id}/credentials")
def shred_credentials(
    task_id: int,
    request: Request,
    exported_only: bool = Query(False),
    admin: str = Depends(get_current_admin),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    task = db.get(BatchTask, task_id)
    if not task:
        raise HTTPException(404, "任务不存在")
    if task.status == "running" or task_engine.is_running(task_id):
        raise HTTPException(400, "任务运行中或正在收尾，无法擦除密码，请稍后再试")
    count = shred_task_credentials(db, task_id, force_all=not exported_only)
    record_audit(
        "task",
        "领取任务账密后销毁（阅后即焚）" if exported_only else "手动擦除任务账密",
        actor=admin,
        org_id=task.org_id,
        org_name=task.org_name_snapshot,
        target=f"#{task_id} {task.name}",
        detail=f"擦除 {count} 条已加密密码",
        ip_address=get_client_ip(request),
        db=db,
    )
    return {"ok": True, "shredded": count}

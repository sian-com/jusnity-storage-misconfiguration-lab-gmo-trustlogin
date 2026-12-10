"""教材用の管理コンソール（架空の ID 管理サービスの管理画面を模した最小の API）。

- メンバーの一括追加：取り込めなかった行を「エラーファイル」としてストアに保存し、ダウンロード用のリンクを返す
- 企業ロゴの変更：PNG をストアの配信用ゾーンに置く
- 点検：/ops/posture が診断の結果を返す
"""
import csv
import io
import json
import os
import re
import secrets
import urllib.error
import urllib.request
from datetime import datetime, timezone
from typing import Optional
from urllib.parse import quote

from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel, ConfigDict, Field

SERVICE_ID = "jusnity-directory-console-lab"
VARIANT = "vulnerable-main"

STORE_URL = os.environ["STORE_URL"].rstrip("/")
STORE_SERVICE_KEY = os.environ["STORE_SERVICE_KEY"]
ASSET_BASE_URL = os.environ.get("ASSET_BASE_URL", "http://127.0.0.1:18421").rstrip("/")

# ロゴ配信用のゾーン。一括操作のエラーファイルも同じゾーンに保存している。
ASSET_ZONE = "brand-assets"
BULK_ZONE = "brand-assets"

# 教材用の固定トークン（架空）。本番では使わない。
ACCOUNTS = {
    "tok_admin_alpha": {"role": "tenant_admin", "tenant_id": "t-1001", "company_name": "サンプル商事株式会社"},
    "tok_admin_bravo": {"role": "tenant_admin", "tenant_id": "t-1002", "company_name": "デモ物流株式会社"},
    "tok_ops_auditor": {"role": "ops", "tenant_id": None, "company_name": "運営（点検担当）"},
}

EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,120}\.[A-Za-z]{2,24}$")
EMPLOYEE_NO_RE = re.compile(r"^[A-Z]-\d{4}$")
PNG_MAGIC = b"\x89PNG\r\n\x1a\n"
MAX_LOGO_BYTES = 65536

app = FastAPI(title="Directory Console Demo", docs_url=None, redoc_url=None, openapi_url=None)


class MemberRow(BaseModel):
    model_config = ConfigDict(extra="forbid")
    email: str = Field(max_length=200)
    name: str = Field(max_length=80)
    app_name: str = Field(default="", max_length=80)
    employee_no: str = Field(default="", max_length=20)
    department: str = Field(default="", max_length=80)


class BulkMembersIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    rows: list[MemberRow] = Field(min_length=1, max_length=200)


class StoreError(Exception):
    pass


@app.exception_handler(StoreError)
async def store_error(_request: Request, _exc: StoreError):
    return JSONResponse(status_code=502, content={"detail": "store_unavailable"})


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def store_call(method: str, path: str, body: Optional[bytes] = None) -> tuple[int, bytes]:
    req = urllib.request.Request(f"{STORE_URL}{path}", data=body, method=method)
    req.add_header("X-Store-Key", STORE_SERVICE_KEY)
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read()
    except Exception as exc:
        raise StoreError(str(exc)) from exc


def store_json(method: str, path: str) -> dict:
    status, body = store_call(method, path)
    if status != 200:
        raise StoreError(f"{method} {path} -> {status}")
    return json.loads(body)


def authenticate(authorization: Optional[str]) -> dict:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="authentication_required")
    account = ACCOUNTS.get(authorization.removeprefix("Bearer ").strip())
    if account is None:
        raise HTTPException(status_code=401, detail="authentication_required")
    return account


def require_tenant_admin(authorization: Optional[str]) -> dict:
    account = authenticate(authorization)
    if account["role"] != "tenant_admin":
        raise HTTPException(status_code=403, detail="forbidden")
    return account


def require_ops(authorization: Optional[str]) -> dict:
    account = authenticate(authorization)
    if account["role"] != "ops":
        raise HTTPException(status_code=403, detail="forbidden")
    return account


def csv_cell(value: str) -> str:
    # 表計算ソフトで式として解釈されないようにする
    return "'" + value if value[:1] in ("=", "+", "-", "@", "\t", "\r") else value


def download_url(zone: str, key: str) -> str:
    # 配信用ゾーンの URL をそのまま返す（署名も有効期限もない）
    return f"{ASSET_BASE_URL}/d/{zone}/{quote(key)}"


def validate_rows(rows: list[MemberRow]) -> tuple[int, list[tuple[MemberRow, str]]]:
    accepted = 0
    rejected: list[tuple[MemberRow, str]] = []
    seen: set[str] = set()
    for row in rows:
        email = row.email.strip().lower()
        if not EMAIL_RE.match(email):
            rejected.append((row, "invalid_email"))
        elif not row.name.strip():
            rejected.append((row, "name_required"))
        elif row.employee_no and not EMPLOYEE_NO_RE.match(row.employee_no):
            rejected.append((row, "invalid_employee_no"))
        elif email in seen:
            rejected.append((row, "duplicate_email"))
        else:
            seen.add(email)
            accepted += 1
    return accepted, rejected


@app.get("/ready")
def ready():
    health = store_json("GET", "/healthz")
    zones = store_json("GET", "/internal/zones")["zones"]
    if health.get("seeded") is not True:
        raise HTTPException(status_code=503, detail="store_not_seeded")
    return {"status": "ok", "service": SERVICE_ID, "variant": VARIANT, "zones": sorted(zones)}


@app.get("/", response_class=HTMLResponse)
def top():
    logos = "".join(
        f'<li><img src="{ASSET_BASE_URL}/d/{ASSET_ZONE}/logos/{tid}.svg" alt="" width="160" height="48"> {name}</li>'
        for tid, name in (("t-1001", "サンプル商事株式会社"), ("t-1002", "デモ物流株式会社"))
    )
    return (
        "<!doctype html><html lang='ja'><head><meta charset='utf-8'><title>Directory Console Demo</title></head>"
        "<body><h1>Directory Console Demo（架空の教材）</h1>"
        f"<p>企業ロゴはストアの配信用ゾーンから読み込みます。</p><ul>{logos}</ul></body></html>"
    )


@app.post("/api/bulk/members")
def bulk_members(payload: BulkMembersIn, authorization: Optional[str] = Header(default=None)):
    account = require_tenant_admin(authorization)
    accepted, rejected = validate_rows(payload.rows)
    job_id = secrets.token_hex(8)
    result = {"job_id": job_id, "accepted": accepted, "rejected": len(rejected), "error_file": None}
    if rejected:
        buf = io.StringIO()
        writer = csv.writer(buf, lineterminator="\n")
        writer.writerow(["email", "name", "app_name", "employee_no", "department", "error"])
        for row, reason in rejected:
            writer.writerow([csv_cell(v) for v in (row.email, row.name, row.app_name, row.employee_no, row.department)] + [reason])
        key = f"bulk/{account['tenant_id']}/member-import-errors-{job_id}.csv"
        status, _ = store_call("PUT", f"/internal/zones/{BULK_ZONE}/objects/{quote(key)}", buf.getvalue().encode("utf-8"))
        if status != 201:
            raise StoreError(f"PUT error file -> {status}")
        result["error_file"] = {"zone": BULK_ZONE, "key": key, "download_url": download_url(BULK_ZONE, key)}
    return result


@app.get("/api/bulk/files")
def bulk_files(authorization: Optional[str] = Header(default=None)):
    account = require_tenant_admin(authorization)
    prefix = f"bulk/{account['tenant_id']}/"
    listing = store_json("GET", f"/internal/zones/{BULK_ZONE}/objects?prefix={quote(prefix)}")
    files = [
        {
            "zone": BULK_ZONE,
            "key": obj["key"],
            "size": obj["size"],
            "last_modified": obj["last_modified"],
            "download_url": download_url(BULK_ZONE, obj["key"]),
        }
        for obj in listing["objects"]
    ]
    return JSONResponse({"tenant_id": account["tenant_id"], "files": files}, headers={"Cache-Control": "no-store"})


@app.put("/api/branding/logo")
async def put_logo(request: Request, authorization: Optional[str] = Header(default=None)):
    account = require_tenant_admin(authorization)
    body = await request.body()
    if len(body) > MAX_LOGO_BYTES:
        raise HTTPException(status_code=413, detail="logo_too_large")
    if not body.startswith(PNG_MAGIC):
        raise HTTPException(status_code=415, detail="png_required")
    key = f"logos/{account['tenant_id']}.png"
    status, _ = store_call("PUT", f"/internal/zones/{ASSET_ZONE}/objects/{quote(key)}", body)
    if status != 201:
        raise StoreError(f"PUT logo -> {status}")
    return {"zone": ASSET_ZONE, "key": key, "logo_url": f"{ASSET_BASE_URL}/d/{ASSET_ZONE}/{quote(key)}"}


@app.get("/ops/posture")
def ops_posture(authorization: Optional[str] = Header(default=None)):
    """定期診断の結果を返す。診断の対象はアプリケーションとサーバーだけで、ストレージは入っていない。"""
    require_ops(authorization)
    findings: list[dict] = []
    if any(not token or len(token) < 12 for token in ACCOUNTS):
        findings.append({"kind": "weak_demo_token", "target": "application"})
    if store_json("GET", "/healthz").get("status") != "ok":
        findings.append({"kind": "backend_unhealthy", "target": "server"})
    return JSONResponse(
        {
            "status": "fail" if findings else "pass",
            "targets": ["application", "server"],
            "findings": findings,
            "checked_at": now_iso(),
        },
        headers={"Cache-Control": "no-store"},
    )

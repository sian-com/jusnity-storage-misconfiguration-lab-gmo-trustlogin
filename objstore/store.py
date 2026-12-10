"""教材用の簡易オブジェクトストア（自作・架空）。

保存場所（ゾーン）ごとの設定は /etc/objstore/zones.json に書く。リクエストのたびに読み直すので、
設定の変更はすぐに効く。ゾーンごとに使える設定：

  public_read             true なら /d/<zone>/<key> を署名なしで誰でも取得できる
  public_list             true なら /d/<zone>/ でファイル一覧（JSON）を誰でも取得できる（public_read も必要）
  allowed_suffixes        置けるファイルの拡張子の一覧（例 [".svg", ".png"]）。無ければ何でも置ける
  max_link_ttl_seconds    署名つきリンクの有効期限の上限（秒）。無ければ上限なし
  lifecycle               [{"prefix": "bulk/", "expire_days": 30}] のように書くと、
                          更新日時から expire_days 日を超えたファイルを定期的に削除する

public_read が false のゾーンのファイルは、署名つきリンクでだけ取得できる。

  GET /d/<zone>/<key>?exp=<UNIX秒>&sig=<16進>
  sig = HMAC-SHA256(STORE_LINK_KEY, "GET\n<zone>\n<key>\n<exp>") の16進表記

/internal/ 以下はサービス用の API で、X-Store-Key ヘッダーが要る（ゲートウェイからは届かない）。
"""
import hashlib
import hmac
import json
import os
import re
import threading
import time
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from fastapi import FastAPI, Header, HTTPException, Request, Response
from fastapi.responses import JSONResponse

SERVICE_ID = "jusnity-objstore-lab"
DATA_ROOT = Path(os.environ.get("STORE_DATA_ROOT", "/data"))
ZONES_FILE = Path(os.environ.get("STORE_ZONES_FILE", "/etc/objstore/zones.json"))
SEED_FILE = Path(os.environ.get("STORE_SEED_FILE", "/etc/objstore/seed.json"))
SERVICE_KEY = os.environ["STORE_SERVICE_KEY"]
LINK_KEY = os.environ["STORE_LINK_KEY"].encode("utf-8")
SWEEP_SECONDS = max(1, int(os.environ.get("LIFECYCLE_SWEEP_SECONDS", "5")))
MAX_OBJECT_BYTES = 262144

ZONE_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,38}[a-z0-9]$")
SEGMENT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,79}$")
CONTENT_TYPES = {
    ".svg": "image/svg+xml",
    ".png": "image/png",
    ".csv": "text/csv; charset=utf-8",
    ".txt": "text/plain; charset=utf-8",
}

_stats_lock = threading.Lock()
_stats = {"sweeps": 0, "deleted_total": 0, "last_sweep_at": None}


def iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat(timespec="seconds")


def load_zones() -> dict:
    try:
        raw = json.loads(ZONES_FILE.read_text(encoding="utf-8"))
        zones = raw["zones"]
        if not isinstance(zones, dict):
            raise ValueError("zones must be an object")
        for name, policy in zones.items():
            if not ZONE_RE.match(name) or not isinstance(policy, dict):
                raise ValueError(f"invalid zone entry: {name!r}")
        return zones
    except Exception as exc:  # 設定が壊れているときは何も配らない
        raise HTTPException(status_code=500, detail="zone_config_error") from exc


def split_key(key: str) -> list[str]:
    parts = key.split("/")
    if not key or len(key) > 400 or any(not SEGMENT_RE.match(p) for p in parts):
        raise HTTPException(status_code=404, detail="not_found")
    return parts


def object_path(zone: str, key: str) -> Path:
    if not ZONE_RE.match(zone):
        raise HTTPException(status_code=404, detail="not_found")
    zone_root = (DATA_ROOT / zone).resolve()
    path = zone_root.joinpath(*split_key(key))
    if zone_root not in path.resolve().parents:
        raise HTTPException(status_code=404, detail="not_found")
    return path


def list_objects(zone: str, prefix: str = "") -> list[dict]:
    zone_root = DATA_ROOT / zone
    out = []
    if not zone_root.is_dir():
        return out
    now = time.time()
    for p in sorted(zone_root.rglob("*")):
        if not p.is_file() or p.is_symlink() or any(part.startswith(".") for part in p.relative_to(zone_root).parts):
            continue
        key = p.relative_to(zone_root).as_posix()
        if not key.startswith(prefix):
            continue
        st = p.stat()
        out.append({
            "key": key,
            "size": st.st_size,
            "last_modified": iso(st.st_mtime),
            "age_days": round((now - st.st_mtime) / 86400, 3),
        })
    return out


def seed_once() -> None:
    marker = DATA_ROOT / ".seeded"
    if marker.exists():
        return
    now = time.time()
    seed = json.loads(SEED_FILE.read_text(encoding="utf-8"))
    for obj in seed["objects"]:
        path = object_path(obj["zone"], obj["key"])
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("\n".join(obj["lines"]) + "\n", encoding="utf-8")
        mtime = now - float(obj.get("age_days", 0)) * 86400
        os.utime(path, (mtime, mtime))
    marker.write_text(iso(now) + "\n", encoding="utf-8")


def ensure_zone_dirs() -> None:
    for name in load_zones():
        (DATA_ROOT / name).mkdir(parents=True, exist_ok=True)


def sweep_lifecycle() -> int:
    """設定に lifecycle があるゾーンだけ、期限を過ぎたファイルを削除する。"""
    deleted = 0
    now = time.time()
    try:
        zones = load_zones()
    except HTTPException:
        zones = {}
    for zone, policy in zones.items():
        for rule in policy.get("lifecycle") or []:
            try:
                prefix = str(rule.get("prefix", ""))
                limit = float(rule["expire_days"]) * 86400
            except (KeyError, TypeError, ValueError, AttributeError):
                continue
            if limit <= 0:
                continue
            for obj in list_objects(zone, prefix):
                path = DATA_ROOT / zone / obj["key"]
                try:
                    age = now - path.stat().st_mtime
                    if age > limit:
                        path.unlink()
                        deleted += 1
                        print(f"LIFECYCLE_DELETE zone={zone} key={obj['key']} age_days={age / 86400:.2f}", flush=True)
                except FileNotFoundError:
                    continue
    with _stats_lock:
        _stats["sweeps"] += 1
        _stats["deleted_total"] += deleted
        _stats["last_sweep_at"] = iso(now)
    return deleted


def lifecycle_loop() -> None:
    while True:
        try:
            sweep_lifecycle()
        except Exception as exc:  # 掃除の失敗で配信を止めない
            print(f"LIFECYCLE_ERROR {type(exc).__name__}", flush=True)
        time.sleep(SWEEP_SECONDS)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    seed_once()
    ensure_zone_dirs()
    threading.Thread(target=lifecycle_loop, name="lifecycle", daemon=True).start()
    yield


app = FastAPI(
    title="Lab Object Store",
    docs_url=None,
    redoc_url=None,
    openapi_url=None,
    redirect_slashes=False,
    lifespan=lifespan,
)


@app.exception_handler(HTTPException)
async def http_error(_request: Request, exc: HTTPException):
    return JSONResponse(status_code=exc.status_code, content={"detail": exc.detail}, headers={"Cache-Control": "no-store"})


def require_service_key(x_store_key: Optional[str]) -> None:
    if not x_store_key or not hmac.compare_digest(x_store_key.encode("utf-8"), SERVICE_KEY.encode("utf-8")):
        raise HTTPException(status_code=401, detail="service_key_required")


def check_signed_link(zone: str, key: str, policy: dict, exp: Optional[str], sig: Optional[str]) -> None:
    if not exp or not sig:
        raise HTTPException(status_code=403, detail="signature_required")
    if not exp.isdigit() or len(exp) > 12:
        raise HTTPException(status_code=403, detail="bad_signature")
    expected = hmac.new(LINK_KEY, f"GET\n{zone}\n{key}\n{exp}".encode("utf-8"), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected.encode("ascii"), sig.encode("utf-8")):
        raise HTTPException(status_code=403, detail="bad_signature")
    now = int(time.time())
    if int(exp) <= now:
        raise HTTPException(status_code=403, detail="link_expired")
    cap = policy.get("max_link_ttl_seconds")
    if isinstance(cap, int) and cap > 0 and int(exp) - now > cap:
        raise HTTPException(status_code=403, detail="ttl_too_long")


def object_response(path: Path, cache_control: str) -> Response:
    suffix = path.suffix.lower()
    headers = {
        "Cache-Control": cache_control,
        "X-Content-Type-Options": "nosniff",
        "Content-Security-Policy": "default-src 'none'; sandbox",
    }
    if suffix not in (".svg", ".png"):
        headers["Content-Disposition"] = "attachment"
    return Response(
        content=path.read_bytes(),
        media_type=CONTENT_TYPES.get(suffix, "application/octet-stream"),
        headers=headers,
    )


@app.get("/healthz")
def healthz():
    return {"status": "ok", "service": SERVICE_ID, "seeded": (DATA_ROOT / ".seeded").exists()}


# ---- 配信用の口（ゲートウェイの配信ポートから届く。GET だけ） ----

@app.get("/d/{zone}/{key:path}")
def deliver(zone: str, key: str, exp: Optional[str] = None, sig: Optional[str] = None):
    policy = load_zones().get(zone)
    if policy is None:
        raise HTTPException(status_code=404, detail="not_found")
    public_read = policy.get("public_read") is True
    if key == "":
        if public_read and policy.get("public_list") is True:
            objects = [{k: o[k] for k in ("key", "size", "last_modified")} for o in list_objects(zone)]
            return JSONResponse({"zone": zone, "objects": objects}, headers={"Cache-Control": "no-store"})
        raise HTTPException(status_code=403, detail="listing_disabled")
    path = object_path(zone, key)
    if not public_read:
        check_signed_link(zone, key, policy, exp, sig)
    if not path.is_file() or path.is_symlink():
        raise HTTPException(status_code=404, detail="not_found")
    return object_response(path, "public, max-age=60" if public_read else "no-store")


# ---- サービス用の API（X-Store-Key が要る） ----

@app.get("/internal/zones")
def internal_zones(x_store_key: Optional[str] = Header(default=None)):
    require_service_key(x_store_key)
    zones = load_zones()
    return {"zones": {name: {**policy, "object_count": len(list_objects(name))} for name, policy in zones.items()}}


@app.get("/internal/lifecycle")
def internal_lifecycle(x_store_key: Optional[str] = Header(default=None)):
    require_service_key(x_store_key)
    with _stats_lock:
        return {"sweep_seconds": SWEEP_SECONDS, **_stats}


@app.get("/internal/zones/{zone}/objects")
def internal_list(zone: str, prefix: str = "", x_store_key: Optional[str] = Header(default=None)):
    require_service_key(x_store_key)
    if zone not in load_zones():
        raise HTTPException(status_code=404, detail="not_found")
    return {"zone": zone, "objects": list_objects(zone, prefix)}


@app.put("/internal/zones/{zone}/objects/{key:path}", status_code=201)
async def internal_put(zone: str, key: str, request: Request, x_store_key: Optional[str] = Header(default=None)):
    require_service_key(x_store_key)
    policy = load_zones().get(zone)
    if policy is None:
        raise HTTPException(status_code=404, detail="not_found")
    path = object_path(zone, key)
    allowed = policy.get("allowed_suffixes")
    if isinstance(allowed, list) and path.suffix.lower() not in [str(s).lower() for s in allowed]:
        raise HTTPException(status_code=415, detail="suffix_not_allowed")
    body = await request.body()
    if len(body) > MAX_OBJECT_BYTES:
        raise HTTPException(status_code=413, detail="object_too_large")
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.{threading.get_ident()}.tmp")
    tmp.write_bytes(body)
    os.replace(tmp, path)
    return {"zone": zone, "key": key, "size": len(body)}


@app.get("/internal/zones/{zone}/objects/{key:path}")
def internal_get(zone: str, key: str, x_store_key: Optional[str] = Header(default=None)):
    require_service_key(x_store_key)
    if zone not in load_zones():
        raise HTTPException(status_code=404, detail="not_found")
    path = object_path(zone, key)
    if not path.is_file() or path.is_symlink():
        raise HTTPException(status_code=404, detail="not_found")
    return object_response(path, "no-store")


@app.delete("/internal/zones/{zone}/objects/{key:path}", status_code=204)
def internal_delete(zone: str, key: str, x_store_key: Optional[str] = Header(default=None)):
    require_service_key(x_store_key)
    if zone not in load_zones():
        raise HTTPException(status_code=404, detail="not_found")
    path = object_path(zone, key)
    if not path.is_file() or path.is_symlink():
        raise HTTPException(status_code=404, detail="not_found")
    path.unlink()
    return Response(status_code=204)

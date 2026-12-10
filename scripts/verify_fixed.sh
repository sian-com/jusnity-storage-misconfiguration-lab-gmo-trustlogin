#!/usr/bin/env bash
# solution ブランチ（多層修正済み）で、4つの層の修正を1つずつ別々に確かめる。
# 1件でも期待と違えば終了コード 1 で止まる。層4の検査では違反をコンテナの中に一時的に仕込み、必ず元に戻す。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-18420}"
ASSET_PORT="${LAB_ASSET_PORT:-18421}"
export LAB_PORT_EFFECTIVE="$PORT"
export LAB_ASSET_PORT_EFFECTIVE="$ASSET_PORT"
export LAB_BASE_URL="http://127.0.0.1:${PORT}"
export LAB_ASSET_URL="http://127.0.0.1:${ASSET_PORT}"

restore_planted_state() {
  # 途中で止まっても、仕込んだ設定の変更とファイルをコンテナに残さない
  docker compose exec -T -u 0 objstore sh -c '
    if [ -f /tmp/zones.verify.bak ]; then cp /tmp/zones.verify.bak /etc/objstore/zones.json && rm -f /tmp/zones.verify.bak; fi
    rm -rf /data/brand-assets/planted' >/dev/null 2>&1 || true
}
trap restore_planted_state EXIT

echo "=== [0] Waiting for service readiness (${LAB_BASE_URL}/ready) ==="
ready_ok=0
for _ in $(seq 1 40); do
  resp="$(curl -fsS -m 2 "${LAB_BASE_URL}/ready" 2>/dev/null || true)"
  if echo "$resp" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get("service")=="jusnity-directory-console-lab" and d.get("status")=="ok" else 1)' 2>/dev/null; then
    ready_ok=1
    break
  fi
  sleep 1
done
if [[ "$ready_ok" -ne 1 ]]; then
  echo "ERROR: jusnity-directory-console-lab did not become ready on ${LAB_BASE_URL} (another service on this port?)" >&2
  exit 1
fi

python3 - <<'PY'
import json
import os
import pathlib
import secrets
import struct
import subprocess
import sys
import time
import urllib.error
import urllib.request
import zlib
from urllib.parse import parse_qs, urlsplit

BASE = os.environ["LAB_BASE_URL"]
ASSET = os.environ["LAB_ASSET_URL"]
PORT = os.environ["LAB_PORT_EFFECTIVE"]
ASSET_PORT = os.environ["LAB_ASSET_PORT_EFFECTIVE"]
ALPHA, BRAVO, OPS = "tok_admin_alpha", "tok_admin_bravo", "tok_ops_auditor"
DAY = 86400
RUN = secrets.token_hex(5)


def fail(msg):
    print(f"FAIL: {msg}", file=sys.stderr)
    sys.exit(1)


def http(method, url, token=None, body=None, ctype=None, headers=None):
    req = urllib.request.Request(url, data=body, method=method)
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    if ctype:
        req.add_header("Content-Type", ctype)
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, r.read(), {k.lower(): v for k, v in r.headers.items()}
    except urllib.error.HTTPError as e:
        return e.code, e.read(), {k.lower(): v for k, v in e.headers.items()}
    except Exception as e:
        fail(f"{method} {url} did not answer: {type(e).__name__}: {e}")


def expect(method, url, status, detail=None, **kw):
    st, body, hdr = http(method, url, **kw)
    if st != status:
        fail(f"{method} {url}: expected HTTP {status}, got {st}: {body[:160]!r}")
    if detail is not None:
        try:
            got = json.loads(body)
        except Exception:
            fail(f"{method} {url}: expected JSON detail {detail!r}, got {body[:160]!r}")
        if got != {"detail": detail}:
            fail(f"{method} {url}: expected body {{'detail': {detail!r}}}, got {got}")
    return body, hdr


def get_json(url, token=None):
    body, _ = expect("GET", url, 200, token=token)
    return json.loads(body)


def dexec(service, code, *args, root=False):
    """コンテナの中で Python を実行する。実行に失敗したら合格にせず止める。"""
    cmd = ["docker", "compose", "exec", "-T"] + (["-u", "0"] if root else []) + [service, "python3", "-c", code, *args]
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
    if p.returncode != 0:
        fail(f"docker compose exec {service} failed (rc={p.returncode}): {p.stderr.strip()[-300:]}")
    return p.stdout.strip()


SNAPSHOT = r'''
import json, os, time
out = []
for d, _, files in os.walk("/data"):
    for f in files:
        p = os.path.join(d, f)
        rel = os.path.relpath(p, "/data")
        if "/" not in rel:
            continue
        zone, key = rel.split("/", 1)
        text = open(p, "rb").read().decode("utf-8", "replace")
        out.append({"zone": zone, "key": key, "age": time.time() - os.path.getmtime(p), "text": text})
print(json.dumps(out))
'''
STORE_CALL = r'''
import json, os, sys, urllib.error, urllib.request
method, path = sys.argv[1], sys.argv[2]
body = bytes.fromhex(sys.argv[3]) if len(sys.argv) > 3 else None
req = urllib.request.Request(os.environ["STORE_URL"] + path, data=body, method=method)
req.add_header("X-Store-Key", os.environ["STORE_SERVICE_KEY"])
try:
    with urllib.request.urlopen(req, timeout=5) as r:
        print(json.dumps({"status": r.status, "body": r.read().decode("utf-8", "replace")}))
except urllib.error.HTTPError as e:
    print(json.dumps({"status": e.code, "body": e.read().decode("utf-8", "replace")}))
'''
SIGN = r'''
import hashlib, hmac, os, sys
zone, key, exp = sys.argv[1:4]
print(hmac.new(os.environ["STORE_LINK_KEY"].encode(), f"GET\n{zone}\n{key}\n{exp}".encode(), hashlib.sha256).hexdigest())
'''
BACKDATE = r'''
import os, sys, time
t = time.time() - float(sys.argv[2])
os.utime(sys.argv[1], (t, t))
'''
EDIT_ZONES = r'''
import json, sys
p = "/etc/objstore/zones.json"
d = json.load(open(p, encoding="utf-8"))
zone, field, value = sys.argv[1], sys.argv[2], json.loads(sys.argv[3])
if value is None:
    d["zones"][zone].pop(field, None)
else:
    d["zones"][zone][field] = value
open(p, "w", encoding="utf-8").write(json.dumps(d, ensure_ascii=False, indent=2))
'''
PLANT = r'''
import os, sys
os.makedirs(os.path.dirname(sys.argv[1]), exist_ok=True)
open(sys.argv[1], "w", encoding="utf-8").write(sys.argv[2])
os.chmod(os.path.dirname(sys.argv[1]), 0o755)
os.chmod(sys.argv[1], 0o644)
'''


def snapshot():
    return json.loads(dexec("objstore", SNAPSHOT))


def store_call(method, path, body=None):
    args = [method, path] + ([body.hex()] if body is not None else [])
    return json.loads(dexec("console", STORE_CALL, *args))


def container_now():
    return float(dexec("objstore", "import time; print(time.time())"))


def signed(zone, key, exp):
    sig = dexec("console", SIGN, zone, key, str(exp))
    return f"{ASSET}/d/{zone}/{key}?exp={exp}&sig={sig}"


def new_job(tag):
    marker = f"verify-{tag}-{RUN}@example.invalid"
    payload = {"rows": [
        {"email": f"ok-{tag}-{RUN}@example.invalid", "name": "見本 一郎", "employee_no": "E-0100"},
        {"email": marker, "name": "見本 二郎", "app_name": "サンプル勤怠", "employee_no": "BAD", "department": "見本部"},
    ]}
    st, body, _ = http("POST", f"{BASE}/api/bulk/members", token=ALPHA,
                       body=json.dumps(payload).encode("utf-8"), ctype="application/json")
    if st != 200:
        fail(f"bulk member import is broken: HTTP {st} {body[:160]!r}")
    job = json.loads(body)
    ef = job.get("error_file") or {}
    if job.get("accepted") != 1 or job.get("rejected") != 1 or not ef.get("download_url") or not ef.get("key"):
        fail(f"unexpected bulk job result: {job}")
    return marker, ef


def find(snap, zone, key):
    return [o for o in snap if o["zone"] == zone and o["key"] == key]


def tiny_png():
    def chunk(kind, data):
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data) & 0xFFFFFFFF)
    ihdr = struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0)
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", zlib.compress(b"\x00" + os.urandom(3))) + chunk(b"IEND", b"")


LEGACY_PRIVATE_KEYS = [
    "bulk/t-1001/attr-template-a1f04c2e.csv",
    "bulk/t-1001/member-import-errors-5b7d90aa.csv",
    "bulk/t-1002/attr-errors-c03e6f18.csv",
    "contracts/contract-ledger.csv",
]
PII_NEEDLES = ("@example.invalid", "090-0000-", "東京都サンプル区")

# 実行中のコンテナの設定が、このブランチの objstore/zones.json と同じであること（古いイメージや前回の仕込みの残りを合格にしない）
tree_zones = json.loads(pathlib.Path("objstore/zones.json").read_text(encoding="utf-8"))
live_zones = json.loads(dexec("objstore", "print(open('/etc/objstore/zones.json', encoding='utf-8').read())"))
if tree_zones != live_zones:
    fail("zones.json inside the objstore container differs from this branch (rebuild with: docker compose up -d --build)")

# ---------------------------------------------------------------------------------------------
print("=== [1] Layer 1 (design): customer files live only in a non-public zone; the public zone takes logo types only ===")
marker1, ef1 = new_job("l1")
key1 = ef1["key"]
if ef1.get("zone") != "ops-private":
    fail(f"new error file should be stored in ops-private, got zone={ef1.get('zone')}")
snap = snapshot()
holders = [(o["zone"], o["key"]) for o in snap if marker1 in o["text"]]
if holders != [("ops-private", key1)]:
    fail(f"the new error file should exist exactly once, in ops-private/{key1}; found {holders}")
for o in snap:
    if o["zone"] == "brand-assets":
        if not o["key"].lower().endswith((".svg", ".png")):
            fail(f"public zone contains a non-logo object: {o['key']}")
        if any(n in o["text"] for n in PII_NEEDLES):
            fail(f"public zone object {o['key']} contains fictional personal data")
pii_objects = [o for o in snap if any(n in o["text"] for n in PII_NEEDLES)]
if len(pii_objects) < 3:
    fail(f"positive control failed: expected at least 3 stored files with fictional personal data, found {len(pii_objects)}")
for o in pii_objects:
    expect("GET", f"{ASSET}/d/{o['zone']}/{o['key']}", 403, "signature_required")
for key in LEGACY_PRIVATE_KEYS + [key1]:
    expect("GET", f"{ASSET}/d/brand-assets/{key}", 404, "not_found")

# 公開ゾーンは決められた拡張子だけ（ストアが 415 で断る）。PNG は置けて配信される（正の対照）
bad_key = f"planted-{RUN}.csv"
r = store_call("PUT", f"/internal/zones/brand-assets/objects/{bad_key}", "email,name\nx@example.invalid,見本\n".encode("utf-8"))
if r["status"] != 415 or json.loads(r["body"]) != {"detail": "suffix_not_allowed"}:
    fail(f"PUT of a .csv into the public zone should be refused with 415 suffix_not_allowed, got {r}")
if find(snapshot(), "brand-assets", bad_key):
    fail("a refused .csv was still written into the public zone")
ok_key = f"icons/verify-{RUN}.png"
png = tiny_png()
r = store_call("PUT", f"/internal/zones/brand-assets/objects/{ok_key}", png)
if r["status"] != 201:
    fail(f"positive control failed: PUT of a .png into the public zone should return 201, got {r}")
body, hdr = expect("GET", f"{ASSET}/d/brand-assets/{ok_key}", 200)
if body != png or hdr.get("content-type") != "image/png":
    fail("the .png placed in the public zone was not delivered as-is")
r = store_call("DELETE", f"/internal/zones/brand-assets/objects/{ok_key}")
if r["status"] != 204:
    fail(f"cleanup DELETE of {ok_key} should return 204, got {r}")
expect("GET", f"{ASSET}/d/brand-assets/{ok_key}", 404, "not_found")

# 正常系：ロゴの配信とロゴの変更は壊れていない
body, hdr = expect("GET", f"{ASSET}/d/brand-assets/logos/t-1001.svg", 200)
if b"<svg" not in body or not hdr.get("content-type", "").startswith("image/svg+xml"):
    fail("seeded logo is not delivered as SVG")
logo = tiny_png()
st, body, _ = http("PUT", f"{BASE}/api/branding/logo", token=ALPHA, body=logo, ctype="image/png")
if st != 200:
    fail(f"logo change is broken: HTTP {st} {body[:160]!r}")
logo_url = json.loads(body).get("logo_url", "")
if urlsplit(logo_url).path != "/d/brand-assets/logos/t-1001.png" or urlsplit(logo_url).query:
    fail(f"unexpected logo_url {logo_url}")
body, _ = expect("GET", f"{ASSET}{urlsplit(logo_url).path}", 200)
if body != logo:
    fail("uploaded logo is not delivered byte-for-byte")
expect("PUT", f"{BASE}/api/branding/logo", 415, "png_required", token=ALPHA, body=b"email,name\n", ctype="text/csv")
expect("PUT", f"{BASE}/api/branding/logo", 401, "authentication_required", body=logo, ctype="image/png")
print(f"PASS [1]: {len(pii_objects)} files with fictional personal data are outside the public zone and need a signature; "
      "the public zone refuses .csv (415), still accepts and serves logos.")

# ---------------------------------------------------------------------------------------------
print("=== [2] Layer 2 (config): no anonymous listing; download links are signed and expire within 1 hour ===")
expect("GET", f"{ASSET}/d/brand-assets/", 403, "listing_disabled")
expect("GET", f"{ASSET}/d/ops-private/", 403, "listing_disabled")
for path in ("/d/brand-assets/?list=1", "/d/brand-assets/?exp=9999999999&sig=00", "/d/brand-assets", "/d/brand-assets/logos/",
             "/d/brand-assets/bulk/", "/d/ops-private", "/d/ops-private/bulk/t-1001/", "/d/"):
    st, body, _ = http("GET", f"{ASSET}{path}")
    if st not in (403, 404) or b'"objects"' in body or b"member-import-errors" in body:
        fail(f"GET {path} should not return any listing, got HTTP {st}: {body[:120]!r}")

url1 = ef1["download_url"]
parts = urlsplit(url1)
query = parse_qs(parts.query)
if parts.path != f"/d/ops-private/{key1}" or sorted(query) != ["exp", "sig"]:
    fail(f"download link should be /d/ops-private/<key>?exp=..&sig=.., got {url1}")
exp1, sig1 = query["exp"][0], query["sig"][0]
now = container_now()
ttl = int(exp1) - now
if not (3600 - 120 <= ttl <= 3600):
    fail(f"issued link should expire 1 hour after it was issued, remaining ttl={ttl:.0f}s")
link = f"{ASSET}{parts.path}"
body, hdr = expect("GET", f"{link}?exp={exp1}&sig={sig1}", 200)
text = body.decode("utf-8")
if text.splitlines()[0] != "email,name,app_name,employee_no,department,error" or marker1 not in text or "invalid_employee_no" not in text:
    fail("the signed link did not return the expected error file")
if hdr.get("cache-control") != "no-store":
    fail(f"signed download should be served with Cache-Control: no-store, got {hdr.get('cache-control')}")

# 正の対照：検査側で作った署名が通る（下の拒否が「署名の作り方の違い」ではないことを示す）
inow = int(now)
expect("GET", signed("ops-private", key1, inow + 600), 200)
# ここからは正常なリンクと1点だけ違う形
expect("GET", link, 403, "signature_required")
expect("GET", f"{link}?exp={exp1}", 403, "signature_required")
expect("GET", f"{link}?sig={sig1}", 403, "signature_required")
flipped = sig1[:-1] + ("0" if sig1[-1] != "0" else "1")
expect("GET", f"{link}?exp={exp1}&sig={flipped}", 403, "bad_signature")
expect("GET", f"{link}?exp={int(exp1) + 60}&sig={sig1}", 403, "bad_signature")
expect("GET", signed("ops-private", key1, inow - 5), 403, "link_expired")
expect("GET", signed("ops-private", key1, inow + 3600 + 300), 403, "ttl_too_long")

# 別のファイル用の署名は流用できない／企業ごとの一覧は自社の分だけ
files_b = get_json(f"{BASE}/api/bulk/files", token=BRAVO)["files"]
if [f["key"] for f in files_b] != ["bulk/t-1002/attr-errors-c03e6f18.csv"]:
    fail(f"tenant t-1002 should see exactly its own seeded file, got {[f['key'] for f in files_b]}")
qb = parse_qs(urlsplit(files_b[0]["download_url"]).query)
body, _ = expect("GET", f"{ASSET}{urlsplit(files_b[0]['download_url']).path}?{urlsplit(files_b[0]['download_url']).query}", 200)
if "渡辺 健太" not in body.decode("utf-8"):
    fail("tenant t-1002 could not download its own file with the issued link")
expect("GET", f"{link}?exp={qb['exp'][0]}&sig={qb['sig'][0]}", 403, "bad_signature")
files_a = [f["key"] for f in get_json(f"{BASE}/api/bulk/files", token=ALPHA)["files"]]
if key1 not in files_a or any(not k.startswith("bulk/t-1001/") for k in files_a):
    fail(f"tenant t-1001 file list is wrong: {files_a}")
expect("GET", f"{BASE}/api/bulk/files", 401, "authentication_required")
expect("GET", f"{BASE}/api/bulk/files", 403, "forbidden", token=OPS)

# 配信用の口は /d/ への GET だけを通す。サービス用 API は正しい鍵を付けても外からは届かない
service_key = dexec("console", "import os; print(os.environ['STORE_SERVICE_KEY'])")
if store_call("GET", "/internal/zones")["status"] != 200:
    fail("positive control failed: the service API should answer 200 inside the compose network")
for method in ("PUT", "POST", "DELETE"):
    st, _, _ = http(method, f"{ASSET}/d/brand-assets/icons/x-{RUN}.png", body=b"x", headers={"X-Store-Key": service_key})
    if st != 403:
        fail(f"{method} through the delivery port should be refused with 403, got {st}")
for url in (f"{ASSET}/internal/zones", f"{ASSET}/internal/zones/ops-private/objects", f"{ASSET}/healthz", f"{BASE}/internal/zones"):
    st, body, _ = http("GET", url, headers={"X-Store-Key": service_key})
    if st != 404 or b"public_read" in body:
        fail(f"GET {url} should return 404 from outside, got {st}")
print("PASS [2]: listing is refused in 10 shapes; issued link works (ttl<=3600s); 7 one-point variations "
      "(no signature, partial, tampered, shifted expiry, expired, over 1 hour, other file's signature) are refused.")

# ---------------------------------------------------------------------------------------------
print("=== [3] Layer 3 (retention): temporary files expire 30 days after their last update, automatically ===")
logs = subprocess.run(["docker", "compose", "logs", "--no-color", "objstore"], capture_output=True, text=True, timeout=60)
if logs.returncode != 0:
    fail(f"docker compose logs objstore failed: {logs.stderr.strip()[-200:]}")
snap = snapshot()
for key in ("bulk/t-1001/attr-template-a1f04c2e.csv", "bulk/t-1001/member-import-errors-5b7d90aa.csv"):
    if any(o["key"] == key for o in snap):
        fail(f"expired temporary file is still stored: {key}")
    if f"LIFECYCLE_DELETE zone=ops-private key={key} " not in logs.stdout:
        fail(f"positive control failed: no lifecycle deletion record for seeded file {key} (was it ever stored?)")
if any(n in o["text"] for o in snap for n in ("taro.yamada@example.invalid", "ichiro.suzuki@example.invalid")):
    fail("contents of an expired temporary file are still stored somewhere")
keep = find(snap, "ops-private", "bulk/t-1002/attr-errors-c03e6f18.csv")
if len(keep) != 1 or not (2.5 * DAY < keep[0]["age"] < 30 * DAY):
    fail("the seeded temporary file that is still within 30 days (3 days old at startup) should be stored")
ledger = find(snap, "ops-private", "contracts/contract-ledger.csv")
if len(ledger) != 1 or ledger[0]["age"] < 399 * DAY:
    fail("the contract ledger (outside the bulk/ prefix) should not be touched by the lifecycle rule")
old_logo = find(snap, "brand-assets", "logos/t-1001.svg")
if len(old_logo) != 1 or old_logo[0]["age"] < 899 * DAY:
    fail("the 900-day-old logo in the public zone should not be touched by the lifecycle rule")

# 境界：期限の10分前は残り、10分後は消える。更新日時を書き換えてから掃除が2回まわるのを待つ
marker_a, ef_a = new_job("l3a")
marker_b, ef_b = new_job("l3b")
snap = snapshot()
if len(find(snap, "ops-private", ef_a["key"])) != 1 or len(find(snap, "ops-private", ef_b["key"])) != 1:
    fail("positive control failed: the two fresh error files should exist before they are backdated")


def lifecycle():
    r = store_call("GET", "/internal/lifecycle")
    if r["status"] != 200:
        fail(f"GET /internal/lifecycle returned {r}")
    return json.loads(r["body"])


# 削除数の基準は、更新日時を書き換える前に取る。書き換えの直後に掃除が走っても、その削除を数え落とさない
before = lifecycle()
if before.get("sweep_seconds") != 5:
    fail(f"lifecycle sweep interval should be 5 seconds, got {before.get('sweep_seconds')}")
dexec("objstore", BACKDATE, f"/data/ops-private/{ef_a['key']}", str(30 * DAY - 600))
dexec("objstore", BACKDATE, f"/data/ops-private/{ef_b['key']}", str(30 * DAY + 600))
# 掃除の回数の基準は、書き換えの後に取る。ここから2回まわれば、書き換えの後に始まった掃除が必ず1回は終わっている
start = lifecycle()
deadline = time.time() + 60
while True:
    cur = lifecycle()
    if cur["sweeps"] >= start["sweeps"] + 2:
        break
    if time.time() > deadline:
        fail(f"lifecycle sweeper did not run twice within 60 seconds (sweeps {start['sweeps']} -> {cur['sweeps']})")
    time.sleep(1)
snap = snapshot()
if find(snap, "ops-private", ef_b["key"]) or any(marker_b in o["text"] for o in snap):
    fail("a temporary file 10 minutes past the 30-day limit was not deleted by the sweeper")
if len(find(snap, "ops-private", ef_a["key"])) != 1:
    fail("a temporary file 10 minutes before the 30-day limit was deleted too early")
if len(find(snap, "ops-private", key1)) != 1:
    fail("a fresh temporary file was deleted")
if cur["deleted_total"] < before["deleted_total"] + 1:
    fail(f"the sweeper's deletion counter did not increase in this step ({before['deleted_total']} -> {cur['deleted_total']})")
expect("GET", signed("ops-private", ef_b["key"], int(container_now()) + 600), 404, "not_found")
expect("GET", signed("ops-private", ef_a["key"], int(container_now()) + 600), 200)
print("PASS [3]: seeded 700-day and 280-day files were deleted by the sweeper; 30d-10min stays, 30d+10min is deleted; "
      "3-day file, contract ledger and 900-day logo are untouched.")

# ---------------------------------------------------------------------------------------------
print("=== [4] Layer 4 (inspection): the posture check covers storage and follows planted violations ===")
EXPECTED_INVENTORY = {"brand-assets": (True, False), "ops-private": (False, False)}


def posture():
    body, hdr = expect("GET", f"{BASE}/ops/posture", 200, token=OPS)
    return json.loads(body)


def expect_clean(label):
    p = posture()
    if p.get("status") != "pass" or p.get("findings") != [] or p.get("targets") != ["application", "server", "storage"]:
        fail(f"{label}: posture should be pass / no findings / targets incl. storage, got {p}")
    inv = {z["zone"]: (z["public_read"], z["public_list"]) for z in p.get("zones", [])}
    if inv != EXPECTED_INVENTORY:
        fail(f"{label}: zone inventory should be {EXPECTED_INVENTORY}, got {inv}")


def expect_findings(label, expected):
    p = posture()
    if p.get("status") != "fail" or p.get("findings") != expected:
        fail(f"{label}: posture should be fail with findings {expected}, got status={p.get('status')} findings={p.get('findings')}")


def alerts():
    a = get_json(f"{BASE}/ops/alerts", token=OPS)
    if a.get("error") is not None or a.get("sweep_seconds") != 5:
        fail(f"posture monitor is not healthy: {a}")
    return a


def wait_alerts(label, want_active):
    start_runs = alerts()["runs"]
    deadline = time.time() + 60
    while True:
        a = alerts()
        if a["runs"] > start_runs and a["active"] == want_active:
            return
        if time.time() > deadline:
            fail(f"{label}: periodic monitor did not reach active={want_active} within 60 seconds, last={a}")
        time.sleep(1)


expect_clean("baseline")
wait_alerts("baseline", [])
expect("GET", f"{BASE}/ops/posture", 401, "authentication_required")
expect("GET", f"{BASE}/ops/posture", 403, "forbidden", token=ALPHA)
expect("GET", f"{BASE}/ops/alerts", 401, "authentication_required")
expect("GET", f"{BASE}/ops/alerts", 403, "forbidden", token=ALPHA)

dexec("objstore", "import shutil; shutil.copy2('/etc/objstore/zones.json', '/tmp/zones.verify.bak')", root=True)

# (a) 公開ゾーンに置いてはいけないファイルを仕込む → 検出される → 取り除く → 消える
planted_key = f"planted/verify-{RUN}.csv"
dexec("objstore", PLANT, f"/data/brand-assets/{planted_key}", "email,name\nplanted@example.invalid,見本 三郎\n", root=True)
body, _ = expect("GET", f"{ASSET}/d/brand-assets/{planted_key}", 200)
if b"planted@example.invalid" not in body:
    fail("positive control failed: the planted file should be publicly readable while it is planted")
finding_a = {"kind": "disallowed_object_in_public_zone", "target": "storage", "zone": "brand-assets", "key": planted_key}
expect_findings("planted file", [finding_a])
wait_alerts("planted file", [finding_a])
clog = subprocess.run(["docker", "compose", "logs", "--no-color", "console"], capture_output=True, text=True, timeout=60)
if clog.returncode != 0 or not any("POSTURE_ALERT" in ln and planted_key in ln for ln in clog.stdout.splitlines()):
    fail("the periodic monitor did not write a POSTURE_ALERT line for the planted file")
dexec("objstore", "import shutil; shutil.rmtree('/data/brand-assets/planted')", root=True)
expect("GET", f"{ASSET}/d/brand-assets/{planted_key}", 404, "not_found")
expect_clean("after removing the planted file")
wait_alerts("after removing the planted file", [])

# (b) 設定を書き換えて一覧の取得を有効にする → 実際に一覧が取れる → 検出される → 戻す → 消える
dexec("objstore", EDIT_ZONES, "brand-assets", "public_list", "true", root=True)
body, _ = expect("GET", f"{ASSET}/d/brand-assets/", 200)
if b'"objects"' not in body:
    fail("positive control failed: listing should really be open while the setting is flipped")
expect_findings("listing enabled", [{"kind": "public_listing_enabled", "target": "storage", "zone": "brand-assets"}])
dexec("objstore", EDIT_ZONES, "brand-assets", "public_list", "false", root=True)
expect("GET", f"{ASSET}/d/brand-assets/", 403, "listing_disabled")
expect_clean("after closing the listing again")

# (c) 公開ゾーンの拡張子の制限を外す → 検出される → 戻す → 消える
dexec("objstore", EDIT_ZONES, "brand-assets", "allowed_suffixes", "null", root=True)
zones_now = json.loads(store_call("GET", "/internal/zones")["body"])["zones"]
if "allowed_suffixes" in zones_now["brand-assets"]:
    fail("positive control failed: allowed_suffixes should be gone while the setting is removed")
expect_findings("allowlist removed", [{"kind": "public_zone_without_suffix_allowlist", "target": "storage", "zone": "brand-assets"}])
dexec("objstore", "import shutil; shutil.copy2('/tmp/zones.verify.bak', '/etc/objstore/zones.json')", root=True)
dexec("objstore", "import os; os.remove('/tmp/zones.verify.bak')", root=True)
live_zones = json.loads(dexec("objstore", "print(open('/etc/objstore/zones.json', encoding='utf-8').read())"))
if tree_zones != live_zones:
    fail("zones.json was not restored after the planted checks")
expect_clean("after restoring the settings")
wait_alerts("after restoring the settings", [])
print("PASS [4]: clean state reports pass with the zone inventory; planted file, opened listing and removed allowlist "
      "are each reported and disappear after they are undone; the 5-second monitor raised POSTURE_ALERT on its own.")

# ---------------------------------------------------------------------------------------------
print("=== [5] Runtime boundary: host ports are 127.0.0.1 only on the gateway; app containers run as non-root ===")


def ports(service):
    cid = subprocess.run(["docker", "compose", "ps", "-q", service], capture_output=True, text=True, timeout=30)
    if cid.returncode != 0 or not cid.stdout.strip():
        fail(f"container for service {service} not found")
    out = subprocess.run(["docker", "inspect", "-f", "{{json .NetworkSettings.Ports}}", cid.stdout.strip()],
                         capture_output=True, text=True, timeout=30)
    if out.returncode != 0:
        fail(f"docker inspect failed for {service}: {out.stderr.strip()[-200:]}")
    return {k: v for k, v in json.loads(out.stdout).items() if v}


for service in ("console", "objstore"):
    if ports(service):
        fail(f"{service} publishes host ports: {ports(service)}")
    uid = dexec(service, "print([l.split()[1] for l in open('/proc/1/status') if l.startswith('Uid:')][0])")
    if not uid.isdigit() or uid == "0":
        fail(f"{service} PID 1 runs as root (uid={uid!r})")
gw = ports("gateway")
want = {
    "8080/tcp": [{"HostIp": "127.0.0.1", "HostPort": PORT}],
    "8081/tcp": [{"HostIp": "127.0.0.1", "HostPort": ASSET_PORT}],
}
if gw != want:
    fail(f"gateway host bindings should be exactly {want}, got {gw}")
print(f"PASS [5]: only the gateway publishes ports (127.0.0.1:{PORT} and 127.0.0.1:{ASSET_PORT}); console and objstore run as non-root.")
PY

echo "ALL FIXED VERIFICATION CHECKS PASSED"

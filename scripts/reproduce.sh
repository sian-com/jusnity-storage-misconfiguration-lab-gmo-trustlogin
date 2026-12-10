#!/usr/bin/env bash
# main ブランチ（脆弱な構成）で、4つの層の不備がそのまま再現することを確かめる。
# 1件でも期待と違えば終了コード 1 で止まる。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-18420}"
ASSET_PORT="${LAB_ASSET_PORT:-18421}"
export LAB_BASE_URL="http://127.0.0.1:${PORT}"
export LAB_ASSET_URL="http://127.0.0.1:${ASSET_PORT}"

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
import secrets
import sys
import urllib.error
import urllib.request
from datetime import datetime, timezone
from urllib.parse import urlsplit

BASE = os.environ["LAB_BASE_URL"]
ASSET = os.environ["LAB_ASSET_URL"]


def fail(msg):
    print(f"FAIL: {msg}", file=sys.stderr)
    sys.exit(1)


def http(method, url, token=None, body=None, ctype=None):
    req = urllib.request.Request(url, data=body, method=method)
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    if ctype:
        req.add_header("Content-Type", ctype)
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")
    except Exception as e:
        fail(f"{method} {url} did not answer: {type(e).__name__}: {e}")


# 正の対照：配信の口がこのラボのロゴを返している
st, body = http("GET", f"{ASSET}/d/brand-assets/logos/t-1001.svg")
if st != 200 or "<svg" not in body:
    fail(f"logo delivery is not working on {ASSET} (HTTP {st})")

print("=== [1] Config layer: anonymous file listing of the public logo zone ===")
st, body = http("GET", f"{ASSET}/d/brand-assets/")
if st != 200:
    fail(f"expected anonymous listing HTTP 200 on vulnerable main, got {st}: {body[:120]}")
try:
    objects = json.loads(body)["objects"]
except Exception:
    fail(f"listing is not the expected JSON: {body[:120]}")
keys = [o.get("key", "") for o in objects]
private_keys = [k for k in keys if k.startswith("bulk/") or k.startswith("contracts/")]
expected_seed = [
    "bulk/t-1001/attr-template-a1f04c2e.csv",
    "bulk/t-1001/member-import-errors-5b7d90aa.csv",
    "bulk/t-1002/attr-errors-c03e6f18.csv",
    "contracts/contract-ledger.csv",
]
for k in expected_seed:
    if k not in keys:
        fail(f"listing does not contain seeded private file {k}")
print(f"REPRODUCED [1]: anonymous listing returned {len(keys)} keys, {len(private_keys)} of them are bulk/contract files.")

print("=== [2] Design layer: customer files sit in the public logo zone and are readable without any signature ===")
markers = {
    "bulk/t-1001/attr-template-a1f04c2e.csv": ["山田 太郎", "taro.yamada@example.invalid", "E-0001"],
    "bulk/t-1001/member-import-errors-5b7d90aa.csv": ["鈴木 一郎", "ichiro.suzuki@example.invalid"],
    "bulk/t-1002/attr-errors-c03e6f18.csv": ["渡辺 健太", "L-0101"],
    "contracts/contract-ledger.csv": ["中村 彩", "東京都サンプル区見本町1-2-3", "090-0000-0031"],
}
for key, needles in markers.items():
    st, body = http("GET", f"{ASSET}/d/brand-assets/{key}")
    if st != 200:
        fail(f"expected anonymous GET of {key} to return 200, got {st}")
    for n in needles:
        if n not in body:
            fail(f"{key} did not contain expected fictional value {n!r}")
print(f"REPRODUCED [2]: {len(markers)} files with fictional personal data were fetched anonymously from the logo zone.")

print("=== [3] Config layer: a new bulk job's error file gets a permanent unsigned link ===")
marker = f"repro-{secrets.token_hex(6)}@example.invalid"
payload = {"rows": [
    {"email": "ok.member@example.invalid", "name": "見本 一郎", "employee_no": "E-0100"},
    {"email": marker, "name": "見本 二郎", "app_name": "サンプル勤怠", "employee_no": "BAD", "department": "見本部"},
]}
st, body = http("POST", f"{BASE}/api/bulk/members", token="tok_admin_alpha",
                body=json.dumps(payload).encode("utf-8"), ctype="application/json")
if st != 200:
    fail(f"bulk member import failed: HTTP {st} {body[:160]}")
job = json.loads(body)
ef = job.get("error_file") or {}
url = ef.get("download_url", "")
parts = urlsplit(url)
if job.get("accepted") != 1 or job.get("rejected") != 1 or not url:
    fail(f"unexpected bulk job result: {job}")
if parts.query:
    fail(f"expected an unsigned link without query on vulnerable main, got {url}")
if not parts.path.startswith("/d/brand-assets/"):
    fail(f"expected the error file to be stored in the public logo zone, got {url}")
st, body = http("GET", f"{ASSET}{parts.path}")
if st != 200 or marker not in body:
    fail(f"expected anonymous GET of the new error file to return the marker row, got HTTP {st}")
st, body = http("GET", f"{ASSET}/d/brand-assets/")
if st != 200 or ef.get("key", "\0") not in body:
    fail("new error file does not show up in the anonymous listing")
print(f"REPRODUCED [3]: new error file {ef['key']} is listed and downloadable with no signature and no expiry.")

print("=== [4] Retention layer: temporary files older than 30 days are still stored ===")
now = datetime.now(timezone.utc)
old = []
for o in objects:
    if o["key"].startswith("bulk/"):
        age = (now - datetime.fromisoformat(o["last_modified"])).total_seconds() / 86400
        if age > 30:
            old.append((o["key"], round(age)))
if len(old) != 2:
    fail(f"expected exactly 2 seeded temporary files older than 30 days, got {old}")
print(f"REPRODUCED [4]: {len(old)} temporary files are older than 30 days and were never deleted: {old}")

print("=== [5] Inspection layer: the posture check does not look at storage ===")
st, body = http("GET", f"{BASE}/ops/posture", token="tok_ops_auditor")
if st != 200:
    fail(f"/ops/posture returned HTTP {st}")
posture = json.loads(body)
if posture.get("status") != "pass" or posture.get("findings") != []:
    fail(f"expected posture to report pass with no findings on vulnerable main, got {posture}")
if "storage" in posture.get("targets", []):
    fail(f"expected storage to be out of the posture scope on vulnerable main, got targets={posture.get('targets')}")
print(f"REPRODUCED [5]: posture says status=pass with targets={posture['targets']} while the files above are exposed.")
PY

echo "ALL VULNERABILITY REPRODUCTION CHECKS PASSED"

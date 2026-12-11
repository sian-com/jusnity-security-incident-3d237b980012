#!/usr/bin/env bash
# 多層修正済みの solution 構成で、4つの層をそれぞれ独立に確かめる（127.0.0.1 の手元環境専用）。
# どの層の修正を1つ戻しても、その層の検査で失敗するように作っている。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-24200}"
BASE_URL="http://127.0.0.1:${PORT}"
ADMIN_TOKEN="corp_admin_demo_token"
OPS_TOKEN="ops_demo_token"
TEST_PAN="4111111111111111"
TEST_CVC="987"
TEST_EXP="11/31"
SEED_PANS="4000000000000002 5555555555554444 4242424242424242"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

fail() {
  echo "FAIL: $*" >&2
  exit 1
}

urlenc() {
  python3 -c 'import sys, urllib.parse; print(urllib.parse.quote(sys.argv[1], safe=""))' "$1"
}

sha_of() {
  python3 -c 'import hashlib, sys; print(hashlib.sha256(open(sys.argv[1], "rb").read()).hexdigest())' "$1"
}

# JSON ファイルが期待値（JSON リテラル）と完全に一致するかを確かめる
expect_json() {
  python3 - "$1" "$2" <<'PY'
import json, pathlib, sys
try:
    got = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
except Exception as exc:
    sys.exit(f"FAIL: response is not JSON ({exc})")
want = json.loads(sys.argv[2])
if got != want:
    sys.exit(f"FAIL: unexpected body {got!r} (expected {want!r})")
PY
}

# PUT /corp/admin/media を送り、HTTP ステータスを返す（本文は $TMP_DIR/put.json）
put_media() {
  local name="$1" token="$2" file="$3" enc
  enc="$(urlenc "$name")"
  if [[ -n "$token" ]]; then
    curl -s -o "$TMP_DIR/put.json" -w '%{http_code}' -m 5 -X PUT -H "X-Admin-Token: ${token}" \
      --data-binary @"$file" "${BASE_URL}/corp/admin/media?name=${enc}"
  else
    curl -s -o "$TMP_DIR/put.json" -w '%{http_code}' -m 5 -X PUT \
      --data-binary @"$file" "${BASE_URL}/corp/admin/media?name=${enc}"
  fi
}

psql_q() {
  docker compose exec -T db psql -U postgres -d lab_shop -t -A -v ON_ERROR_STOP=1 -c "$1"
}

echo "=== [0] Waiting for service readiness (${BASE_URL}/shop/ready, /corp/ready) ==="
ready_ok=0
for _ in $(seq 1 40); do
  shop_resp="$(curl -fsS -m 2 "${BASE_URL}/shop/ready" 2>/dev/null || true)"
  corp_resp="$(curl -fsS -m 2 "${BASE_URL}/corp/ready" 2>/dev/null || true)"
  if echo "$shop_resp" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get("service")=="jusnity-lab-d178-shop" and d.get("variant")=="hardened-solution" and d.get("products_seeded")==2 else 1)' 2>/dev/null \
    && echo "$corp_resp" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get("service")=="jusnity-lab-d178-corp" and d.get("variant")=="hardened-solution" else 1)' 2>/dev/null; then
    ready_ok=1
    break
  fi
  sleep 1
done
if [[ "$ready_ok" -ne 1 ]]; then
  echo "ERROR: jusnity-lab-d178 (hardened-solution) did not become ready on ${BASE_URL} (another service on this port?)" >&2
  exit 1
fi

curl -fsS -m 5 "${BASE_URL}/shop/static/checkout.js" > "$TMP_DIR/pristine.js"
grep -q "LAB-CHECKOUT-JS-V1" "$TMP_DIR/pristine.js" || fail "pristine checkout.js marker missing"
PRISTINE_SHA="$(sha_of "$TMP_DIR/pristine.js")"

echo "=== [1] Layer 1 (entry): corp upload requires the admin token and rejects path traversal / non-image names ==="
nonce="$(python3 -c 'import secrets; print(secrets.token_hex(6))')"
printf '// LAB-TAMPER-ATTEMPT-%s\n' "$nonce" > "$TMP_DIR/evil.js"
printf '\211PNG\r\n\032\nlab-demo-image-%s\n' "$nonce" > "$TMP_DIR/news.png"

for tok in "" "wrong_admin_token"; do
  for name in "../../shop/static/checkout.js" "news-0001.png"; do
    code="$(put_media "$name" "$tok" "$TMP_DIR/evil.js")"
    [[ "$code" == "401" ]] || fail "expected 401 for upload name='${name}' token='${tok}', got ${code}"
    expect_json "$TMP_DIR/put.json" '{"detail": "admin_auth_required"}'
  done
done

for name in \
  "../../shop/static/checkout.js" \
  "../../../app/static/checkout.js" \
  "/app/static/checkout.js" \
  "/srv/www/shop/static/checkout.js" \
  "sub/news.png" \
  "..png" \
  ".hidden.png" \
  "payload.js" \
  "shell.php" \
  "news.png.js"; do
  code="$(put_media "$name" "$ADMIN_TOKEN" "$TMP_DIR/evil.js")"
  [[ "$code" == "400" ]] || fail "expected 400 for admin upload name='${name}', got ${code}"
  expect_json "$TMP_DIR/put.json" '{"detail": "invalid_filename"}'
done

# 正常系：正しい管理者は画像をアップロードでき、公開 URL から同じ内容を取得できる
code="$(put_media "news-0001.png" "$ADMIN_TOKEN" "$TMP_DIR/news.png")"
[[ "$code" == "201" ]] || fail "expected 201 for a valid admin image upload, got ${code}"
png_bytes="$(wc -c < "$TMP_DIR/news.png" | python3 -c 'import sys; print(int(sys.stdin.read()))')"
expect_json "$TMP_DIR/put.json" "{\"stored\": \"news-0001.png\", \"bytes\": ${png_bytes}}"
curl -fsS -m 5 -D "$TMP_DIR/media_hdr.txt" "${BASE_URL}/corp/media/news-0001.png" > "$TMP_DIR/news_got.png"
cmp -s "$TMP_DIR/news.png" "$TMP_DIR/news_got.png" || fail "uploaded image content mismatch"
grep -qi '^content-type: image/png' "$TMP_DIR/media_hdr.txt" || fail "uploaded image is not served as image/png"

curl -fsS -m 5 "${BASE_URL}/shop/static/checkout.js" > "$TMP_DIR/after_l1.js"
[[ "$(sha_of "$TMP_DIR/after_l1.js")" == "$PRISTINE_SHA" ]] || fail "checkout.js changed after the upload attempts"
if grep -q "LAB-TAMPER-ATTEMPT" "$TMP_DIR/after_l1.js"; then fail "tamper marker reached checkout.js"; fi
echo "PASS [1]: 4 unauthenticated uploads -> 401, 10 traversal/non-image names -> 400, valid image upload -> 201 and served; checkout.js unchanged."

echo "=== [2] Layer 2 (infra split): no shared storage, corp cannot reach db, shop cannot rewrite its own files ==="
corp_cid="$(docker compose ps -q corp)"
shop_cid="$(docker compose ps -q shop)"
db_cid="$(docker compose ps -q db)"
gw_cid="$(docker compose ps -q gateway)"
if [[ -z "$corp_cid" || -z "$shop_cid" || -z "$db_cid" || -z "$gw_cid" ]]; then
  fail "expected db/corp/shop/gateway containers in this compose project"
fi
python3 - "$corp_cid" "$shop_cid" "$db_cid" "$gw_cid" "$PORT" <<'PY'
import json, subprocess, sys

corp, shop, db, gw, port = sys.argv[1:6]

def inspect(cid, fmt):
    return json.loads(subprocess.check_output(["docker", "inspect", "-f", fmt, cid], text=True))

def mount_keys(cid):
    keys = set()
    for m in inspect(cid, "{{json .Mounts}}"):
        if m.get("Type") == "volume":
            keys.add(("volume", m.get("Name")))
        else:
            keys.add((m.get("Type"), m.get("Source")))
    return keys

shared = mount_keys(corp) & mount_keys(shop)
if shared:
    sys.exit(f"FAIL: corp and shop share mounts: {sorted(shared)}")

for label, cid in (("corp", corp), ("shop", shop), ("db", db)):
    ports = inspect(cid, "{{json .NetworkSettings.Ports}}") or {}
    if any(v for v in ports.values()):
        sys.exit(f"FAIL: {label} publishes host ports: {ports}")
gw_ports = inspect(gw, "{{json .NetworkSettings.Ports}}") or {}
published = {k: v for k, v in gw_ports.items() if v}
binding = published.get("8080/tcp") or []
if set(published) != {"8080/tcp"} or len(binding) != 1 or binding[0].get("HostIp") != "127.0.0.1" or binding[0].get("HostPort") != port:
    sys.exit(f"FAIL: gateway must publish only 127.0.0.1:{port}->8080: {gw_ports}")

corp_nets = set(inspect(corp, "{{json .NetworkSettings.Networks}}"))
db_nets = set(inspect(db, "{{json .NetworkSettings.Networks}}"))
if corp_nets & db_nets:
    sys.exit(f"FAIL: corp shares a network with db: {sorted(corp_nets & db_nets)}")
print("mounts/ports/networks OK")
PY

probe="$(docker compose exec -T corp python3 -c 'import socket
try:
    socket.create_connection(("db", 5432), timeout=3).close()
    print("PROBE=reachable")
except Exception as e:
    print("PROBE=blocked:" + type(e).__name__)')"
case "$probe" in
  PROBE=blocked:*) ;;
  *) fail "expected corp -> db:5432 to be blocked, got '${probe}'" ;;
esac

uid_of_pid1() {
  docker compose exec -T "$1" python3 -c 'print([l.split()[1] for l in open("/proc/1/status") if l.startswith("Uid:")][0])'
}
shop_uid="$(uid_of_pid1 shop)"
corp_uid="$(uid_of_pid1 corp)"
[[ -n "$shop_uid" && "$shop_uid" != "0" ]] || fail "shop PID 1 runs as root (uid=${shop_uid})"
[[ -n "$corp_uid" && "$corp_uid" != "0" ]] || fail "corp PID 1 runs as root (uid=${corp_uid})"

write_probe="$(docker compose exec -T -u "$shop_uid" shop python3 -c 'import os
res = []
for target, mode in (("/app/static/checkout.js", "ab"), ("/app/static/dropped.js", "xb"), ("/app/integrity_manifest.json", "ab")):
    try:
        with open(target, mode):
            pass
        res.append("writable:" + target)
    except PermissionError:
        res.append("denied")
    except OSError as e:
        res.append("denied" if e.errno == 30 else "error:" + type(e).__name__)
print(",".join(res))')"
[[ "$write_probe" == "denied,denied,denied" ]] || fail "shop runtime uid ${shop_uid} can modify served files: ${write_probe}"

curl -fsS -m 5 "${BASE_URL}/corp/" | grep -q "お知らせ" || fail "corp top page is broken"
curl -fsS -m 5 "${BASE_URL}/shop/" | grep -q "LAB-ITEM-01" || fail "shop top page is broken"
echo "PASS [2]: no shared mounts, only 127.0.0.1:${PORT} published, corp->db blocked, shop uid=${shop_uid}/corp uid=${corp_uid} non-root, served files read-only to the app."

echo "=== [3] Layer 3 (tamper detection & monitoring): SRI + CSP, authenticated scan, alert recording, fail-closed serving ==="
curl -fsS -m 5 -D "$TMP_DIR/co_hdr.txt" "${BASE_URL}/shop/checkout" > "$TMP_DIR/checkout.html"
python3 - "$TMP_DIR/checkout.html" "$TMP_DIR/co_hdr.txt" "$TMP_DIR/pristine.js" <<'PY'
import base64, hashlib, pathlib, re, sys
from html.parser import HTMLParser

page = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
hdr = pathlib.Path(sys.argv[2]).read_text(encoding="utf-8").lower()
js = pathlib.Path(sys.argv[3]).read_bytes()

class P(HTMLParser):
    def __init__(self):
        super().__init__()
        self.scripts = []
    def handle_starttag(self, tag, attrs):
        if tag == "script":
            self.scripts.append(dict(attrs))

p = P()
p.feed(page)
target = [s for s in p.scripts if s.get("src") == "/shop/static/checkout.js"]
if len(target) != 1:
    sys.exit(f"FAIL: expected exactly one checkout.js script tag, got {p.scripts}")
want = "sha384-" + base64.b64encode(hashlib.sha384(js).digest()).decode()
if target[0].get("integrity") != want:
    sys.exit(f"FAIL: checkout.js integrity={target[0].get('integrity')!r}, expected {want!r}")
csp = [l.split(":", 1)[1] for l in hdr.splitlines() if l.startswith("content-security-policy:")]
if len(csp) != 1:
    sys.exit("FAIL: checkout page has no Content-Security-Policy header")
for directive in ("script-src 'self'", "connect-src 'self'", "form-action 'self'", "default-src 'self'"):
    if directive not in csp[0]:
        sys.exit(f"FAIL: CSP lacks {directive!r}: {csp[0]!r}")
if "unsafe-inline" in csp[0] or "*" in csp[0]:
    sys.exit(f"FAIL: CSP too permissive: {csp[0]!r}")
print("SRI and CSP OK")
PY

for tok in "" "wrong_ops_token"; do
  if [[ -n "$tok" ]]; then
    code="$(curl -s -o "$TMP_DIR/scan.json" -w '%{http_code}' -m 5 -X POST -H "X-Ops-Token: ${tok}" "${BASE_URL}/shop/ops/integrity-scan")"
  else
    code="$(curl -s -o "$TMP_DIR/scan.json" -w '%{http_code}' -m 5 -X POST "${BASE_URL}/shop/ops/integrity-scan")"
  fi
  [[ "$code" == "401" ]] || fail "expected 401 for integrity scan with token='${tok}', got ${code}"
  expect_json "$TMP_DIR/scan.json" '{"detail": "ops_auth_required"}'
done

scan() {
  local code
  code="$(curl -s -o "$TMP_DIR/scan.json" -w '%{http_code}' -m 10 -X POST -H "X-Ops-Token: ${OPS_TOKEN}" "${BASE_URL}/shop/ops/integrity-scan")"
  [[ "$code" == "200" ]] || fail "integrity scan returned ${code}"
}

# 改ざん前：誤検知しない
scan
python3 - "$TMP_DIR/scan.json" "$PRISTINE_SHA" <<'PY'
import json, pathlib, sys
d = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
paths = sorted(f.get("path") for f in d.get("files", []))
if d.get("status") != "ok" or paths != ["checkout.js", "shop.css"] or not all(f.get("ok") is True for f in d["files"]):
    sys.exit(f"FAIL: expected clean scan before tampering, got {d}")
cj = [f for f in d["files"] if f["path"] == "checkout.js"][0]
if cj.get("expected_sha256") != sys.argv[2] or cj.get("actual_sha256") != sys.argv[2]:
    sys.exit(f"FAIL: baseline hash mismatch {cj}")
PY

# 侵入者がサーバー上のファイルを書き換えた状況を、コンテナの root で模擬する（層1・層2 とは独立に層3 だけを試す）
tamper_sha="$(docker compose exec -T -u 0 shop sh -c "cp /app/static/checkout.js /tmp/checkout.js.orig && printf '\n// LAB-TAMPER-PROBE-${nonce}\n' >> /app/static/checkout.js && sha256sum /app/static/checkout.js" | cut -d' ' -f1)"
[[ ${#tamper_sha} -eq 64 && "$tamper_sha" != "$PRISTINE_SHA" ]] || fail "could not simulate tampering (sha=${tamper_sha})"

code="$(curl -s -o "$TMP_DIR/tampered_get.json" -w '%{http_code}' -m 5 "${BASE_URL}/shop/static/checkout.js")"
[[ "$code" == "503" ]] || fail "expected tampered checkout.js to be withheld with 503, got ${code}"
if grep -q "LAB-TAMPER-PROBE" "$TMP_DIR/tampered_get.json"; then fail "tampered content was served"; fi

scan
python3 - "$TMP_DIR/scan.json" "$tamper_sha" <<'PY'
import json, pathlib, sys
d = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
bad = [f for f in d.get("files", []) if f.get("ok") is False]
if d.get("status") != "tampered" or [f.get("path") for f in bad] != ["checkout.js"] or bad[0].get("actual_sha256") != sys.argv[2]:
    sys.exit(f"FAIL: expected scan to report checkout.js tampered, got {d}")
PY
alerts="$(psql_q "SELECT count(*) FROM lab_integrity_alerts WHERE file_path = 'shop/static/checkout.js' AND actual_sha256 = '${tamper_sha}';")"
[[ "$alerts" == "1" ]] || fail "expected exactly 1 alert row for the tampered checkout.js, got '${alerts}'"

# 基準に無いファイルの設置（不正なファイルの設置）も検知する
docker compose exec -T -u 0 shop sh -c "printf '// LAB-DROPPED-${nonce}\n' > /app/static/dropped.js"
scan
python3 - "$TMP_DIR/scan.json" <<'PY'
import json, pathlib, sys
d = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
bad = sorted(f.get("path") for f in d.get("files", []) if f.get("ok") is False)
if d.get("status") != "tampered" or bad != ["checkout.js", "dropped.js"]:
    sys.exit(f"FAIL: expected checkout.js and dropped.js to be reported, got {d}")
PY
dropped_alerts="$(psql_q "SELECT count(*) FROM lab_integrity_alerts WHERE file_path = 'shop/static/dropped.js' AND expected_sha256 = 'absent';")"
[[ "$dropped_alerts" -ge 1 ]] || fail "expected an alert row for the dropped file, got '${dropped_alerts}'"
alert_dump="$(psql_q "SELECT coalesce(json_agg(a)::text, '[]') FROM lab_integrity_alerts a;")"
case "$alert_dump" in
  *"$TEST_PAN"*|*"090-0000"*|*"$OPS_TOKEN"*) fail "alert rows contain card data, phone numbers or tokens" ;;
esac

# 元に戻すと、誤検知なく再び配信される
docker compose exec -T -u 0 shop sh -c "cp /tmp/checkout.js.orig /app/static/checkout.js && rm -f /app/static/dropped.js /tmp/checkout.js.orig"
scan
python3 - "$TMP_DIR/scan.json" <<'PY'
import json, pathlib, sys
d = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
if d.get("status") != "ok":
    sys.exit(f"FAIL: expected clean scan after restore, got {d}")
PY
curl -fsS -m 5 "${BASE_URL}/shop/static/checkout.js" > "$TMP_DIR/restored.js"
[[ "$(sha_of "$TMP_DIR/restored.js")" == "$PRISTINE_SHA" ]] || fail "restored checkout.js is not served intact"
echo "PASS [3]: SRI/CSP pinned, scan requires the ops token, tampering and a dropped file were detected and recorded, tampered file withheld (503), clean after restore."

echo "=== [4] Layer 4 (card data non-retention): orders work but card number / expiry / security code are never stored or logged ==="
cat > "$TMP_DIR/order.json" <<JSON
{"item_code": "LAB-ITEM-01", "quantity": 1, "customer_name": "山田 太郎",
 "customer_email": "taro.yamada@example.invalid", "customer_phone": "090-0000-0011",
 "shipping_address": "東京都サンプル区1-1-1", "card_holder": "TARO YAMADA",
 "card_number": "${TEST_PAN}", "card_exp": "${TEST_EXP}", "card_cvc": "${TEST_CVC}"}
JSON
code="$(curl -s -o "$TMP_DIR/order_resp.json" -w '%{http_code}' -m 5 -X POST \
  -H "Content-Type: application/json" --data-binary @"$TMP_DIR/order.json" "${BASE_URL}/shop/api/checkout")"
[[ "$code" == "201" ]] || fail "expected checkout to return 201, got ${code}"
order_id="$(python3 - "$TMP_DIR/order_resp.json" "$TEST_PAN" <<'PY'
import json, pathlib, sys
raw = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
d = json.loads(raw)
if sys.argv[2] in raw:
    sys.exit("FAIL: checkout response echoes the full card number")
if set(d) != {"order_id", "status", "card_last4", "payment_ref"} or d["status"] != "accepted" or d["card_last4"] != "1111" \
        or not isinstance(d["order_id"], int) or not str(d["payment_ref"]).startswith("psp_ref_"):
    sys.exit(f"FAIL: unexpected checkout response {d}")
print(d["order_id"])
PY
)"
row="$(psql_q "SELECT card_last4 || '|' || customer_email FROM lab_orders WHERE order_id = ${order_id};")"
[[ "$row" == "1111|taro.yamada@example.invalid" ]] || fail "new order row not stored as expected: '${row}'"

sed "s/\"card_cvc\": \"${TEST_CVC}\"/\"card_cvc\": \"12a\"/" "$TMP_DIR/order.json" > "$TMP_DIR/bad_order.json"
code="$(curl -s -o "$TMP_DIR/bad_resp.json" -w '%{http_code}' -m 5 -X POST \
  -H "Content-Type: application/json" --data-binary @"$TMP_DIR/bad_order.json" "${BASE_URL}/shop/api/checkout")"
[[ "$code" == "422" ]] || fail "expected invalid card input to return 422, got ${code}"
expect_json "$TMP_DIR/bad_resp.json" '{"detail": "invalid_request"}'

card_cols="$(psql_q "SELECT count(*) FROM information_schema.columns WHERE table_schema = 'public' AND column_name IN ('card_number', 'card_exp', 'card_cvc', 'card_holder');")"
[[ "$card_cols" == "0" ]] || fail "card data columns still exist (${card_cols})"

docker compose exec -T db pg_dump -U postgres -d lab_shop --data-only > "$TMP_DIR/dump.sql"
[[ -s "$TMP_DIR/dump.sql" ]] || fail "pg_dump produced no output"
for pan in $TEST_PAN $SEED_PANS; do
  if grep -q "$pan" "$TMP_DIR/dump.sql"; then fail "full card number ${pan} found in the database"; fi
done
tables="$(psql_q "SELECT string_agg(quote_ident(tablename), ' ') FROM pg_tables WHERE schemaname = 'public';")"
[[ -n "$tables" ]] || fail "no public tables found"
for t in $tables; do
  psql_q "SELECT coalesce(json_agg(x)::text, '[]') FROM public.${t} x;" > "$TMP_DIR/tbl_${t}.json"
  python3 - "$TMP_DIR/tbl_${t}.json" "$t" "$TEST_CVC" "$TEST_EXP" <<'PY'
import json, pathlib, sys
rows = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
for r in rows:
    for k, v in r.items():
        if str(v) in (sys.argv[3], sys.argv[4]):
            sys.exit(f"FAIL: table {sys.argv[2]} column {k} holds the security code / expiry value")
PY
done
if docker compose logs --no-color shop 2>/dev/null | grep -q "$TEST_PAN"; then
  fail "full card number found in shop logs"
fi
echo "PASS [4]: order ${order_id} accepted (last4=1111, psp ref), invalid input -> 422 without echo, no card columns/values in DB, no card number in logs."

echo "ALL FIXED VERIFICATION CHECKS PASSED"

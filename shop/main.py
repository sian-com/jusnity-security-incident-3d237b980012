"""EC サイト（商品・決済ページ・注文受付）の教材用最小実装（多層修正済みの solution 版）。"""
import hashlib
import hmac
import html
import json
import os
import secrets
import threading
import time
from pathlib import Path
from typing import Optional

import psycopg
from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import HTMLResponse, JSONResponse, Response
from pydantic import BaseModel, Field

DATABASE_URL = os.environ["DATABASE_URL"]
OPS_TOKEN = os.environ.get("OPS_TOKEN", "")
SCAN_INTERVAL = int(os.environ.get("INTEGRITY_SCAN_INTERVAL", "10"))
STATIC_DIR = Path("/app/static")
MANIFEST = json.loads(Path("/app/integrity_manifest.json").read_text(encoding="utf-8"))["files"]
MEDIA_TYPES = {".js": "application/javascript", ".css": "text/css"}

CHECKOUT_CSP = (
    "default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; "
    "form-action 'self'; frame-ancestors 'none'; base-uri 'none'; object-src 'none'"
)

app = FastAPI(title="Demo Online Shop", docs_url=None, redoc_url=None, openapi_url=None)


# ---------------------------------------------------------------------------
# 層3：改ざん検知・監視（ビルド時に固定したハッシュとの照合、検知の記録、配信停止）
# ---------------------------------------------------------------------------
def sha256_of(path: Path) -> str:
    try:
        return hashlib.sha256(path.read_bytes()).hexdigest()
    except FileNotFoundError:
        return "missing"


def record_alerts(findings: list[dict]) -> None:
    if not findings:
        return
    with psycopg.connect(DATABASE_URL) as conn, conn.cursor() as cur:
        for f in findings:
            cur.execute(
                "INSERT INTO lab_integrity_alerts (file_path, expected_sha256, actual_sha256)"
                " VALUES (%s, %s, %s) ON CONFLICT (file_path, actual_sha256) DO NOTHING",
                (f"shop/static/{f['path']}", f["expected_sha256"], f["actual_sha256"]),
            )


def integrity_scan() -> dict:
    files = []
    for name, meta in sorted(MANIFEST.items()):
        actual = sha256_of(STATIC_DIR / name)
        files.append({
            "path": name,
            "ok": hmac.compare_digest(actual, meta["sha256"]),
            "expected_sha256": meta["sha256"],
            "actual_sha256": actual,
        })
    # 基準に無いファイルが置かれた場合（サブディレクトリ配下を含む不正なファイルの設置）も検知する
    for path in sorted(STATIC_DIR.rglob("*")):
        if path.is_file():
            rel = path.relative_to(STATIC_DIR).as_posix()
            if rel not in MANIFEST:
                files.append({"path": rel, "ok": False, "expected_sha256": "absent", "actual_sha256": sha256_of(path)})
    bad = [f for f in files if not f["ok"]]
    record_alerts(bad)
    return {"status": "tampered" if bad else "ok", "files": files}


def monitor_loop() -> None:
    while True:
        try:
            integrity_scan()
        except Exception as exc:  # DB の一時的な失敗などで監視を止めない
            print(f"[integrity-monitor] scan error: {type(exc).__name__}", flush=True)
        time.sleep(SCAN_INTERVAL)


threading.Thread(target=monitor_loop, name="integrity-monitor", daemon=True).start()


@app.post("/shop/ops/integrity-scan")
def ops_integrity_scan(x_ops_token: Optional[str] = Header(default=None)):
    if not OPS_TOKEN or not x_ops_token or not hmac.compare_digest(x_ops_token.encode(), OPS_TOKEN.encode()):
        raise HTTPException(status_code=401, detail="ops_auth_required")
    return JSONResponse(integrity_scan(), headers={"Cache-Control": "no-store"})


@app.get("/shop/static/{name}")
def static_file(name: str):
    meta = MANIFEST.get(name)
    if meta is None:
        raise HTTPException(status_code=404, detail="not_found")
    try:
        data = (STATIC_DIR / name).read_bytes()
    except FileNotFoundError:
        record_alerts([{"path": name, "expected_sha256": meta["sha256"], "actual_sha256": "missing"}])
        raise HTTPException(status_code=503, detail="integrity_check_failed")
    actual = hashlib.sha256(data).hexdigest()
    if not hmac.compare_digest(actual, meta["sha256"]):
        # 改ざんされたファイルは配信せず、記録を残す
        record_alerts([{"path": name, "expected_sha256": meta["sha256"], "actual_sha256": actual}])
        raise HTTPException(status_code=503, detail="integrity_check_failed")
    return Response(
        content=data,
        media_type=MEDIA_TYPES.get(Path(name).suffix, "application/octet-stream"),
        headers={"X-Content-Type-Options": "nosniff", "Cache-Control": "no-cache"},
    )


# ---------------------------------------------------------------------------
# 画面
# ---------------------------------------------------------------------------
@app.get("/shop/ready")
def ready():
    with psycopg.connect(DATABASE_URL) as conn, conn.cursor() as cur:
        cur.execute("SELECT count(*) FROM lab_products")
        products = cur.fetchone()[0]
    return {"status": "ok", "service": "jusnity-lab-d178-shop", "variant": "hardened-solution", "products_seeded": products}


@app.get("/shop/", response_class=HTMLResponse)
def index():
    with psycopg.connect(DATABASE_URL) as conn, conn.cursor() as cur:
        cur.execute("SELECT item_code, item_name, price_yen FROM lab_products ORDER BY item_code")
        rows = cur.fetchall()
    items = "".join(f"<li>{html.escape(c)} {html.escape(n)} {p}円</li>" for c, n, p in rows)
    css_sri = html.escape(MANIFEST["shop.css"]["sri"], quote=True)
    return (
        "<!doctype html><html lang='ja'><head><meta charset='utf-8'><title>オンラインショップ（デモ）</title>"
        f"<link rel='stylesheet' href='/shop/static/shop.css' integrity='{css_sri}' crossorigin='anonymous'></head>"
        f"<body><h1>オンラインショップ（デモ）</h1><ul>{items}</ul>"
        "<p><a href='/shop/checkout'>購入手続きへ</a></p></body></html>"
    )


@app.get("/shop/checkout", response_class=HTMLResponse)
def checkout_page():
    # 層3：読み込むスクリプトを固定ハッシュ（SRI）で指定し、CSP で読み込み元と送信先を自サイトに限る
    js_sri = html.escape(MANIFEST["checkout.js"]["sri"], quote=True)
    css_sri = html.escape(MANIFEST["shop.css"]["sri"], quote=True)
    body = (
        "<!doctype html><html lang='ja'><head><meta charset='utf-8'><title>購入手続き（デモ）</title>"
        f"<link rel='stylesheet' href='/shop/static/shop.css' integrity='{css_sri}' crossorigin='anonymous'>"
        f"<script src='/shop/static/checkout.js' integrity='{js_sri}' crossorigin='anonymous'></script></head><body>"
        "<h1>購入手続き（デモ）</h1>"
        "<form id='checkout-form'>"
        "<label>商品 <input name='item_code' value='LAB-ITEM-01'></label>"
        "<label>数量 <input name='quantity' value='1'></label>"
        "<label>氏名 <input name='customer_name'></label>"
        "<label>メール <input name='customer_email'></label>"
        "<label>電話 <input name='customer_phone'></label>"
        "<label>住所 <input name='shipping_address'></label>"
        "<label>カード名義 <input name='card_holder' autocomplete='cc-name'></label>"
        "<label>カード番号 <input name='card_number' autocomplete='cc-number'></label>"
        "<label>有効期限 <input name='card_exp' autocomplete='cc-exp'></label>"
        "<label>セキュリティコード <input name='card_cvc' autocomplete='cc-csc'></label>"
        "<button type='submit'>注文する</button></form><p id='result'></p></body></html>"
    )
    return HTMLResponse(body, headers={"Content-Security-Policy": CHECKOUT_CSP, "Cache-Control": "no-store"})


# ---------------------------------------------------------------------------
# 層4：カード情報の非保持（決済代行のトークン化を模し、番号・有効期限・セキュリティコードを残さない）
# ---------------------------------------------------------------------------
class CheckoutIn(BaseModel):
    item_code: str = Field(pattern=r"^LAB-ITEM-[0-9]{2}$")
    quantity: int = Field(ge=1, le=10)
    customer_name: str = Field(min_length=1, max_length=100)
    customer_email: str = Field(pattern=r"^[^@\s]+@[^@\s]+$", max_length=200)
    customer_phone: str = Field(pattern=r"^[0-9-]{10,13}$")
    shipping_address: str = Field(min_length=1, max_length=200)
    card_holder: str = Field(min_length=1, max_length=100)
    card_number: str = Field(pattern=r"^[0-9]{13,19}$")
    card_exp: str = Field(pattern=r"^(0[1-9]|1[0-2])/[0-9]{2}$")
    card_cvc: str = Field(pattern=r"^[0-9]{3,4}$")


@app.exception_handler(RequestValidationError)
async def validation_error(_request: Request, _exc: RequestValidationError):
    # 既定の 422 応答は入力値（カード番号など）をそのまま返すため、項目の値を含めない形にする
    return JSONResponse({"detail": "invalid_request"}, status_code=422)


def tokenize_with_payment_provider(card_number: str, card_exp: str, card_cvc: str) -> str:
    """決済代行へカード情報を渡して参照番号を受け取る処理の代わり（教材用のモック）。

    実際の構成では、カード情報を自社サーバーに通さない方式（決済代行のリンク型・トークン型など）を選ぶ。
    この関数はカード情報を保存も記録もせず、参照番号だけを返す。
    """
    del card_number, card_exp, card_cvc
    return "psp_ref_" + secrets.token_hex(8)


@app.post("/shop/api/checkout", status_code=201)
def checkout(body: CheckoutIn):
    payment_ref = tokenize_with_payment_provider(body.card_number, body.card_exp, body.card_cvc)
    last4 = body.card_number[-4:]
    with psycopg.connect(DATABASE_URL) as conn, conn.cursor() as cur:
        cur.execute("SELECT 1 FROM lab_products WHERE item_code = %s", (body.item_code,))
        if cur.fetchone() is None:
            raise HTTPException(status_code=400, detail="unknown_item")
        cur.execute(
            "INSERT INTO lab_orders (item_code, quantity, customer_name, customer_email, customer_phone,"
            " shipping_address, card_last4, payment_ref)"
            " VALUES (%s, %s, %s, %s, %s, %s, %s, %s) RETURNING order_id",
            (
                body.item_code, body.quantity, body.customer_name, body.customer_email, body.customer_phone,
                body.shipping_address, last4, payment_ref,
            ),
        )
        order_id = cur.fetchone()[0]
    return JSONResponse(
        {"order_id": order_id, "status": "accepted", "card_last4": last4, "payment_ref": payment_ref},
        status_code=201,
    )

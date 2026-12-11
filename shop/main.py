"""EC サイト（商品・決済ページ・注文受付）の教材用最小実装（脆弱な main 版）。"""
import html
import os
import shutil
from pathlib import Path

import psycopg
from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse
from pydantic import BaseModel

DATABASE_URL = os.environ["DATABASE_URL"]
STATIC_SRC = Path("/app/static_src")
STATIC_DIR = Path(os.environ.get("STATIC_DIR", "/srv/www/shop/static"))
STATIC_FILES = ("checkout.js", "shop.css")

# 起動時に、共有ボリューム上の公開ディレクトリへ静的ファイルを置く（すでにあれば上書きしない）。
# 共有ボリュームなので、コーポレートサイト側からも書き換えられる。
STATIC_DIR.mkdir(parents=True, exist_ok=True)
for _name in STATIC_FILES:
    if not (STATIC_DIR / _name).exists():
        shutil.copy2(STATIC_SRC / _name, STATIC_DIR / _name)

app = FastAPI(title="Demo Online Shop", docs_url=None, redoc_url=None, openapi_url=None)


class CheckoutIn(BaseModel):
    item_code: str
    quantity: int
    customer_name: str
    customer_email: str
    customer_phone: str
    shipping_address: str
    card_holder: str
    card_number: str
    card_exp: str
    card_cvc: str


@app.get("/shop/ready")
def ready():
    with psycopg.connect(DATABASE_URL) as conn, conn.cursor() as cur:
        cur.execute("SELECT count(*) FROM lab_products")
        products = cur.fetchone()[0]
    return {"status": "ok", "service": "jusnity-lab-d178-shop", "variant": "vulnerable-main", "products_seeded": products}


@app.get("/shop/", response_class=HTMLResponse)
def index():
    with psycopg.connect(DATABASE_URL) as conn, conn.cursor() as cur:
        cur.execute("SELECT item_code, item_name, price_yen FROM lab_products ORDER BY item_code")
        rows = cur.fetchall()
    items = "".join(
        f"<li>{html.escape(c)} {html.escape(n)} {p}円</li>" for c, n, p in rows
    )
    return (
        "<!doctype html><html lang='ja'><head><meta charset='utf-8'><title>オンラインショップ（デモ）</title>"
        "<link rel='stylesheet' href='/shop/static/shop.css'></head>"
        f"<body><h1>オンラインショップ（デモ）</h1><ul>{items}</ul>"
        "<p><a href='/shop/checkout'>購入手続きへ</a></p></body></html>"
    )


@app.get("/shop/checkout", response_class=HTMLResponse)
def checkout_page():
    # 決済ページは公開ディレクトリの checkout.js をそのまま読み込む。
    # 構成の問題：ファイルが書き換えられても気付く仕組み（固定ハッシュでの照合・監視）が無い。
    return (
        "<!doctype html><html lang='ja'><head><meta charset='utf-8'><title>購入手続き（デモ）</title>"
        "<link rel='stylesheet' href='/shop/static/shop.css'>"
        "<script src='/shop/static/checkout.js'></script></head><body>"
        "<h1>購入手続き（デモ）</h1>"
        "<form id='checkout-form'>"
        "<label>商品 <input name='item_code' value='LAB-ITEM-01'></label>"
        "<label>数量 <input name='quantity' value='1'></label>"
        "<label>氏名 <input name='customer_name'></label>"
        "<label>メール <input name='customer_email'></label>"
        "<label>電話 <input name='customer_phone'></label>"
        "<label>住所 <input name='shipping_address'></label>"
        "<label>カード名義 <input name='card_holder'></label>"
        "<label>カード番号 <input name='card_number'></label>"
        "<label>有効期限 <input name='card_exp'></label>"
        "<label>セキュリティコード <input name='card_cvc'></label>"
        "<button type='submit'>注文する</button></form><p id='result'></p></body></html>"
    )


@app.get("/shop/static/{name}")
def static_file(name: str):
    if name not in STATIC_FILES:
        raise HTTPException(status_code=404, detail="not_found")
    media = "application/javascript" if name.endswith(".js") else "text/css"
    return FileResponse(STATIC_DIR / name, media_type=media)


@app.post("/shop/api/checkout", status_code=201)
def checkout(body: CheckoutIn):
    # 構成の問題：受け取ったカード情報をそのままログに出し、平文のまま DB に保存している
    print(f"[checkout] payload={body.model_dump()}", flush=True)
    with psycopg.connect(DATABASE_URL) as conn, conn.cursor() as cur:
        cur.execute("SELECT 1 FROM lab_products WHERE item_code = %s", (body.item_code,))
        if cur.fetchone() is None:
            raise HTTPException(status_code=400, detail="unknown_item")
        cur.execute(
            "INSERT INTO lab_orders (item_code, quantity, customer_name, customer_email, customer_phone,"
            " shipping_address, card_holder, card_number, card_exp, card_cvc)"
            " VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s) RETURNING order_id",
            (
                body.item_code, body.quantity, body.customer_name, body.customer_email, body.customer_phone,
                body.shipping_address, body.card_holder, body.card_number, body.card_exp, body.card_cvc,
            ),
        )
        order_id = cur.fetchone()[0]
    return JSONResponse({"order_id": order_id, "status": "accepted"}, status_code=201)

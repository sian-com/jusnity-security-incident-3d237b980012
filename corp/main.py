"""コーポレートサイト（お知らせと画像アップロード）の教材用最小実装（脆弱な main 版）。"""
import html
import os
from pathlib import Path

import psycopg
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse

DATABASE_URL = os.environ["DATABASE_URL"]
MEDIA_DIR = Path(os.environ.get("MEDIA_DIR", "/srv/www/corp/media"))
MEDIA_DIR.mkdir(parents=True, exist_ok=True)

app = FastAPI(title="Demo Corporate Site", docs_url=None, redoc_url=None, openapi_url=None)


@app.get("/corp/ready")
def ready():
    return {"status": "ok", "service": "jusnity-lab-d178-corp", "variant": "vulnerable-main"}


@app.get("/corp/", response_class=HTMLResponse)
def index():
    with psycopg.connect(DATABASE_URL) as conn, conn.cursor() as cur:
        cur.execute("SELECT published, title FROM lab_news ORDER BY published DESC")
        rows = cur.fetchall()
    items = "".join(f"<li>{html.escape(str(d))} {html.escape(t)}</li>" for d, t in rows)
    return (
        "<!doctype html><html lang='ja'><head><meta charset='utf-8'><title>会社案内（デモ）</title></head>"
        f"<body><h1>会社案内（デモ）</h1><h2>お知らせ</h2><ul>{items}</ul>"
        "<p><a href='/shop/'>オンラインショップ（デモ）へ</a></p></body></html>"
    )


@app.put("/corp/admin/media")
async def upload_media(name: str, request: Request):
    # 脆弱性（入口）：
    # - 管理者の確認をしていない（X-Admin-Token を見ていない）
    # - name をそのまま連結しているため「../」で公開ディレクトリの外（EC サイトの静的ファイル）へ書き込める
    # - 画像以外の拡張子（.js など）も受け付ける
    data = await request.body()
    dest = os.path.join(str(MEDIA_DIR), name)
    os.makedirs(os.path.dirname(dest), exist_ok=True)
    with open(dest, "wb") as f:
        f.write(data)
    return JSONResponse({"stored": name, "bytes": len(data)}, status_code=201)


@app.get("/corp/media/{name}")
def get_media(name: str):
    path = MEDIA_DIR / name
    if not path.is_file():
        raise HTTPException(status_code=404, detail="not_found")
    return FileResponse(path)

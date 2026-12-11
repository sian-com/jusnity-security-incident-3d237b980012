"""コーポレートサイト（お知らせと画像アップロード）の教材用最小実装（多層修正済みの solution 版）。"""
import hmac
import html
import json
import os
import re
from pathlib import Path
from typing import Optional

from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse

MEDIA_DIR = Path(os.environ.get("MEDIA_DIR", "/srv/corp_media")).resolve()
ADMIN_TOKEN = os.environ.get("CORP_ADMIN_TOKEN", "")
NEWS = json.loads((Path(__file__).parent / "news.json").read_text(encoding="utf-8"))

# 層1：受け付けるのは画像・PDF の単純なファイル名だけ（ディレクトリ区切り・「..」・先頭のドットは不可）
NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}\.(png|jpg|jpeg|gif|pdf)$")
MEDIA_TYPES = {"png": "image/png", "jpg": "image/jpeg", "jpeg": "image/jpeg", "gif": "image/gif", "pdf": "application/pdf"}
MAX_BYTES = 1024 * 1024

app = FastAPI(title="Demo Corporate Site", docs_url=None, redoc_url=None, openapi_url=None)


def require_admin(token: Optional[str]) -> None:
    """層1：管理者トークンを定数時間比較で確かめる。"""
    if not ADMIN_TOKEN or not token or not hmac.compare_digest(token.encode(), ADMIN_TOKEN.encode()):
        raise HTTPException(status_code=401, detail="admin_auth_required")


def safe_media_path(name: str) -> Path:
    """層1：ファイル名を許可リストで確かめ、解決後のパスがメディア領域の中にあることを確かめる。"""
    if not NAME_RE.fullmatch(name or ""):
        raise HTTPException(status_code=400, detail="invalid_filename")
    path = (MEDIA_DIR / name).resolve()
    if path.parent != MEDIA_DIR:
        raise HTTPException(status_code=400, detail="invalid_filename")
    return path


@app.get("/corp/ready")
def ready():
    return {"status": "ok", "service": "jusnity-lab-d178-corp", "variant": "hardened-solution"}


@app.get("/corp/", response_class=HTMLResponse)
def index():
    items = "".join(f"<li>{html.escape(n['published'])} {html.escape(n['title'])}</li>" for n in NEWS)
    return (
        "<!doctype html><html lang='ja'><head><meta charset='utf-8'><title>会社案内（デモ）</title></head>"
        f"<body><h1>会社案内（デモ）</h1><h2>お知らせ</h2><ul>{items}</ul>"
        "<p><a href='/shop/'>オンラインショップ（デモ）へ</a></p></body></html>"
    )


@app.put("/corp/admin/media")
async def upload_media(name: str, request: Request, x_admin_token: Optional[str] = Header(default=None)):
    require_admin(x_admin_token)
    dest = safe_media_path(name)
    data = await request.body()
    if len(data) > MAX_BYTES:
        raise HTTPException(status_code=413, detail="too_large")
    tmp = dest.with_name(f".{dest.name}.tmp")
    tmp.write_bytes(data)
    os.replace(tmp, dest)
    return JSONResponse({"stored": dest.name, "bytes": len(data)}, status_code=201)


@app.get("/corp/media/{name}")
def get_media(name: str):
    path = safe_media_path(name)
    if not path.is_file():
        raise HTTPException(status_code=404, detail="not_found")
    ext = path.suffix.lstrip(".").lower()
    return FileResponse(path, media_type=MEDIA_TYPES[ext], headers={"X-Content-Type-Options": "nosniff"})

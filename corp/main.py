"""コーポレートサイト（お知らせと画像アップロード）の教材用最小実装（多層修正済みの solution 版）。"""
import hmac
import html
import json
import os
import re
import tempfile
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


def has_valid_magic(ext: str, data: bytes) -> bool:
    """層1：拡張子に応じたファイル内容のマジックバイト（簡易構造）を確かめる。"""
    if not data:
        return False
    if ext == "png":
        return len(data) >= 24 and data.startswith(b"\x89PNG\r\n\x1a\n") and data[12:16] == b"IHDR" and b"IEND" in data
    if ext in ("jpg", "jpeg"):
        return len(data) >= 4 and data.startswith(b"\xff\xd8\xff")
    if ext == "gif":
        return len(data) >= 6 and data.startswith((b"GIF87a", b"GIF89a"))
    if ext == "pdf":
        return len(data) >= 5 and data.startswith(b"%PDF-")
    return False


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
    ext = dest.suffix.lstrip(".").lower()
    if not has_valid_magic(ext, data):
        raise HTTPException(status_code=400, detail="invalid_content")
    tmp_path: Optional[Path] = None
    try:
        with tempfile.NamedTemporaryFile(dir=MEDIA_DIR, prefix=f".{dest.name}.", suffix=".tmp", delete=False) as tf:
            tmp_path = Path(tf.name)
            tf.write(data)
        os.chmod(tmp_path, 0o644)
        os.replace(tmp_path, dest)
        tmp_path = None
    finally:
        if tmp_path is not None:
            tmp_path.unlink(missing_ok=True)
    return JSONResponse({"stored": dest.name, "bytes": len(data)}, status_code=201)


@app.get("/corp/media/{name}")
def get_media(name: str):
    path = safe_media_path(name)
    if not path.is_file():
        raise HTTPException(status_code=404, detail="not_found")
    ext = path.suffix.lstrip(".").lower()
    headers = {"X-Content-Type-Options": "nosniff"}
    if ext == "pdf":
        headers["Content-Disposition"] = f'attachment; filename="{path.name}"'
        headers["Content-Security-Policy"] = "sandbox"
    return FileResponse(path, media_type=MEDIA_TYPES[ext], headers=headers)

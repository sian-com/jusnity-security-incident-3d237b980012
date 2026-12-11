"""イメージのビルド時に、公開ファイルの固定ハッシュ一覧（integrity_manifest.json）を作る。

実行時のファイルから作り直すと、改ざん後のファイルを正しいものとして取り込んでしまうため、
基準はビルド時に一度だけ固定する。
"""
import base64
import hashlib
import json
from pathlib import Path

STATIC_DIR = Path("/app/static")
OUT = Path("/app/integrity_manifest.json")

files = {}
for path in sorted(STATIC_DIR.rglob("*")):
    if not path.is_file():
        continue
    rel = path.relative_to(STATIC_DIR).as_posix()
    data = path.read_bytes()
    files[rel] = {
        "sha256": hashlib.sha256(data).hexdigest(),
        "sri": "sha384-" + base64.b64encode(hashlib.sha384(data).digest()).decode("ascii"),
    }

OUT.write_text(json.dumps({"files": files}, ensure_ascii=False, indent=2), encoding="utf-8")
print(f"integrity manifest: {sorted(files)}")

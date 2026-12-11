FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

RUN groupadd -r appuser && useradd -r -g appuser -s /sbin/nologin appuser

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY main.py build_manifest.py ./
# 公開ファイルはイメージに焼き込み、root 所有のままにする（実行ユーザー appuser は書き換えられない）
COPY static/ ./static/
# 層3：基準のハッシュはビルド時に固定する
RUN python3 build_manifest.py && chmod -R go-w /app

USER appuser
EXPOSE 8000
CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000"]

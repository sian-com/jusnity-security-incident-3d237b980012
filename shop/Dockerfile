FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY main.py .
# 起動時に共有ボリューム（/srv/www/shop/static）へ写す元ファイル
COPY static/ ./static_src/

# 構成の問題：root のまま動かしている（アプリ自身が公開ファイルを書き換えられる）
EXPOSE 8000
CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000"]

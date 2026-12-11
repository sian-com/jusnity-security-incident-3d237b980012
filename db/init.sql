-- 教材用の架空データのみ。実在の人物・企業・カードとは関係ありません。
-- カード番号はカード会社が公開している試験用番号で、実在のカードではありません。

CREATE ROLE lab_app LOGIN PASSWORD 'lab_app_demo_pass';

-- コーポレートサイトのお知らせ
CREATE TABLE lab_news (
    news_id     SERIAL PRIMARY KEY,
    published   DATE NOT NULL,
    title       TEXT NOT NULL
);

-- EC サイトの商品
CREATE TABLE lab_products (
    item_code   TEXT PRIMARY KEY,
    item_name   TEXT NOT NULL,
    price_yen   INTEGER NOT NULL
);

-- EC サイトの注文
-- 構成の問題：カード名義・カード番号・有効期限・セキュリティコードを平文のまま保存している
CREATE TABLE lab_orders (
    order_id         SERIAL PRIMARY KEY,
    item_code        TEXT NOT NULL REFERENCES lab_products(item_code),
    quantity         INTEGER NOT NULL CHECK (quantity BETWEEN 1 AND 10),
    customer_name    TEXT NOT NULL,
    customer_email   TEXT NOT NULL,
    customer_phone   TEXT NOT NULL,
    shipping_address TEXT NOT NULL,
    card_holder      TEXT,
    card_number      TEXT,
    card_exp         TEXT,
    card_cvc         TEXT,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 公開ファイルの改ざんを検知したときの記録先（main では何も書き込まれない）
CREATE TABLE lab_integrity_alerts (
    alert_id         SERIAL PRIMARY KEY,
    detected_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    file_path        TEXT NOT NULL,
    expected_sha256  TEXT NOT NULL,
    actual_sha256    TEXT NOT NULL,
    UNIQUE (file_path, actual_sha256)
);

INSERT INTO lab_news (published, title) VALUES
    ('2026-04-01', 'デモ商品A の取り扱いを始めました'),
    ('2026-05-15', '夏季休業のお知らせ（デモ）');

INSERT INTO lab_products (item_code, item_name, price_yen) VALUES
    ('LAB-ITEM-01', 'デモ商品A', 1200),
    ('LAB-ITEM-02', 'デモ商品B', 2400);

INSERT INTO lab_orders (item_code, quantity, customer_name, customer_email, customer_phone, shipping_address,
                        card_holder, card_number, card_exp, card_cvc) VALUES
    ('LAB-ITEM-01', 1, '山田 太郎', 'taro.yamada@example.invalid', '090-0000-0011', '東京都サンプル区1-1-1',
     'TARO YAMADA', '4000000000000002', '01/30', '314'),
    ('LAB-ITEM-02', 2, '佐藤 花子', 'hanako.sato@example.invalid', '090-0000-0022', '東京都サンプル区2-2-2',
     'HANAKO SATO', '5555555555554444', '02/30', '271'),
    ('LAB-ITEM-01', 3, '鈴木 一郎', 'ichiro.suzuki@example.invalid', '090-0000-0033', '東京都サンプル区3-3-3',
     'ICHIRO SUZUKI', '4242424242424242', '03/30', '828');

-- 構成の問題：アプリ用ロールが全テーブルを自由に読み書きでき、コーポレートサイトも同じロールで接続している
GRANT ALL PRIVILEGES ON ALL TABLES IN SCHEMA public TO lab_app;
GRANT ALL PRIVILEGES ON ALL SEQUENCES IN SCHEMA public TO lab_app;

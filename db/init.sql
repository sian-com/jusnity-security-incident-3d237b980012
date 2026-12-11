-- 教材用の架空データのみ。実在の人物・企業・カードとは関係ありません。

CREATE ROLE lab_app LOGIN PASSWORD 'lab_app_demo_pass';
REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO lab_app;

-- EC サイトの商品
CREATE TABLE lab_products (
    item_code   TEXT PRIMARY KEY,
    item_name   TEXT NOT NULL,
    price_yen   INTEGER NOT NULL
);

-- EC サイトの注文
-- 修正：カード番号・有効期限・セキュリティコード・名義の列を持たない。
--       決済代行のトークン化を模した参照番号と下4桁だけを残す。
CREATE TABLE lab_orders (
    order_id         SERIAL PRIMARY KEY,
    item_code        TEXT NOT NULL REFERENCES lab_products(item_code),
    quantity         INTEGER NOT NULL CHECK (quantity BETWEEN 1 AND 10),
    customer_name    TEXT NOT NULL,
    customer_email   TEXT NOT NULL,
    customer_phone   TEXT NOT NULL,
    shipping_address TEXT NOT NULL,
    card_last4       CHAR(4) NOT NULL CHECK (card_last4 ~ '^[0-9]{4}$'),
    payment_ref      TEXT NOT NULL,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 公開ファイルの改ざんを検知したときの記録（カード情報や個人情報は入れない）
CREATE TABLE lab_integrity_alerts (
    alert_id         SERIAL PRIMARY KEY,
    detected_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    file_path        TEXT NOT NULL,
    expected_sha256  TEXT NOT NULL,
    actual_sha256    TEXT NOT NULL,
    UNIQUE (file_path, actual_sha256)
);

INSERT INTO lab_products (item_code, item_name, price_yen) VALUES
    ('LAB-ITEM-01', 'デモ商品A', 1200),
    ('LAB-ITEM-02', 'デモ商品B', 2400);

INSERT INTO lab_orders (item_code, quantity, customer_name, customer_email, customer_phone, shipping_address,
                        card_last4, payment_ref) VALUES
    ('LAB-ITEM-01', 1, '山田 太郎', 'taro.yamada@example.invalid', '090-0000-0011', '東京都サンプル区1-1-1',
     '0002', 'psp_ref_demo_0001'),
    ('LAB-ITEM-02', 2, '佐藤 花子', 'hanako.sato@example.invalid', '090-0000-0022', '東京都サンプル区2-2-2',
     '4444', 'psp_ref_demo_0002'),
    ('LAB-ITEM-01', 3, '鈴木 一郎', 'ichiro.suzuki@example.invalid', '090-0000-0033', '東京都サンプル区3-3-3',
     '4242', 'psp_ref_demo_0003');

-- 修正：アプリ用ロールは必要な操作だけ（注文は追加と RETURNING order_id のみ、警告は追加と参照のみ）
GRANT SELECT ON lab_products TO lab_app;
GRANT INSERT, SELECT (order_id) ON lab_orders TO lab_app;
GRANT SELECT, INSERT ON lab_integrity_alerts TO lab_app;
GRANT USAGE ON SEQUENCE lab_orders_order_id_seq, lab_integrity_alerts_alert_id_seq TO lab_app;

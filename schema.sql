CREATE TABLE IF NOT EXISTS app_users(
 id BIGSERIAL PRIMARY KEY, username TEXT UNIQUE NOT NULL, password_hash TEXT NOT NULL,
 role TEXT NOT NULL DEFAULT 'admin', active BOOLEAN NOT NULL DEFAULT TRUE, created_at TIMESTAMPTZ DEFAULT NOW()
);
CREATE TABLE IF NOT EXISTS blocks(id BIGSERIAL PRIMARY KEY,name TEXT UNIQUE NOT NULL);
CREATE TABLE IF NOT EXISTS apartments(
 id BIGSERIAL PRIMARY KEY,block_id BIGINT NOT NULL REFERENCES blocks(id),flat_no INT NOT NULL,
 owner_name TEXT,tenant_name TEXT,phone TEXT,monthly_dues NUMERIC(12,2) NOT NULL DEFAULT 0,
 active BOOLEAN NOT NULL DEFAULT TRUE,deleted_at TIMESTAMPTZ,created_at TIMESTAMPTZ DEFAULT NOW(),UNIQUE(block_id,flat_no)
);
ALTER TABLE apartments ADD COLUMN IF NOT EXISTS floor_label TEXT;
CREATE TABLE IF NOT EXISTS planned_cash_items(
 id BIGSERIAL PRIMARY KEY,
 period DATE NOT NULL,
 kind TEXT NOT NULL DEFAULT 'expense' CHECK(kind IN('income','expense')),
 category TEXT NOT NULL,
 title TEXT NOT NULL,
 description TEXT,
 amount NUMERIC(12,2) NOT NULL CHECK(amount>=0),
 payment_method TEXT,
 source TEXT,
 import_key TEXT UNIQUE,
 created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE TABLE IF NOT EXISTS transactions(
 id BIGSERIAL PRIMARY KEY,apartment_id BIGINT REFERENCES apartments(id),
 kind TEXT NOT NULL CHECK(kind IN('income','expense')),category TEXT NOT NULL,description TEXT,
 amount NUMERIC(12,2) NOT NULL CHECK(amount>=0),transaction_date DATE NOT NULL DEFAULT CURRENT_DATE,
 created_by BIGINT REFERENCES app_users(id),created_at TIMESTAMPTZ DEFAULT NOW()
);
CREATE TABLE IF NOT EXISTS activity_logs(
 id BIGSERIAL PRIMARY KEY,user_id BIGINT REFERENCES app_users(id),action TEXT NOT NULL,
 entity_type TEXT,entity_id BIGINT,details JSONB DEFAULT '{}'::jsonb,created_at TIMESTAMPTZ DEFAULT NOW()
);
CREATE TABLE IF NOT EXISTS employees(
 id BIGSERIAL PRIMARY KEY,full_name TEXT NOT NULL,job_title TEXT,phone TEXT,
 monthly_salary NUMERIC(12,2) NOT NULL DEFAULT 0,start_date DATE,active BOOLEAN NOT NULL DEFAULT TRUE,
 notes TEXT,created_at TIMESTAMPTZ DEFAULT NOW()
);
CREATE TABLE IF NOT EXISTS dues_charges(
 id BIGSERIAL PRIMARY KEY,apartment_id BIGINT NOT NULL REFERENCES apartments(id),
 period DATE NOT NULL,amount NUMERIC(12,2) NOT NULL CHECK(amount>=0),description TEXT,
 created_at TIMESTAMPTZ DEFAULT NOW(),UNIQUE(apartment_id,period)
);
CREATE TABLE IF NOT EXISTS dues_payments(
 id BIGSERIAL PRIMARY KEY,charge_id BIGINT NOT NULL REFERENCES dues_charges(id),
 apartment_id BIGINT NOT NULL REFERENCES apartments(id),amount NUMERIC(12,2) NOT NULL CHECK(amount>0),
 payment_date DATE NOT NULL DEFAULT CURRENT_DATE,method TEXT DEFAULT 'Nakit',notes TEXT,
 transaction_id BIGINT REFERENCES transactions(id),created_by BIGINT REFERENCES app_users(id),created_at TIMESTAMPTZ DEFAULT NOW()
);
CREATE TABLE IF NOT EXISTS fixed_assets(
 id BIGSERIAL PRIMARY KEY,name TEXT NOT NULL,category TEXT,quantity NUMERIC(12,2) NOT NULL DEFAULT 1,
 unit TEXT DEFAULT 'Adet',unit_cost NUMERIC(12,2) NOT NULL DEFAULT 0,purchase_date DATE,
 location TEXT,asset_condition TEXT DEFAULT 'İyi',status TEXT DEFAULT 'Aktif',notes TEXT,
 created_at TIMESTAMPTZ DEFAULT NOW()
);
CREATE TABLE IF NOT EXISTS common_expenses(
 id BIGSERIAL PRIMARY KEY,title TEXT NOT NULL,category TEXT NOT NULL,amount NUMERIC(12,2) NOT NULL CHECK(amount>=0),
 expense_date DATE NOT NULL DEFAULT CURRENT_DATE,vendor TEXT,description TEXT,
 transaction_id BIGINT REFERENCES transactions(id),created_by BIGINT REFERENCES app_users(id),created_at TIMESTAMPTZ DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_transactions_date ON transactions(transaction_date DESC);
CREATE INDEX IF NOT EXISTS idx_dues_period ON dues_charges(period);
CREATE INDEX IF NOT EXISTS idx_dues_apartment ON dues_charges(apartment_id);
CREATE INDEX IF NOT EXISTS idx_logs_created ON activity_logs(created_at DESC);
INSERT INTO blocks(name) VALUES('A'),('B'),('C'),('D') ON CONFLICT DO NOTHING;
INSERT INTO apartments(block_id,flat_no)
 SELECT b.id,n FROM blocks b CROSS JOIN LATERAL generate_series(1,CASE b.name WHEN 'A' THEN 16 WHEN 'B' THEN 12 WHEN 'C' THEN 12 ELSE 16 END)n
 ON CONFLICT DO NOTHING;

CREATE TABLE IF NOT EXISTS dues_distributions(
 id BIGSERIAL PRIMARY KEY,
 period DATE NOT NULL,
 total_expense NUMERIC(14,2) NOT NULL CHECK(total_expense>=0),
 apartment_count INTEGER NOT NULL CHECK(apartment_count>=0),
 created_by BIGINT REFERENCES app_users(id),
 created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_dues_distributions_period ON dues_distributions(period,created_at DESC);
CREATE TABLE IF NOT EXISTS dues_distribution_items(
 id BIGSERIAL PRIMARY KEY,
 distribution_id BIGINT NOT NULL REFERENCES dues_distributions(id) ON DELETE CASCADE,
 apartment_id BIGINT NOT NULL REFERENCES apartments(id),
 charge_id BIGINT REFERENCES dues_charges(id),
 share_amount NUMERIC(14,2) NOT NULL CHECK(share_amount>=0),
 created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
 UNIQUE(distribution_id,apartment_id)
);


CREATE TABLE IF NOT EXISTS site_notices(
 id BIGSERIAL PRIMARY KEY,
 notice_type TEXT NOT NULL CHECK(notice_type IN('Duyuru','Arıza','Uyarı')),
 priority TEXT NOT NULL DEFAULT 'Normal' CHECK(priority IN('Normal','Önemli','Acil')),
 title TEXT NOT NULL,
 body TEXT NOT NULL,
 is_active BOOLEAN NOT NULL DEFAULT TRUE,
 created_by BIGINT REFERENCES app_users(id),
 created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
 closed_at TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_site_notices_active_created
 ON site_notices(is_active,created_at DESC);

ALTER TABLE site_notices ADD COLUMN IF NOT EXISTS image_data BYTEA;
ALTER TABLE site_notices ADD COLUMN IF NOT EXISTS image_mime TEXT;
ALTER TABLE site_notices ADD COLUMN IF NOT EXISTS image_name TEXT;

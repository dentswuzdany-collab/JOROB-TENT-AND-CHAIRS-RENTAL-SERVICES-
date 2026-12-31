const { Pool } = require("pg");

if (!process.env.DATABASE_URL) {
  throw new Error("DATABASE_URL is missing. Add your Neon PostgreSQL connection string.");
}

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.NODE_ENV === "production"
    ? { rejectUnauthorized: false }
    : undefined,
  max: 10,
  idleTimeoutMillis: 30000,
  connectionTimeoutMillis: 10000
});

pool.on("error", err =>
  console.error("Unexpected PostgreSQL pool error:", err)
);

async function initDatabase() {
  const sql = `
  CREATE TABLE IF NOT EXISTS users (
    id BIGSERIAL PRIMARY KEY,
    full_name TEXT NOT NULL,
    email TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'staff' CHECK (role IN ('admin','staff')),
    active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
  );

  CREATE TABLE IF NOT EXISTS customers (
    id BIGSERIAL PRIMARY KEY,
    full_name TEXT NOT NULL,
    phone TEXT NOT NULL,
    email TEXT,
    address TEXT,
    notes TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
  );

  CREATE TABLE IF NOT EXISTS inventory (
    id BIGSERIAL PRIMARY KEY,
    item_name TEXT NOT NULL,
    item_type TEXT NOT NULL CHECK (item_type IN ('Tent','Chair','Other')),
    description TEXT,
    total_quantity INTEGER NOT NULL CHECK (total_quantity >= 0),
    daily_rate NUMERIC(14,2) NOT NULL CHECK (daily_rate >= 0),
    condition_note TEXT DEFAULT 'Good',
    active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
  );

  CREATE TABLE IF NOT EXISTS bookings (
    id BIGSERIAL PRIMARY KEY,
    booking_code TEXT NOT NULL UNIQUE,
    customer_id BIGINT NOT NULL REFERENCES customers(id),
    start_date DATE NOT NULL,
    due_date DATE NOT NULL,
    rental_days INTEGER NOT NULL CHECK (rental_days >= 1),
    status TEXT NOT NULL DEFAULT 'confirmed'
      CHECK (status IN ('confirmed','issued','completed','cancelled')),
    notes TEXT,
    created_by BIGINT REFERENCES users(id),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CHECK (due_date >= start_date)
  );

  CREATE TABLE IF NOT EXISTS booking_items (
    id BIGSERIAL PRIMARY KEY,
    booking_id BIGINT NOT NULL REFERENCES bookings(id) ON DELETE CASCADE,
    inventory_id BIGINT NOT NULL REFERENCES inventory(id),
    quantity INTEGER NOT NULL CHECK (quantity > 0),
    returned_quantity INTEGER NOT NULL DEFAULT 0
      CHECK (returned_quantity >= 0),
    daily_rate NUMERIC(14,2) NOT NULL CHECK (daily_rate >= 0),
    line_total NUMERIC(14,2) NOT NULL CHECK (line_total >= 0),
    UNIQUE (booking_id, inventory_id),
    CHECK (returned_quantity <= quantity)
  );

  CREATE TABLE IF NOT EXISTS payments (
    id BIGSERIAL PRIMARY KEY,
    booking_id BIGINT NOT NULL REFERENCES bookings(id),
    amount NUMERIC(14,2) NOT NULL CHECK (amount > 0),
    method TEXT NOT NULL
      CHECK (method IN ('Cash','Mobile Money','Bank Transfer','Other')),
    reference TEXT,
    received_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    received_by BIGINT REFERENCES users(id),
    notes TEXT
  );

  CREATE TABLE IF NOT EXISTS return_records (
    id BIGSERIAL PRIMARY KEY,
    booking_id BIGINT NOT NULL REFERENCES bookings(id),
    inventory_id BIGINT NOT NULL REFERENCES inventory(id),
    quantity_returned INTEGER NOT NULL CHECK (quantity_returned > 0),
    damaged_quantity INTEGER NOT NULL DEFAULT 0 CHECK (damaged_quantity >= 0),
    missing_quantity INTEGER NOT NULL DEFAULT 0 CHECK (missing_quantity >= 0),
    late_fee NUMERIC(14,2) NOT NULL DEFAULT 0 CHECK (late_fee >= 0),
    damage_fee NUMERIC(14,2) NOT NULL DEFAULT 0 CHECK (damage_fee >= 0),
    notes TEXT,
    returned_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    recorded_by BIGINT REFERENCES users(id)
  );

  CREATE TABLE IF NOT EXISTS expenses (
    id BIGSERIAL PRIMARY KEY,
    expense_date DATE NOT NULL DEFAULT CURRENT_DATE,
    category TEXT NOT NULL,
    description TEXT NOT NULL,
    amount NUMERIC(14,2) NOT NULL CHECK (amount > 0),
    payment_method TEXT DEFAULT 'Cash',
    recorded_by BIGINT REFERENCES users(id),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
  );

  CREATE INDEX IF NOT EXISTS idx_bookings_dates
    ON bookings(start_date, due_date);

  CREATE INDEX IF NOT EXISTS idx_booking_items_inventory
    ON booking_items(inventory_id);

  CREATE INDEX IF NOT EXISTS idx_payments_booking
    ON payments(booking_id);
  `;

  await pool.query(sql);
}

module.exports = { pool, initDatabase };
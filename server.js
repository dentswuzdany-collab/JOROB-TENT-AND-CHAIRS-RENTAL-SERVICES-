
require("dotenv").config();

const express = require("express");
const session = require("express-session");
const PgSession = require("connect-pg-simple")(session);
const { Pool } = require("pg");
const bcrypt = require("bcryptjs");
const helmet = require("helmet");
const path = require("path");
const multer = require("multer");
const cloudinary = require("cloudinary").v2;

const app = express();
const uploadHomeImage = multer({ storage: multer.memoryStorage(), limits: { fileSize: 8 * 1024 * 1024 }, fileFilter: (req, file, cb) => cb(null, ["image/jpeg", "image/png", "image/webp"].includes(file.mimetype)) });
cloudinary.config({ cloud_name: process.env.CLOUDINARY_CLOUD_NAME, api_key: process.env.CLOUDINARY_API_KEY, api_secret: process.env.CLOUDINARY_API_SECRET });
const PORT = process.env.PORT || 3000;

if (!process.env.DATABASE_URL) {
  throw new Error("DATABASE_URL is missing. Add it to your environment variables.");
}

if (!process.env.SESSION_SECRET) {
  throw new Error("SESSION_SECRET is missing. Add it to your environment variables.");
}

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.NODE_ENV === "production"
    ? { rejectUnauthorized: false }
    : false,
  connectionTimeoutMillis: 15000
});

app.set("view engine", "ejs");
app.set("views", path.join(__dirname, "views"));
app.set("trust proxy", 1);

app.use(helmet({
  contentSecurityPolicy: false
}));

app.use(express.urlencoded({
  extended: true,
  limit: "1mb"
}));

app.use(express.json({
  limit: "1mb"
}));

app.use(express.static(path.join(__dirname, "public")));

app.use(session({
  store: new PgSession({
    pool,
    tableName: "session",
    createTableIfMissing: true
  }),
  secret: process.env.SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  cookie: {
    httpOnly: true,
    secure: process.env.NODE_ENV === "production",
    sameSite: "lax",
    maxAge: 1000 * 60 * 60 * 12
  }
}));

// --------------------------------------------------
// GENERAL HELPERS
// --------------------------------------------------

function asyncRoute(handler) {
  return (req, res, next) => {
    Promise.resolve(handler(req, res, next)).catch(next);
  };
}

function validPositiveNumber(value) {
  const number = Number(value);
  return Number.isFinite(number) && number > 0;
}

function validNonNegativeNumber(value) {
  const number = Number(value);
  return Number.isFinite(number) && number >= 0;
}

function validDate(value) {
  if (!/^\d{4}-\d{2}-\d{2}$/.test(String(value || ""))) {
    return false;
  }

  const date = new Date(`${value}T00:00:00Z`);
  return !Number.isNaN(date.getTime()) &&
    date.toISOString().slice(0, 10) === value;
}

function addDays(dateString, days) {
  const date = new Date(`${dateString}T00:00:00Z`);
  date.setUTCDate(date.getUTCDate() + Number(days));
  return date.toISOString().slice(0, 10);
}

function money(value) {
  return Number(value || 0);
}

function currentUser(req) {
  return req.session.user || null;
}

function requireLogin(req, res, next) {
  if (!req.session.user) {
    return res.redirect("/login");
  }
  next();
}

function requireAdmin(req, res, next) {
  if (!req.session.user) {
    return res.redirect("/login");
  }

  if (req.session.user.role !== "admin") {
    return res.status(403).send("Access denied. Administrator access is required.");
  }

  next();
}

function requireStaff(req, res, next) {
  if (!req.session.user) {
    return res.redirect("/login");
  }

  if (req.session.user.role !== "staff") {
    return res.status(403).send("Access denied. Staff access is required.");
  }

  next();
}

function requireStaffOrAdmin(req, res, next) {
  if (!req.session.user) return res.redirect("/login");
  if (!["staff", "admin"].includes(req.session.user.role)) {
    return res.status(403).send("Access denied.");
  }
  next();
}

app.use((req, res, next) => {
  res.locals.currentUser = currentUser(req);
  res.locals.currency = "UGX";
  next();
});

// --------------------------------------------------
// DATABASE SETUP
// --------------------------------------------------

async function initializeDatabase() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS app_settings (setting_key VARCHAR(100) PRIMARY KEY, setting_value TEXT NOT NULL, updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW());

    CREATE TABLE IF NOT EXISTS users (
      id SERIAL PRIMARY KEY,
      full_name VARCHAR(150) NOT NULL,
      username VARCHAR(100) UNIQUE NOT NULL,
      phone VARCHAR(30),
      password_hash TEXT NOT NULL,
      role VARCHAR(20) NOT NULL CHECK (role IN ('admin', 'staff')),
      active BOOLEAN NOT NULL DEFAULT TRUE,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS equipment (
      id SERIAL PRIMARY KEY,
      name VARCHAR(150) NOT NULL,
      category VARCHAR(100) NOT NULL,
      total_stock INTEGER NOT NULL DEFAULT 0 CHECK (total_stock >= 0),
      daily_price NUMERIC(14,2) NOT NULL DEFAULT 0 CHECK (daily_price >= 0),
      active BOOLEAN NOT NULL DEFAULT TRUE,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS clients (
      id SERIAL PRIMARY KEY,
      full_name VARCHAR(150) NOT NULL,
      phone VARCHAR(30) NOT NULL,
      destination TEXT,
      created_by INTEGER REFERENCES users(id),
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS bookings (
      id SERIAL PRIMARY KEY,
      client_id INTEGER NOT NULL REFERENCES clients(id),
      hire_start DATE NOT NULL,
      hire_end DATE NOT NULL,
      hire_days INTEGER NOT NULL CHECK (hire_days > 0),
      total_amount NUMERIC(14,2) NOT NULL DEFAULT 0,
      status VARCHAR(30) NOT NULL DEFAULT 'reserved',
      created_by INTEGER REFERENCES users(id),
      created_by_name VARCHAR(150),
      created_by_phone VARCHAR(30),
      handover_by INTEGER REFERENCES users(id),
      handover_at TIMESTAMPTZ,
      notes TEXT,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS booking_items (
      id SERIAL PRIMARY KEY,
      booking_id INTEGER NOT NULL REFERENCES bookings(id) ON DELETE CASCADE,
      equipment_id INTEGER NOT NULL REFERENCES equipment(id),
      quantity INTEGER NOT NULL CHECK (quantity > 0),
      returned_quantity INTEGER NOT NULL DEFAULT 0 CHECK (returned_quantity >= 0),
      daily_price NUMERIC(14,2) NOT NULL,
      line_total NUMERIC(14,2) NOT NULL
    );

    CREATE TABLE IF NOT EXISTS returns (
      id SERIAL PRIMARY KEY,
      booking_id INTEGER NOT NULL REFERENCES bookings(id),
      booking_item_id INTEGER NOT NULL REFERENCES booking_items(id),
      equipment_id INTEGER NOT NULL REFERENCES equipment(id),
      quantity INTEGER NOT NULL CHECK (quantity > 0),
      received_by INTEGER REFERENCES users(id),
      notes TEXT,
      returned_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS payments (
      id SERIAL PRIMARY KEY,
      booking_id INTEGER NOT NULL REFERENCES bookings(id),
      amount NUMERIC(14,2) NOT NULL CHECK (amount > 0),
      received_by INTEGER REFERENCES users(id),
      received_by_name VARCHAR(150),
      received_by_phone VARCHAR(30),
      payment_method VARCHAR(30) NOT NULL DEFAULT 'cash',
      notes TEXT,
      paid_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS attendance (
      id SERIAL PRIMARY KEY,
      staff_id INTEGER REFERENCES users(id),
      staff_name VARCHAR(150),
      staff_phone VARCHAR(30),
      attendance_date DATE NOT NULL DEFAULT CURRENT_DATE,
      check_in TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      UNIQUE(staff_id, attendance_date)
    );

    CREATE TABLE IF NOT EXISTS expenses (
      id SERIAL PRIMARY KEY,
      description TEXT NOT NULL,
      category VARCHAR(100),
      amount NUMERIC(14,2) NOT NULL CHECK (amount > 0),
      expense_date DATE NOT NULL DEFAULT CURRENT_DATE,
      recorded_by INTEGER REFERENCES users(id),
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
  `);

  // Add missing columns safely when an older database already exists.
  await pool.query(`
    ALTER TABLE users
      ADD COLUMN IF NOT EXISTS phone VARCHAR(30),
      ADD COLUMN IF NOT EXISTS active BOOLEAN NOT NULL DEFAULT TRUE;

    ALTER TABLE equipment
      ADD COLUMN IF NOT EXISTS active BOOLEAN NOT NULL DEFAULT TRUE;

    ALTER TABLE clients
      ADD COLUMN IF NOT EXISTS destination TEXT,
      ADD COLUMN IF NOT EXISTS active BOOLEAN NOT NULL DEFAULT TRUE;

    ALTER TABLE bookings
      ADD COLUMN IF NOT EXISTS notes TEXT,
      ADD COLUMN IF NOT EXISTS handover_by INTEGER REFERENCES users(id),
      ADD COLUMN IF NOT EXISTS handover_at TIMESTAMPTZ,
      ADD COLUMN IF NOT EXISTS handover_by_name VARCHAR(150),
      ADD COLUMN IF NOT EXISTS handover_by_phone VARCHAR(30),
      ADD COLUMN IF NOT EXISTS created_by_name VARCHAR(150),
      ADD COLUMN IF NOT EXISTS created_by_phone VARCHAR(30);

    ALTER TABLE attendance
      ALTER COLUMN staff_id DROP NOT NULL,
      ADD COLUMN IF NOT EXISTS staff_name VARCHAR(150),
      ADD COLUMN IF NOT EXISTS staff_phone VARCHAR(30);

    ALTER TABLE returns
      ADD COLUMN IF NOT EXISTS notes TEXT,
      ADD COLUMN IF NOT EXISTS received_by_name VARCHAR(150),
      ADD COLUMN IF NOT EXISTS received_by_phone VARCHAR(30);

    ALTER TABLE payments
      ADD COLUMN IF NOT EXISTS received_by_name VARCHAR(150),
      ADD COLUMN IF NOT EXISTS received_by_phone VARCHAR(30),
      ADD COLUMN IF NOT EXISTS payment_method VARCHAR(30) NOT NULL DEFAULT 'cash';
  `);
}

// --------------------------------------------------
// EQUIPMENT AVAILABILITY
// --------------------------------------------------

async function getEquipmentAvailability(db = pool, includeInactive = false) {
  const result = await db.query(`
    SELECT
      e.id,
      e.name,
      e.category,
      e.total_stock,
      e.daily_price,
      e.active,
      COALESCE(SUM(
        CASE
          WHEN b.status IN ('reserved', 'hired')
          THEN bi.quantity - bi.returned_quantity
          ELSE 0
        END
      ), 0)::INTEGER AS committed,
      GREATEST(0, e.total_stock - COALESCE(SUM(
          CASE
            WHEN b.status IN ('reserved', 'hired')
            THEN bi.quantity - bi.returned_quantity
            ELSE 0
          END
        ), 0))::INTEGER AS available
    FROM equipment e
    LEFT JOIN booking_items bi ON bi.equipment_id = e.id
    LEFT JOIN bookings b ON b.id = bi.booking_id
    ${includeInactive ? "" : "WHERE e.active = TRUE"}
    GROUP BY e.id
    ORDER BY e.category, e.name
  `);

  return result.rows;
}

async function getBookingTotals(bookingId, db = pool) {
  const result = await db.query(`
    SELECT
      b.id,
      b.total_amount,
      COALESCE((
        SELECT SUM(p.amount)
        FROM payments p
        WHERE p.booking_id = b.id
      ), 0) AS paid_amount,
      COALESCE((
        SELECT SUM(bi.quantity - bi.returned_quantity)
        FROM booking_items bi
        WHERE bi.booking_id = b.id
      ), 0) AS outstanding_equipment
    FROM bookings b
    WHERE b.id = $1
  `, [bookingId]);

  if (!result.rows.length) return null;

  const row = result.rows[0];
  const total = money(row.total_amount);
  const paid = money(row.paid_amount);

  return {
    total,
    paid,
    balance: Math.max(0, total - paid),
    outstandingEquipment: Number(row.outstanding_equipment)
  };
}

// --------------------------------------------------
// HOME AND AUTHENTICATION
// --------------------------------------------------

app.get("/", asyncRoute(async (req, res) => {
  const setting = await pool.query("SELECT setting_value FROM app_settings WHERE setting_key = $1", ["home_image_url"]);
  res.render("home", { heroImage: setting.rows[0]?.setting_value || "/images/jorob-event-hero.svg" });
}));

// The Staff Desk is a public operational workspace. Administrator controls remain protected.
app.get("/staff-login", (req, res) => res.redirect("/staff"));

app.get("/setup", asyncRoute(async (req, res) => {
  const result = await pool.query("SELECT COUNT(*) FROM users WHERE role = 'admin'");

  if (Number(result.rows[0].count) > 0) {
    return res.redirect("/login");
  }

  res.render("setup", { error: null });
}));

app.post("/setup", asyncRoute(async (req, res) => {
  const count = await pool.query("SELECT COUNT(*) FROM users WHERE role = 'admin'");

  if (Number(count.rows[0].count) > 0) {
    return res.redirect("/login");
  }

  const fullName = String(req.body.full_name || "").trim();
  const username = String(req.body.username || "").trim().toLowerCase();
  const password = String(req.body.password || "");
  const confirmPassword = String(req.body.confirm_password || "");

  if (!fullName || !username || password.length < 8) {
    return res.render("setup", {
      error: "Enter your name, username and a password of at least 8 characters."
    });
  }

  if (password !== confirmPassword) {
    return res.render("setup", {
      error: "The passwords do not match."
    });
  }

  const hash = await bcrypt.hash(password, 12);

  try {
    await pool.query(`
      INSERT INTO users (full_name, username, password_hash, role)
      VALUES ($1, $2, $3, 'admin')
    `, [fullName, username, hash]);
  } catch (error) {
    if (error.code === "23505") {
      return res.render("setup", { error: "That username is already in use." });
    }
    throw error;
  }

  res.redirect("/login");
}));

app.get("/login", (req, res) => {
  if (req.session.user) {
    return res.redirect(req.session.user.role === "admin" ? "/admin" : "/staff");
  }

  res.render("login", { error: null });
});

app.post("/login", asyncRoute(async (req, res) => {
  const username = String(req.body.username || "").trim().toLowerCase();
  const password = String(req.body.password || "");

  const result = await pool.query(
    "SELECT * FROM users WHERE LOWER(username) = $1 AND active = TRUE",
    [username]
  );

  const user = result.rows[0];

  if (!user || !(await bcrypt.compare(password, user.password_hash))) {
    return res.status(401).render("login", {
      error: "Incorrect username or password, or the account is inactive."
    });
  }

  req.session.regenerate((error) => {
    if (error) return res.status(500).send("Could not create your login session.");

    req.session.user = {
      id: user.id,
      full_name: user.full_name,
      username: user.username,
      role: user.role
    };

    req.session.save((saveError) => {
      if (saveError) return res.status(500).send("Could not save your login session.");

      res.redirect(user.role === "admin" ? "/admin" : "/staff");
    });
  });
}));

app.post("/logout", requireLogin, (req, res) => {
  req.session.destroy(() => {
    res.clearCookie("connect.sid");
    res.redirect("/login");
  });
});

// --------------------------------------------------
// ADMIN DASHBOARD
// --------------------------------------------------

app.get("/admin", requireAdmin, asyncRoute(async (req, res) => {
  const [staff, clients, bookings, equipment, stock, hired, returned, attendance, payments, expenses, pending, tents, chairs] = await Promise.all([
    pool.query("SELECT COUNT(*) FROM users WHERE role = 'staff'"),
    pool.query("SELECT COUNT(*) FROM clients"),
    pool.query("SELECT COUNT(*) FROM bookings WHERE status IN ('reserved', 'hired')"),
    pool.query("SELECT COUNT(*) FROM equipment WHERE active = TRUE"),
    pool.query("SELECT COALESCE(SUM(total_stock), 0) AS total FROM equipment WHERE active = TRUE"),
    pool.query("SELECT COUNT(*) FROM bookings WHERE status = 'hired'"),
    pool.query("SELECT COALESCE(SUM(quantity), 0) AS total FROM returns"),
    pool.query("SELECT COUNT(*) FROM attendance WHERE attendance_date = CURRENT_DATE"),
    pool.query("SELECT COALESCE(SUM(amount), 0) AS total FROM payments"),
    pool.query("SELECT COALESCE(SUM(amount), 0) AS total FROM expenses"),
    pool.query("SELECT COUNT(*) FROM bookings WHERE status = 'reserved'"),
    pool.query("SELECT COALESCE(SUM(total_stock), 0) AS total FROM equipment WHERE active = TRUE AND LOWER(category) = 'tent'"),
    pool.query("SELECT COALESCE(SUM(total_stock), 0) AS total FROM equipment WHERE active = TRUE AND LOWER(category) = 'chair'")
  ]);

  res.render("admin-dashboard", {
    user: req.session.user,
    stats: {
      staff: Number(staff.rows[0].count),
      clients: Number(clients.rows[0].count),
      equipmentTypes: Number(equipment.rows[0].count),
      stock: Number(stock.rows[0].total),
      pending: Number(pending.rows[0].count),
      tents: Number(tents.rows[0].total),
      chairs: Number(chairs.rows[0].total),
      booked: Number(bookings.rows[0].count),
      hired: Number(hired.rows[0].count),
      returned: Number(returned.rows[0].total),
      attendance: Number(attendance.rows[0].count),
      collected: money(payments.rows[0].total),
      expenses: money(expenses.rows[0].total),
      cashDifference: money(payments.rows[0].total) - money(expenses.rows[0].total)
    }
  });
}));

// --------------------------------------------------
// --------------------------------------------------
// ADMIN: WEBSITE SETTINGS / HOME PAGE IMAGE
// --------------------------------------------------
app.get("/admin/settings", requireAdmin, asyncRoute(async (req, res) => {
  const result = await pool.query("SELECT setting_value FROM app_settings WHERE setting_key = $1", ["home_image_url"]);
  res.render("settings", { homeImageUrl: result.rows[0]?.setting_value || "/images/jorob-event-hero.svg", error: null });
}));
app.post("/admin/settings/home-image", requireAdmin, uploadHomeImage.single("home_image"), asyncRoute(async (req, res) => {
  if (!req.file) return res.status(400).send("Choose a JPG, PNG or WebP image smaller than 8 MB.");
  if (!process.env.CLOUDINARY_CLOUD_NAME || !process.env.CLOUDINARY_API_KEY || !process.env.CLOUDINARY_API_SECRET) {
    return res.status(503).send("Image upload is not configured. Add CLOUDINARY_CLOUD_NAME, CLOUDINARY_API_KEY and CLOUDINARY_API_SECRET in Render environment variables.");
  }
  const uploaded = await new Promise((resolve, reject) => {
    const stream = cloudinary.uploader.upload_stream({ folder: "jorob/homepage", resource_type: "image", transformation: [{ width: 1800, height: 1000, crop: "limit", quality: "auto", fetch_format: "auto" }] }, (error, result) => error ? reject(error) : resolve(result));
    stream.end(req.file.buffer);
  });
  await pool.query(`INSERT INTO app_settings (setting_key, setting_value, updated_at) VALUES ('home_image_url', $1, NOW()) ON CONFLICT (setting_key) DO UPDATE SET setting_value = EXCLUDED.setting_value, updated_at = NOW()`, [uploaded.secure_url]);
  res.redirect("/admin/settings?saved=1");
}));

// ADMIN: STAFF MANAGEMENT
// --------------------------------------------------

app.get("/admin/staff", requireAdmin, asyncRoute(async (req, res) => {
  const result = await pool.query(`
    SELECT id, full_name, username, phone, active, created_at
    FROM users
    WHERE role = 'staff'
    ORDER BY full_name
  `);

  res.render("staff-list", { staff: result.rows, error: null, user: req.session.user });
}));

app.post("/admin/staff", requireAdmin, asyncRoute(async (req, res) => {
  const fullName = String(req.body.full_name || "").trim();
  const username = String(req.body.username || "").trim().toLowerCase();
  const phone = String(req.body.phone || "").trim();
  const password = String(req.body.password || "");

  if (!fullName || !username || password.length < 8) {
    const result = await pool.query(`
      SELECT id, full_name, username, phone, active, created_at
      FROM users WHERE role = 'staff' ORDER BY full_name
    `);

    return res.status(400).render("staff-list", {
      staff: result.rows,
      error: "Enter all required details. Password must be at least 8 characters.",
      user: req.session.user
    });
  }

  const hash = await bcrypt.hash(password, 12);

  try {
    await pool.query(`
      INSERT INTO users (full_name, username, phone, password_hash, role)
      VALUES ($1, $2, $3, $4, 'staff')
    `, [fullName, username, phone, hash]);
  } catch (error) {
    if (error.code === "23505") {
      const result = await pool.query(`
        SELECT id, full_name, username, phone, active, created_at
        FROM users WHERE role = 'staff' ORDER BY full_name
      `);

      return res.status(400).render("staff-list", {
        staff: result.rows,
        error: "That username is already registered.",
        user: req.session.user
      });
    }
    throw error;
  }

  res.redirect("/admin/staff");
}));

app.post("/admin/staff/:id/update", requireAdmin, asyncRoute(async (req, res) => {
  const id = Number(req.params.id);
  const fullName = String(req.body.full_name || "").trim();
  const username = String(req.body.username || "").trim().toLowerCase();
  const phone = String(req.body.phone || "").trim();
  const active = req.body.active === "on" || req.body.active === "true";

  if (!Number.isInteger(id) || !fullName || !username) {
    return res.status(400).send("Invalid staff information.");
  }

  await pool.query(`
    UPDATE users
    SET full_name = $1, username = $2, phone = $3, active = $4
    WHERE id = $5 AND role = 'staff'
  `, [fullName, username, phone, active, id]);

  res.redirect("/admin/staff");
}));

app.post("/admin/staff/:id/password", requireAdmin, asyncRoute(async (req, res) => {
  const id = Number(req.params.id);
  const password = String(req.body.password || "");

  if (!Number.isInteger(id) || password.length < 8) {
    return res.status(400).send("Password must contain at least 8 characters.");
  }

  const hash = await bcrypt.hash(password, 12);

  await pool.query(`
    UPDATE users SET password_hash = $1
    WHERE id = $2 AND role = 'staff'
  `, [hash, id]);

  res.redirect("/admin/staff");
}));

// --------------------------------------------------
// ADMIN: EQUIPMENT MANAGEMENT
// --------------------------------------------------

app.get("/admin/equipment", requireAdmin, asyncRoute(async (req, res) => {
  const equipment = await getEquipmentAvailability(pool, true);
  res.render("equipment", { equipment, error: null });
}));

app.post("/admin/equipment", requireAdmin, asyncRoute(async (req, res) => {
  const name = String(req.body.name || "").trim();
  const category = String(req.body.category || "").trim();
  const stock = Number(req.body.total_stock);
  const price = Number(req.body.daily_price);

  if (
    !name ||
    !category ||
    !Number.isInteger(stock) ||
    stock < 0 ||
    !validNonNegativeNumber(price)
  ) {
    const equipment = await getEquipmentAvailability(pool, true);
    return res.status(400).render("equipment", {
      equipment,
      error: "Enter a valid equipment name, category, stock and daily price."
    });
  }

  await pool.query(`
    INSERT INTO equipment (name, category, total_stock, daily_price)
    VALUES ($1, $2, $3, $4)
  `, [name, category, stock, price]);

  res.redirect("/admin/equipment");
}));

app.post("/admin/equipment/:id/delete", requireAdmin, asyncRoute(async (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isInteger(id)) return res.status(400).send("Invalid equipment ID.");
  const committed = await pool.query(`
    SELECT COALESCE(SUM(bi.quantity - bi.returned_quantity), 0) AS quantity
    FROM booking_items bi JOIN bookings b ON b.id = bi.booking_id
    WHERE bi.equipment_id = $1 AND b.status IN ('reserved', 'hired')
  `, [id]);
  if (Number(committed.rows[0].quantity) > 0) {
    return res.status(409).send("This equipment is currently booked or hired. Receive it back or cancel the booking before archiving it.");
  }
  const result = await pool.query("UPDATE equipment SET active = FALSE WHERE id = $1 RETURNING id", [id]);
  if (!result.rows.length) return res.status(404).send("Equipment not found.");
  res.redirect("/admin/equipment");
}));

app.post("/admin/equipment/:id/update", requireAdmin, asyncRoute(async (req, res) => {
  const id = Number(req.params.id);
  const name = String(req.body.name || "").trim();
  const category = String(req.body.category || "").trim();
  const stock = Number(req.body.total_stock);
  const price = Number(req.body.daily_price);
  const active = req.body.active === "on" || req.body.active === "true";

  if (
    !Number.isInteger(id) ||
    !name ||
    !category ||
    !Number.isInteger(stock) ||
    stock < 0 ||
    !validNonNegativeNumber(price)
  ) {
    return res.status(400).send("Invalid equipment details.");
  }

  const db = await pool.connect();

  try {
    await db.query("BEGIN");

    const current = await db.query(
      "SELECT * FROM equipment WHERE id = $1 FOR UPDATE",
      [id]
    );

    if (!current.rows.length) {
      throw new Error("Equipment was not found.");
    }

    const committed = await db.query(`
      SELECT COALESCE(SUM(bi.quantity - bi.returned_quantity), 0) AS committed
      FROM booking_items bi
      JOIN bookings b ON b.id = bi.booking_id
      WHERE bi.equipment_id = $1
        AND b.status IN ('reserved', 'hired')
    `, [id]);

    const committedQuantity = Number(committed.rows[0].committed);

    if (stock < committedQuantity) {
      throw new Error(
        `Stock cannot be reduced below ${committedQuantity}, because that quantity is already booked or hired.`
      );
    }

    if (!active && committedQuantity > 0) {
      throw new Error(
        "This equipment cannot be deactivated while it is booked or still out with clients."
      );
    }

    await db.query(`
      UPDATE equipment
      SET name = $1,
          category = $2,
          total_stock = $3,
          daily_price = $4,
          active = $5
      WHERE id = $6
    `, [name, category, stock, price, active, id]);

    await db.query("COMMIT");
    res.redirect("/admin/equipment");
  } catch (error) {
    await db.query("ROLLBACK");
    res.status(400).send(error.message);
  } finally {
    db.release();
  }
}));


// --------------------------------------------------
// STAFF DASHBOARD AND ATTENDANCE
// --------------------------------------------------

app.get("/staff", asyncRoute(async (req, res) => {
  const [equipmentResult, bookingsResult, returnRecordsResult, attendance, heroSetting] = await Promise.all([
    getEquipmentAvailability(pool),
    pool.query(`
      SELECT b.id, b.hire_start, b.hire_end, b.hire_days, b.status, b.total_amount, b.created_at,
        c.full_name AS client_name, c.phone AS client_phone, c.destination,
        COALESCE((SELECT SUM(p.amount) FROM payments p WHERE p.booking_id = b.id), 0) AS paid_amount,
        COALESCE((SELECT SUM(bi.quantity - bi.returned_quantity) FROM booking_items bi WHERE bi.booking_id = b.id), 0)::INTEGER AS outstanding_equipment,
        COALESCE((SELECT SUM(bi.quantity) FROM booking_items bi WHERE bi.booking_id = b.id), 0)::INTEGER AS equipment_quantity,
        COALESCE((SELECT STRING_AGG(e.name || ' × ' || bi.quantity::text, ', ' ORDER BY e.name)
          FROM booking_items bi JOIN equipment e ON e.id = bi.equipment_id WHERE bi.booking_id = b.id), 'No equipment') AS equipment_details,
        (SELECT MAX(r.returned_at) FROM returns r WHERE r.booking_id = b.id) AS last_returned_at
      FROM bookings b JOIN clients c ON c.id = b.client_id
      ORDER BY b.created_at DESC
    `),
    pool.query(`
      SELECT r.id, r.booking_id, r.quantity, r.returned_at,
        r.received_by_name, r.received_by_phone, r.notes,
        e.name AS equipment_name, e.category,
        c.full_name AS client_name, c.phone AS client_phone, c.destination
      FROM returns r
      JOIN bookings b ON b.id = r.booking_id
      JOIN clients c ON c.id = b.client_id
      JOIN equipment e ON e.id = r.equipment_id
      ORDER BY r.returned_at DESC, r.id DESC
    `),
    pool.query("SELECT COUNT(*) FROM attendance WHERE attendance_date = CURRENT_DATE"),
    pool.query("SELECT setting_value FROM app_settings WHERE setting_key = $1", ["home_image_url"])
  ]);
  const bookings = bookingsResult.rows.map(b => ({
    ...b,
    paid_amount: money(b.paid_amount),
    balance: Math.max(0, money(b.total_amount) - money(b.paid_amount)),
    outstanding_equipment: Number(b.outstanding_equipment)
  }));
  const pendingBookings = bookings.filter(b => b.status === "reserved");
  const activeHires = bookings.filter(b => b.status === "hired" && b.outstanding_equipment > 0);
  const pendingEquipmentCount = pendingBookings.reduce((sum, b) => sum + b.outstanding_equipment, 0);
  const returnRecords = returnRecordsResult.rows;
  res.render("staff-dashboard", {
    user: req.session.user || null,
    equipment: equipmentResult,
    bookings,
    pendingBookings,
    activeHires,
    returnRecords,
    pendingEquipmentCount,
    attendanceCount: Number(attendance.rows[0].count),
    heroImage: heroSetting.rows[0]?.setting_value || "/images/jorob-event-hero.svg"
  });
}));

app.post("/staff/attendance", asyncRoute(async (req, res) => {
  const staffName = String(req.body.staff_name || "").trim();
  const staffPhone = String(req.body.staff_phone || "").trim();
  if (!staffName || !staffPhone) return res.status(400).send("Enter staff full name and phone number.");
  await pool.query(`
    INSERT INTO attendance (staff_id, staff_name, staff_phone, attendance_date)
    VALUES ($1, $2, $3, CURRENT_DATE)
  `, [req.session.user ? req.session.user.id : null, staffName, staffPhone]);
  res.redirect("/staff?attendance=recorded");
}));

app.get("/admin/attendance", requireAdmin, asyncRoute(async (req, res) => {
  const result = await pool.query(`
    SELECT
      a.*,
      COALESCE(a.staff_name, u.full_name, 'Staff member') AS full_name,
      COALESCE(a.staff_phone, u.phone, '') AS staff_phone,
      u.username
    FROM attendance a
    LEFT JOIN users u ON u.id = a.staff_id
    ORDER BY a.attendance_date DESC, a.check_in DESC
  `);

  res.render("attendance", { records: result.rows.map(a => ({...a, work_date:a.attendance_date})) });
}));

app.post("/admin/attendance/:id/update", requireAdmin, asyncRoute(async (req, res) => {
  const id = Number(req.params.id);
  const name = String(req.body.staff_name || "").trim();
  const phone = String(req.body.staff_phone || "").trim();
  if (!Number.isInteger(id) || !name || !phone) {
    return res.status(400).send("Enter valid staff name and phone details.");
  }
  const result = await pool.query(
    "UPDATE attendance SET staff_name = $1, staff_phone = $2 WHERE id = $3 RETURNING id",
    [name, phone, id]
  );
  if (!result.rows.length) return res.status(404).send("Attendance record not found.");
  res.redirect("/admin/attendance");
}));

app.post("/admin/attendance/:id/delete", requireAdmin, asyncRoute(async (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isInteger(id)) return res.status(400).send("Invalid attendance ID.");
  await pool.query("DELETE FROM attendance WHERE id = $1", [id]);
  res.redirect("/admin/attendance");
}));

// --------------------------------------------------
// STAFF: CREATE HIRE / BOOKING
// --------------------------------------------------

app.get("/staff/new-booking", (req, res) => res.redirect("/staff/booking"));
app.get("/staff/booking", asyncRoute(async (req, res) => {
  const equipment = await getEquipmentAvailability(pool);
  res.render("new-hire", { equipment, error: null, recordType: "booking" });
}));
app.get("/staff/direct-hire", asyncRoute(async (req, res) => {
  const equipment = await getEquipmentAvailability(pool);
  res.render("new-hire", { equipment, error: null, recordType: "hire" });
}));

app.get("/staff/new-hire", asyncRoute(async (req, res) => {
  const equipment = await getEquipmentAvailability(pool);

  res.render("new-hire", {
    equipment,
    error: null,
    recordType: "hire"
  });
}));

app.post("/staff/new-hire", asyncRoute(async (req, res) => {
  const clientName = String(req.body.client_name || req.body.full_name || "").trim();
  const clientPhone = String(req.body.client_phone || req.body.phone || "").trim();
  const destination = String(req.body.destination || "").trim();
  const staffName = String(req.body.staff_name || "").trim();
  const staffPhone = String(req.body.staff_phone || "").trim();
  const hireStart = String(req.body.hire_start || "");
  const hireDays = Number(req.body.hire_days || req.body.days);

  if (
    !clientName ||
    !clientPhone ||
    !destination ||
    !staffName ||
    !staffPhone ||
    !validDate(hireStart) ||
    !Number.isInteger(hireDays) ||
    hireDays < 1 ||
    hireDays > 365
  ) {
    const equipment = await getEquipmentAvailability(pool);
    return res.status(400).render("new-hire", {
      equipment,
      error: "Enter valid client details, a valid start date and hire duration.",
      recordType: req.body.record_type === "booking" ? "booking" : "hire"
    });
  }

  const ids = Array.isArray(req.body.equipment_id)
    ? req.body.equipment_id
    : req.body.equipment_id ? [req.body.equipment_id] : [];

  const quantities = Array.isArray(req.body.quantity)
    ? req.body.quantity
    : req.body.quantity !== undefined ? [req.body.quantity] : [];

  if (ids.length !== quantities.length) {
    const equipment = await getEquipmentAvailability(pool);
    return res.status(400).render("new-hire", {
      equipment,
      error: "The equipment selection is incomplete. Please try again.",
      recordType: req.body.record_type === "booking" ? "booking" : "hire"
    });
  }

  const selected = new Map();

  for (let i = 0; i < ids.length; i++) {
    const id = Number(ids[i]);
    const qty = Number(quantities[i]);

    if (!Number.isInteger(id) || !Number.isInteger(qty) || qty < 0) {
      const equipment = await getEquipmentAvailability(pool);
      return res.status(400).render("new-hire", {
        equipment,
        error: "Invalid equipment quantity.",
        recordType: req.body.record_type === "booking" ? "booking" : "hire"
      });
    }

    // Ignore unselected equipment instead of rejecting the whole booking.
    if (qty === 0) continue;

    selected.set(id, (selected.get(id) || 0) + qty);
  }

  if (selected.size === 0) {
    const equipment = await getEquipmentAvailability(pool);
    return res.status(400).render("new-hire", {
      equipment,
      error: "Select at least one item of equipment.",
      recordType: req.body.record_type === "booking" ? "booking" : "hire"
    });
  }

  const db = await pool.connect();

  try {
    await db.query("BEGIN");

    // Lock equipment rows in a consistent order to prevent two staff
    // members from reserving the same available stock simultaneously.
    const equipmentIds = [...selected.keys()].sort((a, b) => a - b);

    const locked = await db.query(`
      SELECT id, name, category, total_stock, daily_price, active
      FROM equipment
      WHERE id = ANY($1::INTEGER[])
      ORDER BY id
      FOR UPDATE
    `, [equipmentIds]);

    if (locked.rows.length !== equipmentIds.length) {
      throw new Error("One or more selected equipment items could not be found.");
    }

    const items = [];
    let totalAmount = 0;

    for (const equipmentItem of locked.rows) {
      if (!equipmentItem.active) {
        throw new Error(`${equipmentItem.name} is currently inactive.`);
      }

      const quantity = selected.get(equipmentItem.id);
      const committedResult = await db.query(`
        SELECT COALESCE(SUM(bi.quantity - bi.returned_quantity), 0) AS committed
        FROM booking_items bi
        JOIN bookings b ON b.id = bi.booking_id
        WHERE bi.equipment_id = $1
          AND b.status IN ('reserved', 'hired')
      `, [equipmentItem.id]);

      const committed = Number(committedResult.rows[0].committed);
      const available = Number(equipmentItem.total_stock) - committed;

      if (quantity > available) {
        throw new Error(
          `Not enough ${equipmentItem.name}. Available quantity: ${available}.`
        );
      }

      const dailyPrice = money(equipmentItem.daily_price);
      const lineTotal = quantity * dailyPrice * hireDays;

      totalAmount += lineTotal;

      items.push({
        equipment_id: equipmentItem.id,
        quantity,
        daily_price: dailyPrice,
        line_total: lineTotal
      });
    }

    const clientResult = await db.query(`
      INSERT INTO clients (full_name, phone, destination, created_by)
      VALUES ($1, $2, $3, $4)
      RETURNING id
    `, [clientName, clientPhone, destination, req.session.user ? req.session.user.id : null]);

    const clientId = clientResult.rows[0].id;
    const hireEnd = addDays(hireStart, hireDays);

    const isDirectHire = req.body.record_type === "hire";
    const recordStatus = isDirectHire ? "hired" : "reserved";
    const signedInUserId = req.session.user ? req.session.user.id : null;
    const bookingResult = await db.query(
      `INSERT INTO bookings (
        client_id, hire_start, hire_end, hire_days, total_amount, status,
        created_by, created_by_name, created_by_phone,
        handover_by, handover_by_name, handover_by_phone, handover_at, notes
      ) VALUES (
        $1, $2, $3, $4, $5, $6, $7, $8, $9,
        $10, $11, $12, $13, $14
      ) RETURNING id`,
      [
        clientId, hireStart, hireEnd, hireDays, totalAmount, recordStatus,
        signedInUserId, staffName, staffPhone,
        isDirectHire ? signedInUserId : null,
        isDirectHire ? staffName : null,
        isDirectHire ? staffPhone : null,
        isDirectHire ? new Date() : null,
        String(req.body.notes || "").trim()
      ]
    );

    const bookingId = bookingResult.rows[0].id;

    // Booking transactions record the cash received at reservation time.
    if (!isDirectHire) {
      const cashReceived = Number(req.body.cash_received);
      if (!validPositiveNumber(cashReceived) || cashReceived > totalAmount) {
        throw new Error(`Enter cash received between UGX 1 and the total hire charge of UGX ${totalAmount.toLocaleString("en-UG")}.`);
      }
      await db.query(`
        INSERT INTO payments (booking_id, amount, received_by, received_by_name, received_by_phone, payment_method, notes)
        VALUES ($1, $2, $3, $4, $5, 'cash', $6)
      `, [bookingId, cashReceived, signedInUserId, staffName, staffPhone, "Cash received when booking was registered"]);
    }

    for (const item of items) {
      await db.query(`
        INSERT INTO booking_items (
          booking_id,
          equipment_id,
          quantity,
          daily_price,
          line_total
        )
        VALUES ($1, $2, $3, $4, $5)
      `, [
        bookingId,
        item.equipment_id,
        item.quantity,
        item.daily_price,
        item.line_total
      ]);
    }

    await db.query("COMMIT");
    res.redirect("/staff");
  } catch (error) {
    await db.query("ROLLBACK");

    const equipment = await getEquipmentAvailability(pool);

    res.status(400).render("new-hire", {
      equipment,
      error: error.message,
      recordType: req.body.record_type === "booking" ? "booking" : "hire"
    });
  } finally {
    db.release();
  }
}));

// --------------------------------------------------
// STAFF: CONFIRM EQUIPMENT HANDOVER
// --------------------------------------------------


app.post("/staff/booking/:id/handover", asyncRoute(async (req, res) => {
  const bookingId = Number(req.params.id);
  const staffName = String(req.body.staff_name || "").trim();
  const staffPhone = String(req.body.staff_phone || "").trim();
  if (!Number.isInteger(bookingId) || !staffName || !staffPhone) {
    return res.status(400).send("Enter staff full name and phone number to confirm handover.");
  }

  const result = await pool.query(`
    UPDATE bookings
    SET status = 'hired',
        handover_by = $1,
        handover_by_name = $2,
        handover_by_phone = $3,
        handover_at = NOW()
    WHERE id = $4 AND status = 'reserved'
    RETURNING id
  `, [req.session.user ? req.session.user.id : null, staffName, staffPhone, bookingId]);

  if (!result.rows.length) {
    return res.status(400).send("This booking has already been handed over or is no longer available.");
  }
  res.redirect("/staff");
}));

// STAFF: RECORD EQUIPMENT RETURNS
// --------------------------------------------------


app.get("/staff/returns/:id", asyncRoute(async (req, res) => {
  const bookingId = Number(req.params.id);

  const bookingResult = await pool.query(`
    SELECT
      b.*,
      c.full_name AS client_name,
      c.phone AS client_phone
    FROM bookings b
    JOIN clients c ON c.id = b.client_id
    WHERE b.id = $1
      AND b.status = 'hired'
  `, [bookingId]);

  if (!bookingResult.rows.length) {
    return res.status(404).send("Booking not found or already completed.");
  }

  const [items, totals] = await Promise.all([
    pool.query(`
      SELECT bi.id, bi.equipment_id, bi.quantity, bi.returned_quantity,
        e.name AS equipment_name, (bi.quantity - bi.returned_quantity) AS outstanding_quantity
      FROM booking_items bi JOIN equipment e ON e.id = bi.equipment_id
      WHERE bi.booking_id = $1 ORDER BY e.name
    `, [bookingId]),
    getBookingTotals(bookingId)
  ]);
  res.render("return-equipment", {
    booking: bookingResult.rows[0],
    items: items.rows.map(item => ({...item, name:item.equipment_name, outstanding:item.outstanding_quantity})),
    totals,
    error: null
  });
}));

app.post("/staff/returns/:id", asyncRoute(async (req, res) => {
  const bookingId = Number(req.params.id);
  const staffName = String(req.body.staff_name || "").trim();
  const staffPhone = String(req.body.staff_phone || "").trim();
  const notes = String(req.body.notes || "").trim();
  const ids = Array.isArray(req.body.return_item_id)
    ? req.body.return_item_id
    : req.body.return_item_id ? [req.body.return_item_id] : [];

  if (!Number.isInteger(bookingId) || !staffName || !staffPhone) {
    return res.status(400).send("Enter the staff member's full name and phone number.");
  }
  if (!ids.length) {
    return res.status(400).send("Tick at least one item that has physically been returned.");
  }
  const selectedIds = ids.map(Number);
  if (selectedIds.some(id => !Number.isInteger(id) || id <= 0) ||
      new Set(selectedIds).size !== selectedIds.length) {
    return res.status(400).send("Invalid or duplicate equipment selection.");
  }

  const db = await pool.connect();
  try {
    await db.query("BEGIN");
    const bookingResult = await db.query(`
      SELECT id, status FROM bookings WHERE id = $1 FOR UPDATE
    `, [bookingId]);
    if (!bookingResult.rows.length ||
        bookingResult.rows[0].status !== "hired") {
      throw new Error("This booking cannot receive further returns.");
    }

    // Equipment cannot be marked as returned until the full hire charge is paid.
    const paymentCheck = await db.query(`
      SELECT b.total_amount,
             COALESCE(SUM(p.amount), 0) AS paid_amount
      FROM bookings b
      LEFT JOIN payments p ON p.booking_id = b.id
      WHERE b.id = $1
      GROUP BY b.id, b.total_amount
    `, [bookingId]);
    const paidAmount = money(paymentCheck.rows[0]?.paid_amount || 0);
    if (paidAmount < money(paymentCheck.rows[0]?.total_amount || 0)) {
      const balance = Math.max(0, money(paymentCheck.rows[0]?.total_amount || 0) - paidAmount);
      throw new Error(`Return blocked: full payment is required. Outstanding balance: UGX ${balance.toLocaleString("en-UG")}.`);
    }

    for (const itemId of selectedIds) {
      const itemResult = await db.query(`
        SELECT bi.id, bi.equipment_id, bi.quantity, bi.returned_quantity,
               e.name AS equipment_name
        FROM booking_items bi
        JOIN equipment e ON e.id = bi.equipment_id
        WHERE bi.id = $1 AND bi.booking_id = $2
        FOR UPDATE OF bi
      `, [itemId, bookingId]);
      if (!itemResult.rows.length) {
        throw new Error("A selected equipment item does not belong to this booking.");
      }
      const item = itemResult.rows[0];
      const outstanding = Number(item.quantity) - Number(item.returned_quantity);
      if (outstanding <= 0) {
        throw new Error(`${item.equipment_name} has already been fully returned.`);
      }

      // Ticking a line confirms that all units still outstanding for that line were received.
      await db.query(`
        UPDATE booking_items
        SET returned_quantity = returned_quantity + $1
        WHERE id = $2
      `, [outstanding, item.id]);

      await db.query(`
        INSERT INTO returns (
          booking_id, booking_item_id, equipment_id, quantity,
          received_by, received_by_name, received_by_phone, notes, returned_at
        )
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, NOW())
      `, [
        bookingId, item.id, item.equipment_id, outstanding,
        req.session.user ? req.session.user.id : null, staffName, staffPhone, notes
      ]);
    }

    const remainingResult = await db.query(`
      SELECT COALESCE(SUM(quantity - returned_quantity), 0) AS remaining
      FROM booking_items WHERE booking_id = $1
    `, [bookingId]);
    if (Number(remainingResult.rows[0].remaining) === 0) {
      await db.query("UPDATE bookings SET status = 'completed' WHERE id = $1", [bookingId]);
    }

    await db.query("COMMIT");
    res.redirect("/staff");
  } catch (error) {
    await db.query("ROLLBACK");
    res.status(400).send(error.message);
  } finally {
    db.release();
  }
}));

// STAFF: RECORD CASH PAYMENTS
// -----------------------------------------------------

app.post("/staff/booking/:id/payment", asyncRoute(async (req, res) => {
  const bookingId = Number(req.params.id);
  const amount = Number(req.body.amount);
  const notes = String(req.body.notes || "").trim();

  if (!Number.isInteger(bookingId) || !validPositiveNumber(amount)) {
    return res.status(400).send("Enter a valid payment amount.");
  }

  const db = await pool.connect();

  try {
    await db.query("BEGIN");

    const totals = await getBookingTotals(bookingId, db);

    if (!totals) {
      throw new Error("Booking not found.");
    }

    if (amount > totals.balance) {
      throw new Error(
        `Payment is greater than the outstanding balance of UGX ${totals.balance.toLocaleString("en-UG")}.`
      );
    }

    const staffName = String(req.body.staff_name || "").trim();
    const staffPhone = String(req.body.staff_phone || "").trim();
    const paymentMethod = String(req.body.payment_method || "cash");
    if (!staffName || !staffPhone) throw new Error("Enter the staff member's name and phone number.");
    if (!["cash", "mobile_money", "bank"].includes(paymentMethod)) throw new Error("Select a valid payment method.");

    await db.query(`
      INSERT INTO payments (
        booking_id, amount, received_by, received_by_name,
        received_by_phone, payment_method, notes
      )
      VALUES ($1, $2, $3, $4, $5, $6, $7)
    `, [bookingId, amount, req.session.user ? req.session.user.id : null, staffName, staffPhone, paymentMethod, notes]);

    await db.query("COMMIT");
    res.redirect("/staff");
  } catch (error) {
    await db.query("ROLLBACK");
    res.status(400).send(error.message);
  } finally {
    db.release();
  }
}));


// Staff Desk expense entry. Staff can record expenses without administrator access.
app.post("/staff/expenses", asyncRoute(async (req, res) => {
  const description = String(req.body.description || "").trim();
  const category = String(req.body.category || "").trim();
  const amount = Number(req.body.amount);
  const expenseDate = String(req.body.expense_date || new Date().toISOString().slice(0, 10));
  const staffName = String(req.body.staff_name || "").trim();
  const staffPhone = String(req.body.staff_phone || "").trim();
  if (!description || !validPositiveNumber(amount) || !validDate(expenseDate) || !staffName || !staffPhone) {
    return res.status(400).send("Enter the expense description, valid amount and date, and staff name and phone.");
  }
  await pool.query(
    "INSERT INTO expenses (description, category, amount, expense_date, recorded_by) VALUES ($1, $2, $3, $4, $5)",
    [description, category, amount, expenseDate, req.session.user ? req.session.user.id : null]
  );
  res.redirect("/staff?expense=recorded");
}));

// --------------------------------------------------
// ADMIN: PENDING BOOKINGS
// --------------------------------------------------

app.get("/admin/pending", requireAdmin, asyncRoute(async (req, res) => {
  const result = await pool.query(`
    SELECT b.id, b.hire_start, b.hire_end, b.hire_days, b.total_amount, b.notes,
           c.full_name AS client_name, c.phone AS client_phone, c.destination,
           COALESCE((SELECT SUM(p.amount) FROM payments p WHERE p.booking_id = b.id), 0) AS paid_amount,
           COALESCE((SELECT SUM(bi.quantity - bi.returned_quantity)
                     FROM booking_items bi WHERE bi.booking_id = b.id), 0) AS outstanding_equipment
    FROM bookings b
    JOIN clients c ON c.id = b.client_id
    WHERE b.status = 'reserved'
    ORDER BY b.created_at ASC
  `);
  res.render("pending", { bookings: result.rows });
}));

app.post("/admin/pending/:id/action", requireAdmin, asyncRoute(async (req, res) => {
  const bookingId = Number(req.params.id);
  const action = String(req.body.action || "");
  if (!Number.isInteger(bookingId) || !["approve", "cancel"].includes(action)) {
    return res.status(400).send("Invalid pending booking action.");
  }

  if (action === "approve") {
    const result = await pool.query(`
      UPDATE bookings
      SET status = 'hired', handover_by = $1, handover_at = NOW()
      WHERE id = $2 AND status = 'reserved'
      RETURNING id
    `, [req.session.user.id, bookingId]);
    if (!result.rows.length) return res.status(409).send("This booking is no longer pending.");
  } else {
    const result = await pool.query(`
      UPDATE bookings SET status = 'cancelled'
      WHERE id = $1 AND status = 'reserved'
      RETURNING id
    `, [bookingId]);
    if (!result.rows.length) return res.status(409).send("Only pending bookings can be cancelled.");
  }

  res.redirect("/admin/pending");
}));

// --------------------------------------------------
// ADMIN: CLIENT RECORDS
// --------------------------------------------------

app.get("/admin/clients", requireAdmin, asyncRoute(async (req, res) => {
  const result = await pool.query(`
    SELECT
      c.*,
      u.full_name AS registered_by,
      COUNT(DISTINCT b.id)::INTEGER AS booking_count,
      COALESCE((
        SELECT SUM(cb.total_amount)
        FROM bookings cb
        WHERE cb.client_id = c.id AND cb.status <> 'cancelled'
      ), 0) AS total_charge,
      COALESCE((
        SELECT SUM(p.amount)
        FROM payments p
        JOIN bookings pb ON pb.id = p.booking_id
        WHERE pb.client_id = c.id
      ), 0) AS total_paid
    FROM clients c
    LEFT JOIN users u ON u.id = c.created_by
    LEFT JOIN bookings b ON b.client_id = c.id
    GROUP BY c.id, u.full_name
    ORDER BY c.created_at DESC
  `);

  res.render("clients", { clients: result.rows });
}));

app.post("/admin/clients", requireAdmin, asyncRoute(async (req, res) => {
  const fullName = String(req.body.full_name || "").trim();
  const phone = String(req.body.phone || "").trim();
  const destination = String(req.body.destination || "").trim();
  if (!fullName || !phone) return res.status(400).send("Client name and phone are required.");
  await pool.query(
    "INSERT INTO clients (full_name, phone, destination, created_by) VALUES ($1, $2, $3, $4)",
    [fullName, phone, destination, req.session.user.id]
  );
  res.redirect("/admin/clients");
}));

app.post("/admin/clients/:id/update", requireAdmin, asyncRoute(async (req, res) => {
  const id = Number(req.params.id);
  const fullName = String(req.body.full_name || "").trim();
  const phone = String(req.body.phone || "").trim();
  const destination = String(req.body.destination || "").trim();
  const active = req.body.active === "true";
  if (!Number.isInteger(id) || !fullName || !phone) {
    return res.status(400).send("Valid client name and phone are required.");
  }
  const result = await pool.query(
    "UPDATE clients SET full_name = $1, phone = $2, destination = $3, active = $4 WHERE id = $5 RETURNING id",
    [fullName, phone, destination, active, id]
  );
  if (!result.rows.length) return res.status(404).send("Client not found.");
  res.redirect("/admin/clients");
}));

// --------------------------------------------------
app.post("/admin/clients/:id/delete", requireAdmin, asyncRoute(async (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isInteger(id) || id <= 0) return res.status(400).send("Invalid client ID.");
  const db = await pool.connect();
  try {
    await db.query("BEGIN");
    const client = await db.query("SELECT id FROM clients WHERE id = $1 FOR UPDATE", [id]);
    if (!client.rows.length) {
      await db.query("ROLLBACK");
      return res.status(404).send("Client not found.");
    }
    const bookings = await db.query("SELECT id FROM bookings WHERE client_id = $1", [id]);
    const ids = bookings.rows.map(row => row.id);
    if (ids.length) {
      await db.query("DELETE FROM returns WHERE booking_id = ANY($1::int[])", [ids]);
      await db.query("DELETE FROM payments WHERE booking_id = ANY($1::int[])", [ids]);
      await db.query("DELETE FROM booking_items WHERE booking_id = ANY($1::int[])", [ids]);
      await db.query("DELETE FROM bookings WHERE client_id = $1", [id]);
    }
    await db.query("DELETE FROM clients WHERE id = $1", [id]);
    await db.query("COMMIT");
    res.redirect("/admin/clients?deleted=1");
  } catch (error) {
    await db.query("ROLLBACK");
    throw error;
  } finally {
    db.release();
  }
}));

// ADMIN: ALL BOOKINGS
// --------------------------------------------------

app.get("/admin/bookings", requireAdmin, asyncRoute(async (req, res) => {
  const result = await pool.query(`
    SELECT
      b.*,
      c.full_name AS client_name,
      c.phone AS client_phone,
      c.destination,
      creator.full_name AS registered_by,
      handover.full_name AS handed_over_by,
      COALESCE((
        SELECT SUM(p.amount)
        FROM payments p
        WHERE p.booking_id = b.id
      ), 0) AS paid_amount,
      COALESCE((
        SELECT SUM(bi.quantity - bi.returned_quantity)
        FROM booking_items bi
        WHERE bi.booking_id = b.id
      ), 0) AS outstanding_equipment
    FROM bookings b
    JOIN clients c ON c.id = b.client_id
    LEFT JOIN users creator ON creator.id = b.created_by
    LEFT JOIN users handover ON handover.id = b.handover_by
    ORDER BY b.created_at DESC
  `);

  res.render("bookings", { bookings: result.rows });
}));


app.post("/admin/bookings/:id/update", requireAdmin, asyncRoute(async (req, res) => {
  const id = Number(req.params.id);
  const status = String(req.body.status || "");
  const hireStart = String(req.body.hire_start || "");
  const hireDays = Number(req.body.hire_days);
  const notes = String(req.body.notes || "").trim();
  if (!Number.isInteger(id) || !["reserved", "hired", "completed", "cancelled"].includes(status) ||
      !validDate(hireStart) || !Number.isInteger(hireDays) || hireDays < 1 || hireDays > 365) {
    return res.status(400).send("Invalid booking details.");
  }

  const db = await pool.connect();
  try {
    await db.query("BEGIN");
    const existing = await db.query("SELECT status FROM bookings WHERE id = $1 FOR UPDATE", [id]);
    if (!existing.rows.length) throw new Error("Booking not found.");
    const oldStatus = existing.rows[0].status;
    const outstandingResult = await db.query(
      "SELECT COALESCE(SUM(quantity - returned_quantity), 0) AS outstanding FROM booking_items WHERE booking_id = $1",
      [id]
    );
    const outstanding = Number(outstandingResult.rows[0].outstanding);
    if (status === "completed" && outstanding > 0) throw new Error("Receive all equipment before completing this booking.");
    if (status === "cancelled" && oldStatus === "hired" && outstanding > 0) throw new Error("Receive all hired equipment before cancelling this booking.");

    await db.query(`
      UPDATE booking_items
      SET line_total = quantity * daily_price * $1
      WHERE booking_id = $2
    `, [hireDays, id]);
    const total = await db.query("SELECT COALESCE(SUM(line_total), 0) AS amount FROM booking_items WHERE booking_id = $1", [id]);
    await db.query(`
      UPDATE bookings
      SET status = $1, hire_start = $2, hire_end = $3, hire_days = $4,
          total_amount = $5, notes = $6
      WHERE id = $7
    `, [status, hireStart, addDays(hireStart, hireDays), hireDays, total.rows[0].amount, notes, id]);
    await db.query("COMMIT");
    res.redirect("/admin/bookings");
  } catch (error) {
    await db.query("ROLLBACK");
    res.status(400).send(error.message);
  } finally {
    db.release();
  }
}));

app.post("/admin/bookings/:id/delete", requireAdmin, asyncRoute(async (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isInteger(id) || id <= 0) return res.status(400).send("Invalid booking ID.");
  const db = await pool.connect();
  try {
    await db.query("BEGIN");
    const booking = await db.query("SELECT id FROM bookings WHERE id = $1 FOR UPDATE", [id]);
    if (!booking.rows.length) {
      await db.query("ROLLBACK");
      return res.status(404).send("Booking not found.");
    }
    // Permanent removal includes linked payment and return history.
    await db.query("DELETE FROM returns WHERE booking_id = $1", [id]);
    await db.query("DELETE FROM payments WHERE booking_id = $1", [id]);
    await db.query("DELETE FROM booking_items WHERE booking_id = $1", [id]);
    await db.query("DELETE FROM bookings WHERE id = $1", [id]);
    await db.query("COMMIT");
    res.redirect("/admin/bookings?deleted=1");
  } catch (error) {
    await db.query("ROLLBACK");
    throw error;
  } finally {
    db.release();
  }
}));

// --------------------------------------------------
// ADMIN: RETURN HISTORY
// --------------------------------------------------

app.get("/admin/returns", requireAdmin, asyncRoute(async (req, res) => {
  const result = await pool.query(`
    SELECT
      r.*,
      c.full_name AS client_name,
      e.name AS equipment_name,
      u.full_name AS staff_name
    FROM returns r
    JOIN bookings b ON b.id = r.booking_id
    JOIN clients c ON c.id = b.client_id
    JOIN equipment e ON e.id = r.equipment_id
    LEFT JOIN users u ON u.id = r.received_by
    ORDER BY r.returned_at DESC
  `);
  res.render("returns", { records: result.rows });
}));

app.get("/admin/payments", requireAdmin, asyncRoute(async (req, res) => {
  const result = await pool.query(`
    SELECT
      p.*,
      c.full_name AS client_name,
      c.phone AS client_phone,
      COALESCE(p.received_by_name, u.full_name) AS received_by_name,
      p.received_by_phone
    FROM payments p
    JOIN bookings b ON b.id = p.booking_id
    JOIN clients c ON c.id = b.client_id
    LEFT JOIN users u ON u.id = p.received_by
    ORDER BY p.paid_at DESC
  `);

  res.render("payments", { records: result.rows.map(p => ({...p, phone:p.client_phone, staff_name:p.received_by_name})) });
}));


app.post("/admin/payments/:id/update", requireAdmin, asyncRoute(async (req, res) => {
  const id = Number(req.params.id);
  const amount = Number(req.body.amount);
  const notes = String(req.body.notes || "").trim();
  const method = String(req.body.payment_method || "cash");
  const staffName = String(req.body.staff_name || "").trim();
  const staffPhone = String(req.body.staff_phone || "").trim();
  if (!Number.isInteger(id) || !validPositiveNumber(amount) || !["cash", "mobile_money", "bank"].includes(method) || !staffName || !staffPhone) {
    return res.status(400).send("Enter valid payment amount, method and staff details.");
  }
  const result = await pool.query(
    "UPDATE payments SET amount = $1, notes = $2, payment_method = $3, received_by_name = $4, received_by_phone = $5 WHERE id = $6 RETURNING id",
    [amount, notes, method, staffName, staffPhone, id]
  );
  if (!result.rows.length) return res.status(404).send("Payment record not found.");
  res.redirect("/admin/payments");
}));

app.post("/admin/payments/:id/delete", requireAdmin, asyncRoute(async (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isInteger(id)) return res.status(400).send("Invalid payment ID.");
  await pool.query("DELETE FROM payments WHERE id = $1", [id]);
  res.redirect("/admin/payments");
}));

// --------------------------------------------------
// ADMIN: EXPENSES
// --------------------------------------------------

app.get("/admin/expenses", requireAdmin, asyncRoute(async (req, res) => {
  const result = await pool.query(`
    SELECT e.*, u.full_name AS recorded_by_name
    FROM expenses e
    LEFT JOIN users u ON u.id = e.recorded_by
    ORDER BY e.expense_date DESC, e.id DESC
  `);

  const totalResult = await pool.query(
    "SELECT COALESCE(SUM(amount), 0) AS total FROM expenses"
  );

  res.render("expenses", {
    expenses: result.rows,
    totalExpenses: money(totalResult.rows[0].total),
    error: null
  });
}));

app.post("/admin/expenses", requireAdmin, asyncRoute(async (req, res) => {
  const description = String(req.body.description || "").trim();
  const category = String(req.body.category || "").trim();
  const amount = Number(req.body.amount);
  const expenseDate = req.body.expense_date || new Date().toISOString().slice(0, 10);

  if (!description || !validPositiveNumber(amount) || !validDate(expenseDate)) {
    const result = await pool.query(`
      SELECT e.*, u.full_name AS recorded_by_name
      FROM expenses e
      LEFT JOIN users u ON u.id = e.recorded_by
      ORDER BY e.expense_date DESC, e.id DESC
    `);

    const totalResult = await pool.query(
      "SELECT COALESCE(SUM(amount), 0) AS total FROM expenses"
    );

    return res.status(400).render("expenses", {
      expenses: result.rows,
      totalExpenses: money(totalResult.rows[0].total),
      error: "Enter a description, valid amount and valid expense date."
    });
  }

  await pool.query(`
    INSERT INTO expenses (description, category, amount, expense_date, recorded_by)
    VALUES ($1, $2, $3, $4, $5)
  `, [description, category, amount, expenseDate, req.session.user.id]);

  res.redirect("/admin/expenses");
}));

app.post("/admin/expenses/:id/update", requireAdmin, asyncRoute(async (req, res) => {
  const id = Number(req.params.id);
  const description = String(req.body.description || "").trim();
  const category = String(req.body.category || "").trim();
  const amount = Number(req.body.amount);
  const expenseDate = String(req.body.expense_date || "");
  if (!Number.isInteger(id) || !description || !validPositiveNumber(amount) || !validDate(expenseDate)) {
    return res.status(400).send("Enter valid expense details.");
  }
  const result = await pool.query(`
    UPDATE expenses SET description = $1, category = $2, amount = $3, expense_date = $4
    WHERE id = $5 RETURNING id
  `, [description, category, amount, expenseDate, id]);
  if (!result.rows.length) return res.status(404).send("Expense not found.");
  res.redirect("/admin/expenses");
}));

app.post("/admin/expenses/:id/delete", requireAdmin, asyncRoute(async (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isInteger(id)) return res.status(400).send("Invalid expense ID.");
  await pool.query("DELETE FROM expenses WHERE id = $1", [id]);
  res.redirect("/admin/expenses");
}));

// --------------------------------------------------
// ADMIN: BUSINESS REPORTS
// -------------------------------------------------

app.get("/admin/reports", requireAdmin, asyncRoute(async (req, res) => {
  const [charges, payments, expenses, balances, returned, equipment] = await Promise.all([
    pool.query(`
      SELECT COALESCE(SUM(total_amount), 0) AS total
      FROM bookings
      WHERE status <> 'cancelled'
    `),
    pool.query(`
      SELECT COALESCE(SUM(amount), 0) AS total
      FROM payments
    `),
    pool.query(`
      SELECT COALESCE(SUM(amount), 0) AS total
      FROM expenses
    `),
    pool.query(`
      SELECT COALESCE(SUM(
        GREATEST(
          b.total_amount - COALESCE(p.paid, 0),
          0
        )
      ), 0) AS total
      FROM bookings b
      LEFT JOIN (
        SELECT booking_id, SUM(amount) AS paid
        FROM payments
        GROUP BY booking_id
      ) p ON p.booking_id = b.id
      WHERE b.status <> 'cancelled'
    `),
    pool.query("SELECT COALESCE(SUM(quantity), 0) AS total FROM returns"),
    getEquipmentAvailability(pool, true)
  ]);

  const totalCharges = money(charges.rows[0].total);
  const totalPayments = money(payments.rows[0].total);
  const totalExpenses = money(expenses.rows[0].total);
  const outstandingBalance = money(balances.rows[0].total);

  res.render("reports", {
    report: {
      totalCharges,
      totalPayments,
      totalExpenses,
      outstanding: outstandingBalance,
      cashProfitLoss: totalPayments - totalExpenses,
      returnedQuantity: Number(returned.rows[0].total)
    },
    equipment
  });
}));

// --------------------------------------------------
// ERROR HANDLING
// --------------------------------------------------

app.use((req, res) => {
  res.status(404).send("The page you requested could not be found.");
});

app.use((error, req, res, next) => {
  console.error("Application error:", error);

  if (res.headersSent) {
    return next(error);
  }

  res.status(500).send(
    process.env.NODE_ENV === "production"
      ? "An unexpected error occurred. Please try again."
      : `Application error: ${error.message}`
  );
});

// --------------------------------------------------
// START APPLICATION
// --------------------------------------------------

async function startServer() {
  try {
    await pool.query("SELECT NOW()");
    await initializeDatabase();

    app.listen(PORT, () => {
      console.log(`JOROB TENT AND CHAIRS SERVICES system running on port ${PORT}`);
    });
  } catch (error) {
    console.error("Could not start application:", error);
    process.exit(1);
  }
}

startServer();







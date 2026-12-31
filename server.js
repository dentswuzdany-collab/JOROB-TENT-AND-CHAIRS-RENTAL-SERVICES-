
require("dotenv").config();

const express = require("express");
const session = require("express-session");
const PgSession = require("connect-pg-simple")(session);
const { Pool } = require("pg");
const bcrypt = require("bcryptjs");
const helmet = require("helmet");
const path = require("path");

const app = express();

if (!process.env.DATABASE_URL || !process.env.SESSION_SECRET) {
  throw new Error("DATABASE_URL and SESSION_SECRET are required.");
}

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.NODE_ENV === "production"
    ? { rejectUnauthorized: false }
    : undefined
});

app.set("view engine", "ejs");
app.set("views", path.join(__dirname, "views"));

app.use(helmet({
  contentSecurityPolicy: false
}));

app.use(express.urlencoded({ extended: true }));
app.use(express.json());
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

const money = value => Number(value || 0);

function asyncRoute(fn) {
  return (req, res, next) =>
    Promise.resolve(fn(req, res, next)).catch(next);
}

function requireLogin(req, res, next) {
  if (!req.session.user) return res.redirect("/login");
  next();
}

function requireAdmin(req, res, next) {
  if (!req.session.user) return res.redirect("/login");

  if (req.session.user.role !== "admin") {
    return res.status(403).send("Access denied. Admin permission required.");
  }

  next();
}

function requireStaff(req, res, next) {
  if (!req.session.user) return res.redirect("/login");

  if (req.session.user.role !== "staff") {
    return res.status(403).send("This page is for staff accounts only.");
  }

  next();
}

function validPositiveNumber(value) {
  return Number.isInteger(Number(value)) && Number(value) > 0;
}

function validNonNegativeNumber(value) {
  return Number.isInteger(Number(value)) && Number(value) >= 0;
}

function validDate(value) {
  return /^\d{4}-\d{2}-\d{2}$/.test(String(value || ""));
}

function currentUser(req) {
  return req.session.user;
}

async function initialiseDatabase() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS users (
      id SERIAL PRIMARY KEY,
      full_name VARCHAR(150) NOT NULL,
      username VARCHAR(100) UNIQUE NOT NULL,
      phone VARCHAR(40),
      password_hash TEXT NOT NULL,
      role VARCHAR(20) NOT NULL CHECK (role IN ('admin','staff')),
      active BOOLEAN NOT NULL DEFAULT TRUE,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS equipment (
      id SERIAL PRIMARY KEY,
      name VARCHAR(120) NOT NULL,
      category VARCHAR(20) NOT NULL CHECK (category IN ('chair','tent')),
      total_stock INTEGER NOT NULL DEFAULT 0 CHECK (total_stock >= 0),
      daily_price NUMERIC(14,2) NOT NULL DEFAULT 0 CHECK (daily_price >= 0),
      active BOOLEAN NOT NULL DEFAULT TRUE,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS clients (
      id SERIAL PRIMARY KEY,
      full_name VARCHAR(150) NOT NULL,
      phone VARCHAR(40) NOT NULL,
      destination TEXT NOT NULL,
      created_by INTEGER REFERENCES users(id),
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS bookings (
      id SERIAL PRIMARY KEY,
      client_id INTEGER NOT NULL REFERENCES clients(id),
      hire_start DATE NOT NULL,
      hire_end DATE NOT NULL,
      days INTEGER NOT NULL CHECK (days > 0),
      status VARCHAR(20) NOT NULL DEFAULT 'booked'
        CHECK (status IN ('booked','hired','closed','cancelled')),
      handover_confirmed BOOLEAN NOT NULL DEFAULT FALSE,
      handover_by INTEGER REFERENCES users(id),
      handover_at TIMESTAMPTZ,
      notes TEXT,
      created_by INTEGER REFERENCES users(id),
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS booking_items (
      id SERIAL PRIMARY KEY,
      booking_id INTEGER NOT NULL REFERENCES bookings(id) ON DELETE CASCADE,
      equipment_id INTEGER NOT NULL REFERENCES equipment(id),
      quantity INTEGER NOT NULL CHECK (quantity > 0),
      returned_quantity INTEGER NOT NULL DEFAULT 0,
      daily_price NUMERIC(14,2) NOT NULL,
      days INTEGER NOT NULL,
      line_total NUMERIC(14,2) NOT NULL,
      CHECK (returned_quantity >= 0 AND returned_quantity <= quantity)
    );

    CREATE TABLE IF NOT EXISTS returns (
      id SERIAL PRIMARY KEY,
      booking_id INTEGER NOT NULL REFERENCES bookings(id),
      booking_item_id INTEGER NOT NULL REFERENCES booking_items(id),
      quantity INTEGER NOT NULL CHECK (quantity > 0),
      returned_by INTEGER REFERENCES users(id),
      returned_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      notes TEXT
    );

    CREATE TABLE IF NOT EXISTS payments (
      id SERIAL PRIMARY KEY,
      booking_id INTEGER NOT NULL REFERENCES bookings(id),
      amount NUMERIC(14,2) NOT NULL CHECK (amount > 0),
      received_by INTEGER REFERENCES users(id),
      paid_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      notes TEXT
    );

    CREATE TABLE IF NOT EXISTS attendance (
      id SERIAL PRIMARY KEY,
      staff_id INTEGER NOT NULL REFERENCES users(id),
      work_date DATE NOT NULL,
      check_in TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      UNIQUE(staff_id, work_date)
    );

    CREATE TABLE IF NOT EXISTS expenses (
      id SERIAL PRIMARY KEY,
      description TEXT NOT NULL,
      amount NUMERIC(14,2) NOT NULL CHECK (amount > 0),
      recorded_by INTEGER REFERENCES users(id),
      expense_date DATE NOT NULL DEFAULT CURRENT_DATE,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    CREATE INDEX IF NOT EXISTS idx_bookings_client
      ON bookings(client_id);

    CREATE INDEX IF NOT EXISTS idx_booking_items_booking
      ON booking_items(booking_id);

    CREATE INDEX IF NOT EXISTS idx_payments_booking
      ON payments(booking_id);

    CREATE INDEX IF NOT EXISTS idx_attendance_date
      ON attendance(work_date);
  `);
}

async function adminExists() {
  const result = await pool.query(
    "SELECT id FROM users WHERE role = 'admin' LIMIT 1"
  );
  return result.rowCount > 0;
}

async function bookingFinancials(bookingId) {
  const result = await pool.query(`
    SELECT
      b.id,
      COALESCE((
        SELECT SUM(line_total)
        FROM booking_items
        WHERE booking_id = b.id
      ),0) AS total_charge,
      COALESCE((
        SELECT SUM(amount)
        FROM payments
        WHERE booking_id = b.id
      ),0) AS paid
    FROM bookings b
    WHERE b.id = $1
  `, [bookingId]);

  if (!result.rows[0]) return null;

  const total = money(result.rows[0].total_charge);
  const paid = money(result.rows[0].paid);

  return {
    total,
    paid,
    balance: Math.max(0, total - paid)
  };
}

async function getEquipmentAvailability(client = pool) {
  const result = await client.query(`
    SELECT
      e.id,
      e.name,
      e.category,
      e.total_stock,
      e.daily_price,
      COALESCE(SUM(
        CASE
          WHEN b.status IN ('booked','hired')
          THEN bi.quantity - bi.returned_quantity
          ELSE 0
        END
      ),0) AS committed
    FROM equipment e
    LEFT JOIN booking_items bi ON bi.equipment_id = e.id
    LEFT JOIN bookings b ON b.id = bi.booking_id
    WHERE e.active = TRUE
    GROUP BY e.id
    ORDER BY e.category, e.name
  `);

  return result.rows.map(item => ({
    ...item,
    available: Number(item.total_stock) - Number(item.committed)
  }));
}

/* ---------------- DATABASE AND FIRST ADMIN ---------------- */

app.get("/setup", asyncRoute(async (req, res) => {
  if (await adminExists()) return res.redirect("/login");
  res.render("setup", { error: null });
}));

app.post("/setup", asyncRoute(async (req, res) => {
  if (await adminExists()) return res.redirect("/login");

  const { full_name, username, password, confirm_password } = req.body;

  if (!full_name || !username || !password) {
    return res.render("setup", {
      error: "Please complete all required fields."
    });
  }

  if (password.length < 10) {
    return res.render("setup", {
      error: "Use a password of at least 10 characters."
    });
  }

  if (password !== confirm_password) {
    return res.render("setup", {
      error: "Passwords do not match."
    });
  }

  const hash = await bcrypt.hash(password, 12);

  const client = await pool.connect();

  try {
    await client.query("BEGIN");

    const locked = await client.query(`
      SELECT pg_advisory_xact_lock(734921)
    `);

    const existing = await client.query(
      "SELECT id FROM users WHERE role = 'admin' LIMIT 1"
    );

    if (existing.rowCount) {
      await client.query("ROLLBACK");
      return res.redirect("/login");
    }

    const created = await client.query(`
      INSERT INTO users
      (full_name, username, password_hash, role)
      VALUES ($1,$2,$3,'admin')
      RETURNING id, full_name, username, role
    `, [
      String(full_name).trim(),
      String(username).trim().toLowerCase(),
      hash
    ]);

    await client.query("COMMIT");

    req.session.user = created.rows[0];
    res.redirect("/admin");
  } catch (error) {
    await client.query("ROLLBACK");
    if (error.code === "23505") {
      return res.render("setup", {
        error: "That username is already registered."
      });
    }
    throw error;
  } finally {
    client.release();
  }
}));

/* ---------------- LOGIN AND LOGOUT ---------------- */

app.get("/", (req, res) => {
  if (!req.session.user) return res.redirect("/login");

  return res.redirect(
    req.session.user.role === "admin" ? "/admin" : "/staff"
  );
});

app.get("/login", asyncRoute(async (req, res) => {
  if (!(await adminExists())) return res.redirect("/setup");

  if (req.session.user) {
    return res.redirect(
      req.session.user.role === "admin" ? "/admin" : "/staff"
    );
  }

  res.render("login", { error: null });
}));

app.post("/login", asyncRoute(async (req, res) => {
  const username = String(req.body.username || "").trim().toLowerCase();
  const password = String(req.body.password || "");

  const result = await pool.query(`
    SELECT id, full_name, username, password_hash, role, active
    FROM users
    WHERE username = $1
  `, [username]);

  const user = result.rows[0];

  if (!user || !user.active ||
      !(await bcrypt.compare(password, user.password_hash))) {
    return res.status(401).render("login", {
      error: "Incorrect username or password, or account disabled."
    });
  }

  req.session.regenerate(error => {
    if (error) return res.status(500).send("Unable to start session.");

    req.session.user = {
      id: user.id,
      full_name: user.full_name,
      username: user.username,
      role: user.role
    };

    req.session.save(error => {
      if (error) return res.status(500).send("Unable to save session.");

      res.redirect(user.role === "admin" ? "/admin" : "/staff");
    });
  });
}));

app.post("/logout", requireLogin, (req, res) => {
  req.session.destroy(() => res.redirect("/login"));
});

/* ---------------- ADMIN DASHBOARD ---------------- */

app.get("/admin", requireAdmin, asyncRoute(async (req, res) => {
  const [staff, clients, equipment, bookings, payments, expenses, attendance] =
    await Promise.all([
      pool.query("SELECT COUNT(*) FROM users WHERE role='staff'"),
      pool.query("SELECT COUNT(*) FROM clients"),
      pool.query(`
        SELECT
          COUNT(*) AS types,
          COALESCE(SUM(total_stock),0) AS stock
        FROM equipment WHERE active=TRUE
      `),
      pool.query(`
        SELECT
          COUNT(*) FILTER (WHERE status='booked') AS booked,
          COUNT(*) FILTER (WHERE status='hired') AS hired,
          COUNT(*) FILTER (WHERE status='closed') AS closed
        FROM bookings
      `),
      pool.query("SELECT COALESCE(SUM(amount),0) AS total FROM payments"),
      pool.query("SELECT COALESCE(SUM(amount),0) AS total FROM expenses"),
      pool.query(`
        SELECT COUNT(*) FROM attendance
        WHERE work_date = (NOW() AT TIME ZONE 'Africa/Kampala')::date
      `)
    ]);

  const collected = money(payments.rows[0].total);
  const spent = money(expenses.rows[0].total);

  res.render("admin-dashboard", {
    user: currentUser(req),
    stats: {
      staff: Number(staff.rows[0].count),
      clients: Number(clients.rows[0].count),
      equipmentTypes: Number(equipment.rows[0].types),
      stock: Number(equipment.rows[0].stock),
      booked: Number(bookings.rows[0].booked),
      hired: Number(bookings.rows[0].hired),
      returned: Number(bookings.rows[0].closed),
      collected,
      expenses: spent,
      cashDifference: collected - spent,
      attendance: Number(attendance.rows[0].count)
    }
  });
}));

/* ---------------- STAFF MANAGEMENT ---------------- */

app.get("/admin/staff", requireAdmin, asyncRoute(async (req, res) => {
  const result = await pool.query(`
    SELECT id, full_name, username, phone, active, created_at
    FROM users
    WHERE role='staff'
    ORDER BY full_name
  `);

  res.render("staff-list", {
    user: currentUser(req),
    staff: result.rows,
    error: null,
    message: null
  });
}));

app.post("/admin/staff", requireAdmin, asyncRoute(async (req, res) => {
  const { full_name, username, phone, password } = req.body;

  if (!full_name || !username || !password || password.length < 10) {
    return res.status(400).send(
      "Name, username and a password of at least 10 characters are required."
    );
  }

  const hash = await bcrypt.hash(password, 12);

  try {
    await pool.query(`
      INSERT INTO users
      (full_name, username, phone, password_hash, role)
      VALUES ($1,$2,$3,$4,'staff')
    `, [
      String(full_name).trim(),
      String(username).trim().toLowerCase(),
      String(phone || "").trim(),
      hash
    ]);
  } catch (error) {
    if (error.code === "23505") {
      return res.status(400).send("Username already exists.");
    }
    throw error;
  }

  res.redirect("/admin/staff");
}));

app.post("/admin/staff/:id/update", requireAdmin, asyncRoute(async (req, res) => {
  const id = Number(req.params.id);
  const { full_name, username, phone, active, password } = req.body;

  if (!validPositiveNumber(id) || !full_name || !username) {
    return res.status(400).send("Invalid staff information.");
  }

  const client = await pool.connect();

  try {
    await client.query("BEGIN");

    await client.query(`
      UPDATE users
      SET full_name=$1,
          username=$2,
          phone=$3,
          active=$4
      WHERE id=$5 AND role='staff'
    `, [
      String(full_name).trim(),
      String(username).trim().toLowerCase(),
      String(phone || "").trim(),
      active === "true",
      id
    ]);

    if (password) {
      if (password.length < 10) {
        throw new Error("Password must contain at least 10 characters.");
      }

      const hash = await bcrypt.hash(password, 12);

      await client.query(`
        UPDATE users SET password_hash=$1
        WHERE id=$2 AND role='staff'
      `, [hash, id]);
    }

    await client.query("COMMIT");
    res.redirect("/admin/staff");
  } catch (error) {
    await client.query("ROLLBACK");
    if (error.code === "23505") {
      return res.status(400).send("Username already exists.");
    }
    res.status(400).send(error.message);
  } finally {
    client.release();
  }
}));

/* ---------------- EQUIPMENT AND PRICING ---------------- */

app.get("/admin/equipment", requireAdmin, asyncRoute(async (req, res) => {
  const equipment = await getEquipmentAvailability();

  res.render("equipment", {
    user: currentUser(req),
    equipment
  });
}));

app.post("/admin/equipment", requireAdmin, asyncRoute(async (req, res) => {
  const { name, category, total_stock, daily_price } = req.body;

  if (!name || !["chair", "tent"].includes(category) ||
      !validNonNegativeNumber(total_stock) ||
      !Number.isFinite(Number(daily_price)) ||
      Number(daily_price) < 0) {
    return res.status(400).send("Invalid equipment details.");
  }

  await pool.query(`
    INSERT INTO equipment
    (name, category, total_stock, daily_price)
    VALUES ($1,$2,$3,$4)
  `, [
    String(name).trim(),
    category,
    Number(total_stock),
    Number(daily_price)
  ]);

  res.redirect("/admin/equipment");
}));

app.post("/admin/equipment/:id/update", requireAdmin, asyncRoute(async (req, res) => {
  const id = Number(req.params.id);
  const { name, total_stock, daily_price, active } = req.body;

  if (!validPositiveNumber(id) || !name ||
      !validNonNegativeNumber(total_stock) ||
      !Number.isFinite(Number(daily_price)) ||
      Number(daily_price) < 0) {
    return res.status(400).send("Invalid equipment information.");
  }

  const committed = await pool.query(`
    SELECT COALESCE(SUM(bi.quantity-bi.returned_quantity),0) AS quantity
    FROM booking_items bi
    JOIN bookings b ON b.id=bi.booking_id
    WHERE bi.equipment_id=$1
      AND b.status IN ('booked','hired')
  `, [id]);

  if (Number(total_stock) < Number(committed.rows[0].quantity)) {
    return res.status(400).send(
      "Stock cannot be lower than quantities already booked or hired."
    );
  }

  await pool.query(`
    UPDATE equipment
    SET name=$1,
        total_stock=$2,
        daily_price=$3,
        active=$4
    WHERE id=$5
  `, [
    String(name).trim(),
    Number(total_stock),
    Number(daily_price),
    active === "true",
    id
  ]);

  res.redirect("/admin/equipment");
}));

/* ---------------- STAFF DASHBOARD ---------------- */

app.get("/staff", requireStaff, asyncRoute(async (req, res) => {
  const [equipment, bookings, attendance] = await Promise.all([
    getEquipmentAvailability(),
    pool.query(`
      SELECT
        b.id,
        b.hire_start,
        b.hire_end,
        b.days,
        b.status,
        c.full_name,
        c.phone,
        c.destination,
        COALESCE((
          SELECT SUM(line_total)
          FROM booking_items WHERE booking_id=b.id
        ),0) AS total_charge,
        COALESCE((
          SELECT SUM(amount)
          FROM payments WHERE booking_id=b.id
        ),0) AS paid
      FROM bookings b
      JOIN clients c ON c.id=b.client_id
      WHERE b.status IN ('booked','hired')
      ORDER BY b.created_at DESC
    `),
    pool.query(`
      SELECT id FROM attendance
      WHERE staff_id=$1
      AND work_date=(NOW() AT TIME ZONE 'Africa/Kampala')::date
    `, [currentUser(req).id])
  ]);

  res.render("staff-dashboard", {
    user: currentUser(req),
    equipment,
    bookings: bookings.rows,
    checkedIn: attendance.rowCount > 0
  });
}));

/* ---------------- DAILY ATTENDANCE ---------------- */

app.post("/staff/attendance", requireStaff, asyncRoute(async (req, res) => {
  await pool.query(`
    INSERT INTO attendance (staff_id, work_date)
    VALUES ($1, (NOW() AT TIME ZONE 'Africa/Kampala')::date)
    ON CONFLICT (staff_id, work_date) DO NOTHING
  `, [currentUser(req).id]);

  res.redirect("/staff");
}));

app.get("/admin/attendance", requireAdmin, asyncRoute(async (req, res) => {
  const result = await pool.query(`
    SELECT
      a.work_date,
      a.check_in,
      u.full_name,
      u.username
    FROM attendance a
    JOIN users u ON u.id=a.staff_id
    ORDER BY a.work_date DESC, a.check_in DESC
  `);

  res.render("attendance", {
    user: currentUser(req),
    records: result.rows
  });
}));

/* ---------------- CLIENT AND HIRING ---------------- */

app.get("/staff/new-hire", requireStaff, asyncRoute(async (req, res) => {
  const equipment = await getEquipmentAvailability();

  res.render("new-hire", {
    user: currentUser(req),
    equipment,
    error: null
  });
}));

app.post("/staff/new-hire", requireStaff, asyncRoute(async (req, res) => {
  const {
    full_name,
    phone,
    destination,
    hire_start,
    days,
    equipment_id,
    quantity,
    notes
  } = req.body;

  if (!full_name || !phone || !destination ||
      !validDate(hire_start) || !validPositiveNumber(days)) {
    return res.status(400).send("Complete all client and hiring details.");
  }

  const ids = Array.isArray(equipment_id) ? equipment_id : [equipment_id];
  const quantities = Array.isArray(quantity) ? quantity : [quantity];

  if (!ids.length || ids.length !== quantities.length) {
    return res.status(400).send("Select valid equipment quantities.");
  }

  const requested = new Map();

  for (let i = 0; i < ids.length; i++) {
    const id = Number(ids[i]);
    const qty = Number(quantities[i]);

    if (!validPositiveNumber(id) || !validPositiveNumber(qty)) {
      return res.status(400).send("Equipment quantities must be positive numbers.");
    }

    requested.set(id, (requested.get(id) || 0) + qty);
  }

  const client = await pool.connect();

  try {
    await client.query("BEGIN");

    const clientRecord = await client.query(`
      INSERT INTO clients
      (full_name, phone, destination, created_by)
      VALUES ($1,$2,$3,$4)
      RETURNING id
    `, [
      String(full_name).trim(),
      String(phone).trim(),
      String(destination).trim(),
      currentUser(req).id
    ]);

    const start = new Date(`${hire_start}T00:00:00Z`);
    const end = new Date(start);
    end.setUTCDate(end.getUTCDate() + Number(days));

    const endDate = end.toISOString().slice(0, 10);

    const booking = await client.query(`
      INSERT INTO bookings
      (client_id, hire_start, hire_end, days, notes, created_by)
      VALUES ($1,$2,$3,$4,$5,$6)
      RETURNING id
    `, [
      clientRecord.rows[0].id,
      hire_start,
      endDate,
      Number(days),
      String(notes || ""),
      currentUser(req).id
    ]);

    for (const [equipmentId, qty] of requested.entries()) {
      const equipmentResult = await client.query(`
        SELECT * FROM equipment
        WHERE id=$1 AND active=TRUE
        FOR UPDATE
      `, [equipmentId]);

      const item = equipmentResult.rows[0];

      if (!item) throw new Error("Selected equipment is unavailable.");

      const committed = await client.query(`
        SELECT COALESCE(SUM(bi.quantity-bi.returned_quantity),0) AS quantity
        FROM booking_items bi
        JOIN bookings b ON b.id=bi.booking_id
        WHERE bi.equipment_id=$1
          AND b.status IN ('booked','hired')
      `, [equipmentId]);

      const available = Number(item.total_stock) -
        Number(committed.rows[0].quantity);

      if (qty > available) {
        throw new Error(
          `Insufficient stock for ${item.name}. Available: ${available}.`
        );
      }

      const dailyPrice = money(item.daily_price);
      const lineTotal = qty * dailyPrice * Number(days);

      await client.query(`
        INSERT INTO booking_items
        (booking_id, equipment_id, quantity, daily_price, days, line_total)
        VALUES ($1,$2,$3,$4,$5,$6)
      `, [
        booking.rows[0].id,
        equipmentId,
        qty,
        dailyPrice,
        Number(days),
        lineTotal
      ]);
    }

    await client.query("COMMIT");
    res.redirect("/staff");
  } catch (error) {
    await client.query("ROLLBACK");
    res.status(400).send(error.message);
  } finally {
    client.release();
  }
}));

/* ---------------- HANDOVER CONFIRMATION ---------------- */

app.post("/staff/booking/:id/handover", requireStaff, asyncRoute(async (req, res) => {
  const id = Number(req.params.id);

  if (!validPositiveNumber(id)) {
    return res.status(400).send("Invalid booking.");
  }

  const result = await pool.query(`
    UPDATE bookings
    SET status='hired',
        handover_confirmed=TRUE,
        handover_by=$1,
        handover_at=NOW()
    WHERE id=$2 AND status='booked'
    RETURNING id
  `, [currentUser(req).id, id]);

  if (!result.rowCount) {
    return res.status(400).send("Booking cannot be handed over.");
  }

  res.redirect("/staff");
}));


/* ---------------- RETURNED EQUIPMENT ---------------- */

app.get("/staff/returns/:id", requireStaff, asyncRoute(async (req, res) => {
  const id = Number(req.params.id);

  const booking = await pool.query(`
    SELECT b.id, c.full_name, c.phone
    FROM bookings b
    JOIN clients c ON c.id=b.client_id
    WHERE b.id=$1 AND b.status='hired'
  `, [id]);

  if (!booking.rowCount) {
    return res.status(404).send("Active hire not found.");
  }

  const items = await pool.query(`
    SELECT
      bi.id,
      e.name,
      bi.quantity,
      bi.returned_quantity,
      bi.quantity-bi.returned_quantity AS outstanding
    FROM booking_items bi
    JOIN equipment e ON e.id=bi.equipment_id
    WHERE bi.booking_id=$1
  `, [id]);

  res.render("return-equipment", {
    user: currentUser(req),
    booking: booking.rows[0],
    items: items.rows
  });
}));

app.post("/staff/returns/:id", requireStaff, asyncRoute(async (req, res) => {
  const bookingId = Number(req.params.id);
  const itemIds = Array.isArray(req.body.item_id)
    ? req.body.item_id
    : [req.body.item_id];

  const quantities = Array.isArray(req.body.return_quantity)
    ? req.body.return_quantity
    : [req.body.return_quantity];

  if (!validPositiveNumber(bookingId) ||
      itemIds.length !== quantities.length) {
    return res.status(400).send("Invalid return information.");
  }

  const client = await pool.connect();

  try {
    await client.query("BEGIN");

    const booking = await client.query(`
      SELECT id FROM bookings
      WHERE id=$1 AND status='hired'
      FOR UPDATE
    `, [bookingId]);

    if (!booking.rowCount) throw new Error("Hire not found.");

    for (let i = 0; i < itemIds.length; i++) {
      const itemId = Number(itemIds[i]);
      const qty = Number(quantities[i]);

      if (!validPositiveNumber(itemId) ||
          !validPositiveNumber(qty)) {
        throw new Error("Return quantities must be positive.");
      }

      const item = await client.query(`
        SELECT * FROM booking_items
        WHERE id=$1 AND booking_id=$2
        FOR UPDATE
      `, [itemId, bookingId]);

      if (!item.rowCount) throw new Error("Invalid equipment record.");

      const outstanding =
        Number(item.rows[0].quantity) -
        Number(item.rows[0].returned_quantity);

      if (qty > outstanding) {
        throw new Error("Returned quantity exceeds outstanding quantity.");
      }

      await client.query(`
        UPDATE booking_items
        SET returned_quantity=returned_quantity+$1
        WHERE id=$2
      `, [qty, itemId]);

      await client.query(`
        INSERT INTO returns
        (booking_id, booking_item_id, quantity, returned_by)
        VALUES ($1,$2,$3,$4)
      `, [bookingId, itemId, qty, currentUser(req).id]);
    }

    const remaining = await client.query(`
      SELECT COUNT(*) AS count
      FROM booking_items
      WHERE booking_id=$1
        AND returned_quantity < quantity
    `, [bookingId]);

    if (Number(remaining.rows[0].count) === 0) {
      await client.query(`
        UPDATE bookings SET status='closed'
        WHERE id=$1
      `, [bookingId]);
    }

    await client.query("COMMIT");
    res.redirect("/staff");
  } catch (error) {
    await client.query("ROLLBACK");
    res.status(400).send(error.message);
  } finally {
    client.release();
  }
}));

/* ---------------- CASH PAYMENTS ---------------- */

app.post("/staff/booking/:id/payment", requireStaff, asyncRoute(async (req, res) => {
  const bookingId = Number(req.params.id);
  const amount = Number(req.body.amount);

  if (!validPositiveNumber(bookingId) ||
      !Number.isFinite(amount) || amount <= 0) {
    return res.status(400).send("Enter a valid payment amount.");
  }

  const client = await pool.connect();

  try {
    await client.query("BEGIN");

    const booking = await client.query(`
      SELECT id FROM bookings
      WHERE id=$1 AND status IN ('booked','hired','closed')
      FOR UPDATE
    `, [bookingId]);

    if (!booking.rowCount) throw new Error("Booking not found.");

    const financial = await client.query(`
      SELECT
        COALESCE((
          SELECT SUM(line_total)
          FROM booking_items WHERE booking_id=$1
        ),0) AS total,
        COALESCE((
          SELECT SUM(amount)
          FROM payments WHERE booking_id=$1
        ),0) AS paid
    `, [bookingId]);

    const balance =
      money(financial.rows[0].total) -
      money(financial.rows[0].paid);

    if (amount > balance) {
      throw new Error(`Payment exceeds outstanding balance of UGX ${balance}.`);
    }

    await client.query(`
      INSERT INTO payments
      (booking_id, amount, received_by, notes)
      VALUES ($1,$2,$3,$4)
    `, [
      bookingId,
      amount,
      currentUser(req).id,
      String(req.body.notes || "")
    ]);

    await client.query("COMMIT");
    res.redirect("/staff");
  } catch (error) {
    await client.query("ROLLBACK");
    res.status(400).send(error.message);
  } finally {
    client.release();
  }
}));

/* ---------------- ADMIN CLIENT RECORDS ---------------- */


app.get("/admin/clients", requireAdmin, asyncRoute(async (req, res) => {
  const result = await pool.query(`
    SELECT
      c.*,
      COALESCE((
        SELECT SUM(line_total)
        FROM booking_items bi
        JOIN bookings b ON b.id=bi.booking_id
        WHERE b.client_id=c.id
      ),0) AS total_charge,
      COALESCE((
        SELECT SUM(p.amount)
        FROM payments p
        JOIN bookings b ON b.id=p.booking_id
        WHERE b.client_id=c.id
      ),0) AS total_paid
    FROM clients c
    ORDER BY c.created_at DESC
  `);

  res.render("clients", {
    user: currentUser(req),
    clients: result.rows
  });
}));

/* ---------------- ADMIN HIRING RECORDS ---------------- */

app.get("/admin/bookings", requireAdmin, asyncRoute(async (req, res) => {
  const result = await pool.query(`
    SELECT
      b.*,
      c.full_name,
      c.phone,
      c.destination,
      u.full_name AS staff_name,
      COALESCE((
        SELECT SUM(line_total)
        FROM booking_items WHERE booking_id=b.id
      ),0) AS total_charge,
      COALESCE((
        SELECT SUM(amount)
        FROM payments WHERE booking_id=b.id
      ),0) AS paid
    FROM bookings b
    JOIN clients c ON c.id=b.client_id
    LEFT JOIN users u ON u.id=b.created_by
    ORDER BY b.created_at DESC
  `);

  res.render("bookings", {
    user: currentUser(req),
    bookings: result.rows
  });
}));

/* ---------------- ADMIN RETURN HISTORY ---------------- */


app.get("/admin/returns", requireAdmin, asyncRoute(async (req, res) => {
  const result = await pool.query(`
    SELECT
      r.*,
      c.full_name AS client_name,
      e.name AS equipment_name,
      u.full_name AS staff_name
    FROM returns r
    JOIN bookings b ON b.id=r.booking_id
    JOIN clients c ON c.id=b.client_id
    JOIN booking_items bi ON bi.id=r.booking_item_id
    JOIN equipment e ON e.id=bi.equipment_id
    LEFT JOIN users u ON u.id=r.returned_by
    ORDER BY r.returned_at DESC
  `);

  res.render("returns", {
    user: currentUser(req),
    records: result.rows
  });
}));

/* ---------------- ADMIN PAYMENTS ---------------- */

app.get("/admin/payments", requireAdmin, asyncRoute(async (req, res) => {
  const result = await pool.query(`
    SELECT
      p.*,
      c.full_name AS client_name,
      c.phone,
      u.full_name AS staff_name
    FROM payments p
    JOIN bookings b ON b.id=p.booking_id
    JOIN clients c ON c.id=b.client_id
    LEFT JOIN users u ON u.id=p.received_by
    ORDER BY p.paid_at DESC
  `);

  res.render("payments", {
    user: currentUser(req),
    records: result.rows
  });
}));

/* ---------------- EXPENSES AND PROFIT/LOSS ---------------- */

app.get("/admin/expenses", requireAdmin, asyncRoute(async (req, res) => {
  const result = await pool.query(`
    SELECT e.*, u.full_name AS staff_name
    FROM expenses e
    LEFT JOIN users u ON u.id=e.recorded_by
    ORDER BY expense_date DESC, e.id DESC
  `);

  res.render("expenses", {
    user: currentUser(req),
    expenses: result.rows
  });
}));

app.post("/admin/expenses", requireAdmin, asyncRoute(async (req, res) => {
  const { description, amount, expense_date } = req.body;

  if (!description || !Number.isFinite(Number(amount)) ||
      Number(amount) <= 0 ||
      (expense_date && !validDate(expense_date))) {
    return res.status(400).send("Enter valid expense details.");
  }

  await pool.query(`
    INSERT INTO expenses
    (description, amount, expense_date, recorded_by)
    VALUES ($1,$2,COALESCE($3::date,CURRENT_DATE),$4)
  `, [
    String(description).trim(),
    Number(amount),
    expense_date || null,
    currentUser(req).id
  ]);

  res.redirect("/admin/expenses");
}));

app.get("/admin/reports", requireAdmin, asyncRoute(async (req, res) => {
  const [charges, payments, expenses, outstanding, returns] =
    await Promise.all([
      pool.query(`
        SELECT COALESCE(SUM(line_total),0) AS total
        FROM booking_items bi
        JOIN bookings b ON b.id=bi.booking_id
        WHERE b.status <> 'cancelled'
      `),
      pool.query(`
        SELECT COALESCE(SUM(amount),0) AS total FROM payments
      `),
      pool.query(`
        SELECT COALESCE(SUM(amount),0) AS total FROM expenses
      `),
      pool.query(`
        SELECT COALESCE(SUM(balance),0) AS total
        FROM (
          SELECT
            b.id,
            GREATEST(
              COALESCE((
                SELECT SUM(line_total)
                FROM booking_items WHERE booking_id=b.id
              ),0) -
              COALESCE((
                SELECT SUM(amount)
                FROM payments WHERE booking_id=b.id
              ),0),
              0
            ) AS balance
          FROM bookings b
          WHERE b.status <> 'cancelled'
        ) x
      `),
      pool.query(`
        SELECT
          COALESCE(SUM(quantity),0) AS returned_quantity
        FROM returns
      `)
    ]);

  const totalCharges = money(charges.rows[0].total);
  const totalPayments = money(payments.rows[0].total);
  const totalExpenses = money(expenses.rows[0].total);

  res.render("reports", {
    user: currentUser(req),
    report: {
      totalCharges,
      totalPayments,
      totalExpenses,
      outstanding: money(outstanding.rows[0].total),
      cashProfitLoss: totalPayments - totalExpenses,
      returnedQuantity: Number(returns.rows[0].returned_quantity)
    }
  });
}));

/* ---------------- ERROR HANDLING ---------------- */


app.use((req, res) => {
  res.status(404).send("The requested page could not be found.");
});

app.use((error, req, res, next) => {
  console.error("Application error:", error);

  if (res.headersSent) return next(error);

  res.status(500).send(
    process.env.NODE_ENV === "production"
      ? "An unexpected error occurred. Please contact the administrator."
      : error.message
  );
});

/* ---------------- START SERVER ---------------- */

async function start() {
  await initialiseDatabase();

  const port = Number(process.env.PORT || 3000);

  app.listen(port, "0.0.0.0", () => {
    console.log(`JOROB system running on port ${port}`);
  });
}

start().catch(error => {
  console.error("Unable to start application:", error);
  process.exit(1);
});
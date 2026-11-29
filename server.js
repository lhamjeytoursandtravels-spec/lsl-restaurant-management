require("dotenv").config();
const express = require("express");
const session = require("express-session");
const SQLiteStore = require("connect-sqlite3")(session);
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const bcrypt = require("bcryptjs");
const Database = require("better-sqlite3");
const fs = require("fs");
const path = require("path");

const app = express();
const PORT = Number(process.env.PORT || 3000);
const dbFile = path.resolve(process.env.DATABASE_FILE || "./data/lsl.sqlite");
fs.mkdirSync(path.dirname(dbFile), { recursive: true });
const db = new Database(dbFile);
db.pragma("journal_mode = WAL");
db.pragma("foreign_keys = ON");

db.exec(`
CREATE TABLE IF NOT EXISTS restaurants (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 name TEXT NOT NULL,
 slug TEXT NOT NULL UNIQUE,
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS users (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 restaurant_id INTEGER REFERENCES restaurants(id),
 name TEXT NOT NULL,
 email TEXT NOT NULL UNIQUE,
 password_hash TEXT NOT NULL,
 role TEXT NOT NULL CHECK(role IN ('superadmin','admin','waiter','cashier')),
 active INTEGER NOT NULL DEFAULT 1,
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS menu_items (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 restaurant_id INTEGER NOT NULL REFERENCES restaurants(id),
 category TEXT NOT NULL,
 name TEXT NOT NULL,
 description TEXT DEFAULT '',
 price_paise INTEGER NOT NULL CHECK(price_paise >= 0),
 available INTEGER NOT NULL DEFAULT 1,
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
 updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS restaurant_settings (
 restaurant_id INTEGER PRIMARY KEY REFERENCES restaurants(id),
 wifi_name TEXT DEFAULT '',
 wifi_password TEXT DEFAULT '',
 updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS dining_tables (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 restaurant_id INTEGER NOT NULL REFERENCES restaurants(id),
 label TEXT NOT NULL,
 active INTEGER NOT NULL DEFAULT 1,
 qr_token TEXT NOT NULL UNIQUE,
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
 UNIQUE(restaurant_id, label)
);
CREATE TABLE IF NOT EXISTS day_closings (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 restaurant_id INTEGER NOT NULL REFERENCES restaurants(id),
 cashier_id INTEGER NOT NULL REFERENCES users(id),
 business_date TEXT NOT NULL,
 opening_cash_paise INTEGER NOT NULL,
 cash_sales_paise INTEGER NOT NULL,
 digital_sales_paise INTEGER NOT NULL,
 expenses_paise INTEGER NOT NULL,
 refunds_paise INTEGER NOT NULL,
 expected_cash_paise INTEGER NOT NULL,
 actual_cash_paise INTEGER NOT NULL,
 difference_paise INTEGER NOT NULL,
 note TEXT DEFAULT '',
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS audit_log (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 restaurant_id INTEGER,
 user_id INTEGER,
 action TEXT NOT NULL,
 detail TEXT DEFAULT '',
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
`);

function audit(restaurantId, userId, action, detail = "") {
  db.prepare("INSERT INTO audit_log (restaurant_id,user_id,action,detail) VALUES (?,?,?,?)")
    .run(restaurantId || null, userId || null, action, detail);
}

async function bootstrap() {
  const email = (process.env.BOOTSTRAP_SUPERADMIN_EMAIL || "").trim().toLowerCase();
  const password = process.env.BOOTSTRAP_SUPERADMIN_PASSWORD || "";
  if (!email || !password || db.prepare("SELECT id FROM users WHERE role='superadmin' LIMIT 1").get()) return;
  const hash = await bcrypt.hash(password, 12);
  db.prepare("INSERT INTO users (restaurant_id,name,email,password_hash,role) VALUES (NULL,?,?,?,'superadmin')")
    .run("LSL Super Admin", email, hash);
  console.log(`Bootstrap superadmin created: ${email}`);
}

app.disable("x-powered-by");
app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: "200kb" }));
app.use(express.urlencoded({ extended: false }));
app.use(session({
  store: new SQLiteStore({ db: "sessions.sqlite", dir: path.dirname(dbFile) }),
  secret: process.env.SESSION_SECRET || "development-only-change-me",
  resave: false,
  saveUninitialized: false,
  cookie: {
    httpOnly: true,
    sameSite: "lax",
    secure: process.env.NODE_ENV === "production",
    maxAge: 8 * 60 * 60 * 1000
  }
}));
app.use("/api/login", rateLimit({ windowMs: 15 * 60 * 1000, limit: 10, standardHeaders: true, legacyHeaders: false }));
app.use(express.static(path.join(__dirname, "public")));

function requireAuth(req, res, next) {
  if (!req.session.user) return res.status(401).json({ error: "Please log in." });
  next();
}
function requireRole(...roles) {
  return (req, res, next) => {
    if (!req.session.user || !roles.includes(req.session.user.role)) return res.status(403).json({ error: "Not permitted." });
    next();
  };
}
function tenantId(req) { return req.session.user.restaurant_id; }
function requireTenantAdmin(req, res, next) {
  if (!req.session.user || !["admin", "superadmin"].includes(req.session.user.role)) return res.status(403).json({ error: "Admin access required." });
  if (req.session.user.role === "admin" && !tenantId(req)) return res.status(403).json({ error: "Restaurant account missing." });
  next();
}
function validText(v, max=120) { return typeof v === "string" && v.trim().length > 0 && v.trim().length <= max; }

app.post("/api/login", async (req, res) => {
  const email = String(req.body.email || "").trim().toLowerCase();
  const password = String(req.body.password || "");
  const user = db.prepare("SELECT id,restaurant_id,name,email,password_hash,role,active FROM users WHERE email=?").get(email);
  if (!user || !user.active || !(await bcrypt.compare(password, user.password_hash))) return res.status(401).json({ error: "Invalid email or password." });
  req.session.regenerate(err => {
    if (err) return res.status(500).json({ error: "Could not start session." });
    req.session.user = { id:user.id, restaurant_id:user.restaurant_id, name:user.name, email:user.email, role:user.role };
    audit(user.restaurant_id, user.id, "login");
    res.json({ user: req.session.user });
  });
});
app.post("/api/logout", requireAuth, (req,res) => req.session.destroy(() => res.json({ ok:true })));
app.get("/api/me", (req,res) => res.json({ user:req.session.user || null }));

// Super Admin: create and list restaurant tenants.
app.get("/api/restaurants", requireAuth, requireRole("superadmin"), (req,res) => {
  res.json(db.prepare("SELECT id,name,slug,created_at FROM restaurants ORDER BY id DESC").all());
});
app.post("/api/restaurants", requireAuth, requireRole("superadmin"), async (req,res) => {
  const { name, slug, adminName, adminEmail, adminPassword } = req.body || {};
  if (!validText(name,100) || !/^[a-z0-9-]{3,50}$/.test(slug || "") || !validText(adminName,100) ||
      !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(adminEmail || "") || typeof adminPassword !== "string" || adminPassword.length < 12) {
    return res.status(400).json({ error: "Provide a restaurant name, valid slug, admin details and a password of at least 12 characters." });
  }
  try {
    const hash = await bcrypt.hash(adminPassword,12);
    const create = db.transaction(() => {
      const r = db.prepare("INSERT INTO restaurants(name,slug) VALUES(?,?)").run(name.trim(),slug);
      db.prepare("INSERT INTO restaurant_settings(restaurant_id) VALUES(?)").run(r.lastInsertRowid);
      db.prepare("INSERT INTO users(restaurant_id,name,email,password_hash,role) VALUES(?,?,?,?, 'admin')")
        .run(r.lastInsertRowid,adminName.trim(),adminEmail.trim().toLowerCase(),hash);
      audit(null,req.session.user.id,"restaurant_created",`restaurant_id=${r.lastInsertRowid}`);
      return r.lastInsertRowid;
    });
    res.status(201).json({ id:create() });
  } catch(e) {
    res.status(409).json({ error: "Restaurant slug or admin email already exists." });
  }
});

// Restaurant-scoped menu. A tenant ID is always taken from the authenticated session.
app.get("/api/menu", requireAuth, (req,res) => {
  if (req.session.user.role === "superadmin") return res.status(400).json({ error:"Select a restaurant context in the Super Admin portal." });
  res.json(db.prepare("SELECT id,category,name,description,price_paise,available FROM menu_items WHERE restaurant_id=? ORDER BY category,name").all(tenantId(req)));
});
app.post("/api/menu", requireAuth, requireTenantAdmin, (req,res) => {
  const { category,name,description="",price } = req.body || {};
  const pricePaise = Math.round(Number(price) * 100);
  if (!validText(category,60) || !validText(name,100) || !Number.isFinite(pricePaise) || pricePaise < 0 || pricePaise > 100000000) return res.status(400).json({error:"Check category, item name and price."});
  const id = db.prepare("INSERT INTO menu_items(restaurant_id,category,name,description,price_paise) VALUES(?,?,?,?,?)")
    .run(tenantId(req),category.trim(),name.trim(),String(description).slice(0,500),pricePaise).lastInsertRowid;
  audit(tenantId(req),req.session.user.id,"menu_item_created",`item_id=${id}`);
  res.status(201).json({id});
});
app.patch("/api/menu/:id", requireAuth, requireTenantAdmin, (req,res) => {
  const item = db.prepare("SELECT id FROM menu_items WHERE id=? AND restaurant_id=?").get(Number(req.params.id),tenantId(req));
  if (!item) return res.status(404).json({error:"Menu item not found."});
  const fields = [];
  const values = [];
  if (req.body.name !== undefined) { if (!validText(req.body.name,100)) return res.status(400).json({error:"Invalid name."}); fields.push("name=?"); values.push(req.body.name.trim()); }
  if (req.body.category !== undefined) { if (!validText(req.body.category,60)) return res.status(400).json({error:"Invalid category."}); fields.push("category=?"); values.push(req.body.category.trim()); }
  if (req.body.price !== undefined) { const p=Math.round(Number(req.body.price)*100); if (!Number.isFinite(p)||p<0) return res.status(400).json({error:"Invalid price."}); fields.push("price_paise=?"); values.push(p); }
  if (req.body.available !== undefined) { fields.push("available=?"); values.push(req.body.available ? 1 : 0); }
  if (!fields.length) return res.status(400).json({error:"No supported changes supplied."});
  fields.push("updated_at=CURRENT_TIMESTAMP");
  db.prepare(`UPDATE menu_items SET ${fields.join(",")} WHERE id=? AND restaurant_id=?`).run(...values,item.id,tenantId(req));
  audit(tenantId(req),req.session.user.id,"menu_item_updated",`item_id=${item.id}`);
  res.json({ok:true});
});
app.delete("/api/menu/:id", requireAuth, requireTenantAdmin, (req,res) => {
  const result = db.prepare("DELETE FROM menu_items WHERE id=? AND restaurant_id=?").run(Number(req.params.id),tenantId(req));
  if (!result.changes) return res.status(404).json({error:"Menu item not found."});
  audit(tenantId(req),req.session.user.id,"menu_item_deleted",`item_id=${req.params.id}`);
  res.json({ok:true});
});

// Wi-Fi settings are visible only to the authenticated restaurant admin for now.
app.get("/api/settings", requireAuth, requireRole("admin"), (req,res) => {
  const row = db.prepare("SELECT wifi_name,wifi_password FROM restaurant_settings WHERE restaurant_id=?").get(tenantId(req));
  res.json(row || {wifi_name:"",wifi_password:""});
});
app.put("/api/settings", requireAuth, requireRole("admin"), (req,res) => {
  const {wifi_name="",wifi_password=""}=req.body||{};
  if (String(wifi_name).length>100 || String(wifi_password).length>200) return res.status(400).json({error:"Wi-Fi details are too long."});
  db.prepare("UPDATE restaurant_settings SET wifi_name=?,wifi_password=?,updated_at=CURRENT_TIMESTAMP WHERE restaurant_id=?")
    .run(String(wifi_name),String(wifi_password),tenantId(req));
  audit(tenantId(req),req.session.user.id,"wifi_settings_updated");
  res.json({ok:true});
});

// Cashier shift close: append-only record, with server-side cash calculation.
app.post("/api/day-close", requireAuth, requireRole("cashier","admin"), (req,res) => {
  const b=req.body||{};
  const vals=["openingCash","cashSales","digitalSales","expenses","refunds","actualCash"].map(k=>Math.round(Number(b[k])*100));
  if (vals.some(v=>!Number.isFinite(v)||v<0||v>100000000000)) return res.status(400).json({error:"Enter valid non-negative amounts."});
  const [opening,cash,digital,expenses,refunds,actual]=vals;
  const expected=opening+cash-expenses-refunds;
  const date = new Date().toISOString().slice(0,10);
  const result=db.prepare(`INSERT INTO day_closings
    (restaurant_id,cashier_id,business_date,opening_cash_paise,cash_sales_paise,digital_sales_paise,expenses_paise,refunds_paise,expected_cash_paise,actual_cash_paise,difference_paise,note)
    VALUES(?,?,?,?,?,?,?,?,?,?,?,?)`).run(tenantId(req),req.session.user.id,date,opening,cash,digital,expenses,refunds,expected,actual,actual-expected,String(b.note||"").slice(0,500));
  audit(tenantId(req),req.session.user.id,"cashier_shift_closed",`closing_id=${result.lastInsertRowid}`);
  res.status(201).json({id:result.lastInsertRowid,expectedCash:expected/100,difference:(actual-expected)/100});
});
app.get("/api/day-close", requireAuth, requireRole("admin","cashier"), (req,res) => {
  const rows=db.prepare(`SELECT d.id,d.business_date,d.opening_cash_paise,d.cash_sales_paise,d.digital_sales_paise,d.expenses_paise,d.refunds_paise,d.expected_cash_paise,d.actual_cash_paise,d.difference_paise,d.created_at,u.name cashier
    FROM day_closings d JOIN users u ON u.id=d.cashier_id WHERE d.restaurant_id=? ORDER BY d.id DESC LIMIT 100`).all(tenantId(req));
  res.json(rows);
});

app.get("/health", (_req,res)=>res.json({ok:true,service:"LSL Restaurant Management"}));
app.get("*", (req,res)=>res.sendFile(path.join(__dirname,"public","index.html")));

bootstrap().then(()=>app.listen(PORT,()=>console.log(`LSL running on port ${PORT}`))).catch(err=>{console.error(err);process.exit(1);});

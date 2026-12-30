const express = require("express");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const bcrypt = require("bcryptjs");
const Database = require("better-sqlite3");
const crypto = require("crypto");
const path = require("path");

const app = express();
const PORT = Number(process.env.PORT || 3000);
const SESSION_SECRET = process.env.SESSION_SECRET;

if (!SESSION_SECRET || SESSION_SECRET.length < 32) {
  console.error("Set SESSION_SECRET to a random value of at least 32 characters.");
  process.exit(1);
}
if (!process.env.ADMIN_PHONE || !process.env.ADMIN_PASSWORD) {
  console.error("Set ADMIN_PHONE and ADMIN_PASSWORD before starting.");
  process.exit(1);
}

app.disable("x-powered-by");
app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: "20kb" }));
app.use(express.urlencoded({ extended: false, limit: "20kb" }));

// A small SQLite database is suitable for a starter/single-server deployment.
const fs = require("fs");
fs.mkdirSync(path.join(__dirname, "data"), { recursive: true });
const db = new Database(path.join(__dirname, "data", "amin-social.sqlite"));
db.pragma("journal_mode = WAL");
db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    phone TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    display_name TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'member',
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
  );
  CREATE TABLE IF NOT EXISTS posts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id),
    body TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
  );
  CREATE TABLE IF NOT EXISTS likes (
    user_id INTEGER NOT NULL REFERENCES users(id),
    post_id INTEGER NOT NULL REFERENCES posts(id) ON DELETE CASCADE,
    PRIMARY KEY(user_id, post_id)
  );
  CREATE TABLE IF NOT EXISTS comments (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id),
    post_id INTEGER NOT NULL REFERENCES posts(id) ON DELETE CASCADE,
    body TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
  );
`);

const adminPhone = process.env.ADMIN_PHONE.trim();
const existingAdmin = db.prepare("SELECT id FROM users WHERE phone = ?").get(adminPhone);
if (!existingAdmin) {
  const hash = bcrypt.hashSync(process.env.ADMIN_PASSWORD, 12);
  db.prepare("INSERT INTO users(phone,password_hash,display_name,role) VALUES(?,?,?, 'admin')")
    .run(adminPhone, hash, "Amin Telecom Admin");
  console.log("Initial admin account created.");
} else {
  db.prepare("UPDATE users SET role='admin' WHERE phone=?").run(adminPhone);
}

// In-memory sessions are for local testing only. Use a persistent, secure session
// store (Redis/database) and HTTPS when deploying publicly.
const sessions = new Map();
const SESSION_TTL = 1000 * 60 * 60 * 24 * 7;
app.use((req, res, next) => {
  const sid = req.headers.cookie?.split(";").map(x => x.trim())
    .find(x => x.startsWith("amin.sid="))?.slice("amin.sid=".length);
  const entry = sid && sessions.get(sid);
  if (entry && entry.expires > Date.now()) {
    req.user = db.prepare("SELECT id, phone, display_name, role FROM users WHERE id=?").get(entry.userId);
    entry.expires = Date.now() + SESSION_TTL;
  } else if (sid) {
    sessions.delete(sid);
  }
  req.sessionId = sid;
  next();
});

const authLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 10,
  standardHeaders: "draft-7", legacyHeaders: false,
  message: { error: "অনেকবার চেষ্টা হয়েছে। ১৫ মিনিট পরে আবার চেষ্টা করুন।" } });

function requireAuth(req, res, next) {
  if (!req.user) return res.status(401).json({ error: "আগে লগইন করুন।" });
  next();
}
function cleanPhone(v) { return String(v || "").replace(/[^\d+]/g, "").slice(0, 20); }
function validPassword(v) { return typeof v === "string" && v.length >= 10 && v.length <= 200; }

app.get("/api/me", (req, res) => res.json({ user: req.user || null }));
app.post("/api/register", authLimiter, (req, res) => {
  const phone = cleanPhone(req.body.phone);
  const name = String(req.body.name || "").trim().slice(0, 60);
  const password = req.body.password;
  if (!/^(\+?\d{8,15})$/.test(phone) || name.length < 2 || !validPassword(password))
    return res.status(400).json({ error: "সঠিক মোবাইল নম্বর, নাম এবং কমপক্ষে ১০ অক্ষরের পাসওয়ার্ড দিন।" });
  if (phone === adminPhone) return res.status(400).json({ error: "এই নম্বরটি অ্যাডমিনের জন্য সংরক্ষিত।" });
  try {
    const hash = bcrypt.hashSync(password, 12);
    const result = db.prepare("INSERT INTO users(phone,password_hash,display_name) VALUES(?,?,?)")
      .run(phone, hash, name);
    const sid = crypto.randomBytes(32).toString("hex");
    sessions.set(sid, { userId: Number(result.lastInsertRowid), expires: Date.now() + SESSION_TTL });
    res.setHeader("Set-Cookie", `amin.sid=${sid}; HttpOnly; SameSite=Lax; Path=/; Max-Age=604800`);
    res.json({ ok: true });
  } catch {
    res.status(409).json({ error: "এই মোবাইল নম্বরে ইতিমধ্যে অ্যাকাউন্ট আছে।" });
  }
});
app.post("/api/login", authLimiter, (req, res) => {
  const phone = cleanPhone(req.body.phone);
  const user = db.prepare("SELECT * FROM users WHERE phone=?").get(phone);
  if (!user || !bcrypt.compareSync(String(req.body.password || ""), user.password_hash))
    return res.status(401).json({ error: "মোবাইল নম্বর অথবা পাসওয়ার্ড সঠিক নয়।" });
  const sid = crypto.randomBytes(32).toString("hex");
  sessions.set(sid, { userId: user.id, expires: Date.now() + SESSION_TTL });
  res.setHeader("Set-Cookie", `amin.sid=${sid}; HttpOnly; SameSite=Lax; Path=/; Max-Age=604800`);
  res.json({ ok: true });
});
app.post("/api/logout", (req, res) => {
  if (req.sessionId) sessions.delete(req.sessionId);
  res.setHeader("Set-Cookie", "amin.sid=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0");
  res.json({ ok: true });
});
app.get("/api/posts", (req, res) => {
  const rows = db.prepare(`
    SELECT p.id,p.body,p.created_at,u.display_name,
      (SELECT COUNT(*) FROM likes l WHERE l.post_id=p.id) AS likes,
      EXISTS(SELECT 1 FROM likes l WHERE l.post_id=p.id AND l.user_id=?) AS liked,
      (SELECT COUNT(*) FROM comments c WHERE c.post_id=p.id) AS comments
    FROM posts p JOIN users u ON u.id=p.user_id
    ORDER BY p.id DESC LIMIT 100`).all(req.user?.id || 0);
  res.json({ posts: rows });
});
app.post("/api/posts", requireAuth, (req, res) => {
  const body = String(req.body.body || "").trim();
  if (!body || body.length > 2000) return res.status(400).json({ error: "পোস্ট ১–২০০০ অক্ষরের মধ্যে লিখুন।" });
  db.prepare("INSERT INTO posts(user_id,body) VALUES(?,?)").run(req.user.id, body);
  res.json({ ok: true });
});
app.post("/api/posts/:id/like", requireAuth, (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isInteger(id) || !db.prepare("SELECT id FROM posts WHERE id=?").get(id))
    return res.status(404).json({ error: "পোস্ট পাওয়া যায়নি।" });
  const found = db.prepare("SELECT 1 FROM likes WHERE user_id=? AND post_id=?").get(req.user.id, id);
  if (found) db.prepare("DELETE FROM likes WHERE user_id=? AND post_id=?").run(req.user.id, id);
  else db.prepare("INSERT INTO likes(user_id,post_id) VALUES(?,?)").run(req.user.id, id);
  res.json({ ok: true });
});
app.get("/api/posts/:id/comments", (req, res) => {
  const id = Number(req.params.id);
  const comments = db.prepare(`SELECT c.id,c.body,c.created_at,u.display_name
    FROM comments c JOIN users u ON u.id=c.user_id WHERE c.post_id=? ORDER BY c.id ASC LIMIT 100`).all(id);
  res.json({ comments });
});
app.post("/api/posts/:id/comments", requireAuth, (req, res) => {
  const id = Number(req.params.id);
  const body = String(req.body.body || "").trim();
  if (!db.prepare("SELECT id FROM posts WHERE id=?").get(id) || !body || body.length > 500)
    return res.status(400).json({ error: "মন্তব্যটি সঠিক নয়।" });
  db.prepare("INSERT INTO comments(user_id,post_id,body) VALUES(?,?,?)").run(req.user.id,id,body);
  res.json({ ok: true });
});
app.get("/api/admin/summary", requireAuth, (req, res) => {
  if (req.user.role !== "admin") return res.sendStatus(403);
  res.json({
    members: db.prepare("SELECT COUNT(*) n FROM users").get().n,
    posts: db.prepare("SELECT COUNT(*) n FROM posts").get().n
  });
});
app.use(express.static(path.join(__dirname, "public")));
app.listen(PORT, () => console.log(`Amin Social running on http://localhost:${PORT}`));

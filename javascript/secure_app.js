const crypto = require("crypto");
const express = require("express");
const session = require("express-session");
const sqlite3 = require("sqlite3");

const app = express();
app.use(express.urlencoded({ extended: false }));
app.use(
  session({
    secret: process.env.SESSION_SECRET || crypto.randomBytes(32).toString("hex"),
    resave: false,
    saveUninitialized: false,
    cookie: {
      httpOnly: true,
      sameSite: "lax",
      secure: true,
      path: "/",
      expires: new Date(Date.now() + 24 * 60 * 60 * 1000),
    },
  })
);

const db = new sqlite3.Database("users.db");
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

function requireAuth(req, res, next) {
  if (!req.session || !req.session.userId) {
    return res.status(401).json({ error: "Unauthorized" });
  }
  return next();
}

function requireAdmin(req, res, next) {
  if (!req.session || !req.session.userId) {
    return res.status(401).json({ error: "Unauthorized" });
  }
  if (req.session.role !== "admin") {
    return res.status(403).json({ error: "Forbidden" });
  }
  return next();
}

function verifyPassword(password, stored) {
  if (!stored || !stored.includes(":")) return false;
  const [salt, keyHex] = stored.split(":");
  const keyBuf = Buffer.from(keyHex, "hex");
  const derived = crypto.scryptSync(password, salt, keyBuf.length);
  return derived.length === keyBuf.length && crypto.timingSafeEqual(derived, keyBuf);
}

app.post("/login", (req, res) => {
  const username = typeof req.body.username === "string" ? req.body.username.trim() : "";
  const password = typeof req.body.password === "string" ? req.body.password : "";
  if (!username || !password) {
    return res.status(401).json({ error: "Invalid credentials" });
  }

  db.get(
    "SELECT id, username, password_hash, role FROM users WHERE username = ?",
    [username],
    (err, user) => {
      if (err) return res.status(500).json({ error: "Database error" });
      if (!user || !verifyPassword(password, user.password_hash)) {
        return res.status(401).json({ error: "Invalid credentials" });
      }
      req.session.regenerate((regenErr) => {
        if (regenErr) return res.status(500).json({ error: "Session error" });
        req.session.userId = user.id;
        req.session.role = user.role;
        return res.json({ message: "Logged in" });
      });
    }
  );
});

app.get("/profile", requireAuth, (req, res) => {
  const sessionUserId = req.session.userId;
  let targetId = sessionUserId;
  if (req.query.id !== undefined) {
    targetId = Number(req.query.id);
    if (!Number.isInteger(targetId) || targetId <= 0) {
      return res.status(400).json({ error: "Invalid user ID" });
    }
  }
  if (req.session.role !== "admin" && targetId !== sessionUserId) {
    return res.status(403).json({ error: "Forbidden" });
  }

  db.get(
    "SELECT id, username, email, role FROM users WHERE id = ?",
    [targetId],
    (err, user) => {
      if (err) return res.status(500).json({ error: "Database error" });
      if (!user) return res.status(404).json({ error: "User not found" });
      return res.json(user);
    }
  );
});

app.post("/update-email", requireAuth, (req, res) => {
  const email = typeof req.body.email === "string" ? req.body.email.trim().toLowerCase() : "";
  if (!email || email.length > 254 || !EMAIL_RE.test(email)) {
    return res.status(400).json({ error: "Invalid email address" });
  }

  db.run(
    "UPDATE users SET email = ? WHERE id = ?",
    [email, req.session.userId],
    function onRun(err) {
      if (err) return res.status(500).json({ error: "Database error" });
      if (this.changes === 0) return res.status(404).json({ error: "User not found" });
      return res.json({ message: "Email updated" });
    }
  );
});

app.post("/admin/delete-user", requireAdmin, (req, res) => {
  const targetId = Number(req.body.id);
  if (!Number.isInteger(targetId) || targetId <= 0) {
    return res.status(400).json({ error: "Invalid user ID" });
  }
  if (targetId === req.session.userId) {
    return res.status(400).json({ error: "Cannot delete active admin" });
  }

  db.run("DELETE FROM users WHERE id = ?", [targetId], function onDelete(err) {
    if (err) return res.status(500).json({ error: "Database error" });
    if (this.changes === 0) return res.status(404).json({ error: "User not found" });
    return res.json({ message: "Deleted" });
  });
});

app.listen(5000, "127.0.0.1");

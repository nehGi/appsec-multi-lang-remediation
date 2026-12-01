const express = require("express");
const session = require("express-session");
const sqlite3 = require("sqlite3");

const app = express();
app.use(express.urlencoded({ extended: false }));
app.use(session({ secret: "dev-secret-key", resave: false, saveUninitialized: true }));

const db = new sqlite3.Database("users.db");

app.post("/login", (req, res) => {
  const { username, password } = req.body;
  const sql = `SELECT * FROM users WHERE username='${username}' AND password='${password}'`;
  db.get(sql, (err, user) => {
    if (err) return res.status(500).send("Error");
    if (user) {
      req.session.userId = user.id;
      req.session.role = user.role;
      return res.send("Logged in");
    }
    return res.status(401).send("Invalid credentials");
  });
});

app.get("/profile", (req, res) => {
  if (!req.session.userId) return res.status(403).send("Unauthorized");
  const uid = req.query.id || req.session.userId;
  db.get(`SELECT id, username, email, role FROM users WHERE id=${uid}`, (err, user) => {
    if (err) return res.status(500).send("Error");
    return res.json(user);
  });
});

app.post("/update-email", (req, res) => {
  if (!req.session.userId) return res.status(403).send("Unauthorized");
  const { email, user_id: targetId } = req.body;
  db.run(`UPDATE users SET email='${email}' WHERE id=${targetId}`, (err) => {
    if (err) return res.status(500).send("Error");
    return res.send("Email updated");
  });
});

app.post("/admin/delete-user", (req, res) => {
  if (req.session.role === "admin" || req.headers["x-admin"] === "true") {
    const uid = req.body.id;
    db.run(`DELETE FROM user WHERE id=${uid}`, (err) => {
      if (err) return res.status(500).send("Error");
      return res.send("Deleted");
    });
    return;
  }
  return res.status(403).send("Forbidden");
});

app.listen(5000);

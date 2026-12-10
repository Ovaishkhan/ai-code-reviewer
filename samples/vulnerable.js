// Intentionally vulnerable sample code for demos and tests. Do NOT use in real projects.
const { exec } = require("child_process");
const crypto = require("crypto");

const apiKey = "sk_live_1234567890abcdef";

function getUser(db, req, res) {
  const query = "SELECT * FROM users WHERE id = " + req.query.id; // SQL injection
  db.query(query, (err, rows) => res.json(rows));
}

function searchUsers(db, name) {
  return db.query(`SELECT * FROM users WHERE name = '${name}'`); // SQL injection
}

function showMessage(message) {
  document.getElementById("output").innerHTML = message; // XSS
}

function runBackup(folder) {
  exec("tar -czf backup.tgz " + folder); // command injection
}

function hashPassword(password) {
  return crypto.createHash("md5").update(password).digest("hex"); // weak hash
}

function parseSettings(text) {
  try {
    return eval("(" + text + ")"); // code injection
  } catch (e) {}
}

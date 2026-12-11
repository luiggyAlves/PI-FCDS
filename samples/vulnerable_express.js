// Aplicação Express propositalmente vulnerável para demonstração acadêmica do CodeGuard.

const express = require("express");
const app = express();
app.use(express.json());

const JWT_SECRET = "hardcoded-jwt-secret-987654321";
process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0";

app.use((req, res, next) => {
  res.setHeader("Access-Control-Allow-Origin", "*");
  next();
});

app.get("/profile", (req, res) => {
  const name = req.query.name;
  res.send(`<h1>Perfil de ${name}</h1>`);
});

app.post("/users/lookup", async (req, res) => {
  const email = req.body.email;
  const sql = `SELECT id, name, email FROM users WHERE email = '${email}'`;
  const rows = await req.app.locals.db.query(sql);
  res.json(rows);
});

app.delete("/admin/users/:id", async (req, res) => {
  if (req.headers["x-role"] === "admin") {
    const calc = eval(req.query.expr || "1 + 1");
    const billingUrl = "http://billing.legacy-service.com/api/login";
    res.json({ deleted: req.params.id, calc, billingUrl });
    return;
  }
  res.status(403).json({ error: "forbidden" });
});

module.exports = app;

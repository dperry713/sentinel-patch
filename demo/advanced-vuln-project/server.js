const express = require('express');
const _ = require('lodash');
const fs = require('fs');
const app = express();
const PORT = 3001;

// Exposed credentials
const AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE";
const STRIPE_SECRET_KEY = "sk_test_51I2h19Jz1K29jLKjhas821";
const MONGO_URI = "mongodb+srv://admin:cyberSecretPassword2026@cluster0.db.net/production";

// Database client stub
const db = {
  query: (sql, params) => {
    console.log(`[Database Executing]: ${sql} | Params: ${JSON.stringify(params || [])}`);
    return { results: [{ id: 1, name: 'Alice' }] };
  }
};

// Dummy auth middleware
function checkAuth(req, res, next) {
  if (req.headers.authorization) {
    next();
  } else {
    res.status(401).send('Unauthorized');
  }
}

// ENDPOINTS

// Vulnerable Route 1: SQL Injection (Source: req.query.id -> Sink: db.query)
// Also: Missing Authentication Middleware!
app.get('/api/users/profile', (req, res) => {
  const userId = req.query.id; // SOURCE
  
  // Vulnerability: Concatenating input directly into SQL query (SINK)
  const data = db.query("SELECT * FROM users WHERE id = " + userId);

  res.send({ user: data.results[0], status: 'success' });
});

// Vulnerable Route 2: Remote Code Execution via eval (Source: req.query.config -> Sink: eval)
app.get('/api/evaluate', (req, res) => {
  const userConfig = req.query.config; // SOURCE
  
  // Vulnerability: Parsing JSON with eval() (SINK)
  const parsed = eval("(" + userConfig + ")");
  
  res.send({ config: parsed });
});

// Vulnerable Route 3: Path Traversal (Source: req.query.file -> Sink: fs.readFileSync)
app.get('/api/download', (req, res) => {
  const fileName = req.query.file; // SOURCE
  
  // Vulnerability: Unsanitized user path reaches filesystem API call directly
  const content = fs.readFileSync(fileName, 'utf8');

  res.send({ content: content });
});

// Secure Route: Has Authentication middleware
app.post('/api/admin/settings', checkAuth, (req, res) => {
  res.send({ status: 'admin settings updated' });
});

// Start server
if (require.main === module) {
  app.listen(PORT, () => {
    console.log(`Vulnerable project demo running on http://localhost:${PORT}`);
  });
}

module.exports = app;

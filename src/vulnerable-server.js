const express = require('express');
const crypto = require('crypto');
const sqlite3 = require('sqlite3').verbose();

const app = express();
app.use(express.json());

const PORT = 3000;
const db = new sqlite3.Database(':memory:');

const dbRun = (sql, params = []) =>
  new Promise((resolve, reject) => {
    db.run(sql, params, function (err) {
      if (err) reject(err);
      else resolve(this);
    });
  });

const dbGet = (sql, params = []) =>
  new Promise((resolve, reject) => {
    db.get(sql, params, (err, row) => {
      if (err) reject(err);
      else resolve(row);
    });
  });

const dbAll = (sql, params = []) =>
  new Promise((resolve, reject) => {
    db.all(sql, params, (err, rows) => {
      if (err) reject(err);
      else resolve(rows);
    });
  });

// FLAW 3 (VULNERABLE): Unsalted MD5
function hashPasswordMD5(password) {
  return crypto.createHash('md5').update(password).digest('hex');
}

// FLAW 3 (VULNERABLE): Predictable Math.random() PRNG
function generateWeakOTP() {
  return Math.floor(100000 + Math.random() * 900000).toString();
}

async function seedDatabase() {
  await dbRun(`CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT UNIQUE, password_hash TEXT, otp TEXT)`);
  await dbRun(`CREATE TABLE IF NOT EXISTS accounts (id INTEGER PRIMARY KEY, owner TEXT, balance REAL)`);
  await dbRun('DELETE FROM users');
  await dbRun('DELETE FROM accounts');

  const defaultHash = hashPasswordMD5('password123');
  await dbRun('INSERT INTO users (username, password_hash, otp) VALUES (?, ?, ?)', ['alice', defaultHash, generateWeakOTP()]);
  await dbRun('INSERT INTO users (username, password_hash, otp) VALUES (?, ?, ?)', ['bob', defaultHash, generateWeakOTP()]);
  await dbRun('INSERT INTO accounts (id, owner, balance) VALUES (?, ?, ?)', [1, 'alice', 500]);
  await dbRun('INSERT INTO accounts (id, owner, balance) VALUES (?, ?, ?)', [2, 'bob', 100]);
}

app.post('/api/v2/reset', async (req, res) => {
  await seedDatabase();
  const accounts = await dbAll('SELECT * FROM accounts ORDER BY id ASC');
  res.json({ message: 'Database reset complete', accounts });
});

app.get('/api/v2/accounts', async (req, res) => {
  const accounts = await dbAll('SELECT * FROM accounts ORDER BY id ASC');
  res.json({ accounts });
});

app.post('/api/v2/auth/register', async (req, res) => {
  const { username, password } = req.body;
  const passwordHash = hashPasswordMD5(password);
  const otp = generateWeakOTP();
  await dbRun('INSERT INTO users (username, password_hash, otp) VALUES (?, ?, ?)', [username, passwordHash, otp]);
  res.status(201).json({ message: 'User registered', username, stored_hash: passwordHash, algorithm: 'MD5 (no salt)' });
});

app.get('/api/v2/auth/otp', (req, res) => {
  const otp = generateWeakOTP();
  const samples = Array.from({ length: 10 }, () => generateWeakOTP());
  res.json({ otp, generator: 'Math.random() - NOT cryptographically secure', samples });
});

// FLAW 6 (VULNERABLE): Check-Then-Act (TOCTOU) Race Condition
app.post('/api/v2/transfer', async (req, res) => {
  const { from_id, to_id, amount } = req.body;
  const sender = await dbGet('SELECT * FROM accounts WHERE id = ?', [from_id]);
  if (!sender) return res.status(404).json({ error: 'Sender not found' });

  const balanceBefore = sender.balance;
  if (balanceBefore < amount) {
    return res.status(400).json({ error: 'Insufficient funds', balance: balanceBefore });
  }

  await new Promise((resolve) => setTimeout(resolve, 50));

  await dbRun('UPDATE accounts SET balance = balance - ? WHERE id = ?', [amount, from_id]);
  await dbRun('UPDATE accounts SET balance = balance + ? WHERE id = ?', [amount, to_id]);

  const updatedSender = await dbGet('SELECT balance FROM accounts WHERE id = ?', [from_id]);
  res.json({ status: 'SUCCESS', balance_before: balanceBefore, balance_after: updatedSender.balance });
});

seedDatabase().then(() => {
  app.listen(PORT, () => {
    console.log(`[DB] Seeded. alice=$500  bob=$100  password=password123`);
    console.log(`[VULNERABLE SERVER] http://localhost:${PORT}`);
    console.log(`  Flaw 3 BUG: Unsalted MD5 + Math.random() OTP`);
    console.log(`  Flaw 6 BUG: Non-atomic balance check (TOCTOU race condition)`);
  });
});

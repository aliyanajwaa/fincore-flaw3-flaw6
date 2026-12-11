const express = require('express');
const crypto = require('crypto');
const bcrypt = require('bcryptjs');
const sqlite3 = require('sqlite3').verbose();

const app = express();
app.use(express.json());

const PORT = 3001;
const BCRYPT_COST = 12;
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

// FLAW 3 FIX: Salted adaptive bcrypt (cost=12)
async function hashPasswordSecure(password) {
  const salt = await bcrypt.genSalt(BCRYPT_COST);
  return bcrypt.hash(password, salt);
}

// FLAW 3 FIX: Cryptographically Secure PRNG (CSPRNG)
function generateSecureOTP() {
  return crypto.randomInt(100000, 1000000).toString();
}

// FLAW 6 FIX: Serialized Mutex + BEGIN IMMEDIATE Atomic Transaction
let transferMutex = Promise.resolve();
function withTransferLock(fn) {
  const next = transferMutex.then(() => fn());
  transferMutex = next.catch(() => {});
  return next;
}

async function seedDatabase() {
  await dbRun(`CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT UNIQUE, password_hash TEXT, otp TEXT)`);
  await dbRun(`CREATE TABLE IF NOT EXISTS accounts (id INTEGER PRIMARY KEY, owner TEXT, balance REAL CHECK (balance >= 0))`);
  await dbRun('DELETE FROM users');
  await dbRun('DELETE FROM accounts');

  const defaultHash = await hashPasswordSecure('password123');
  await dbRun('INSERT INTO users (username, password_hash, otp) VALUES (?, ?, ?)', ['alice', defaultHash, generateSecureOTP()]);
  await dbRun('INSERT INTO users (username, password_hash, otp) VALUES (?, ?, ?)', ['bob', defaultHash, generateSecureOTP()]);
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
  const passwordHash = await hashPasswordSecure(password);
  const otp = generateSecureOTP();
  await dbRun('INSERT INTO users (username, password_hash, otp) VALUES (?, ?, ?)', [username, passwordHash, otp]);
  res.status(201).json({ message: 'User registered securely', username, algorithm: 'bcrypt (cost=12, salted)' });
});

app.get('/api/v2/auth/otp', (req, res) => {
  const otp = generateSecureOTP();
  const samples = Array.from({ length: 10 }, () => generateSecureOTP());
  res.json({ otp, generator: 'crypto.randomBytes() / crypto.randomInt() - cryptographically secure CSPRNG', samples });
});

app.post('/api/v2/transfer', async (req, res) => {
  const { from_id, to_id, amount } = req.body;
  try {
    const result = await withTransferLock(async () => {
      await dbRun('BEGIN IMMEDIATE');
      try {
        const sender = await dbGet('SELECT * FROM accounts WHERE id = ?', [from_id]);
        if (!sender) {
          await dbRun('ROLLBACK');
          return { status: 404, body: { error: 'Sender not found' } };
        }
        const balanceBefore = sender.balance;
        if (balanceBefore < amount) {
          await dbRun('ROLLBACK');
          return { status: 400, body: { error: `Insufficient funds (available: $${balanceBefore}, requested: $${amount})` } };
        }

        await new Promise((resolve) => setTimeout(resolve, 50));

        await dbRun('UPDATE accounts SET balance = balance - ? WHERE id = ?', [amount, from_id]);
        await dbRun('UPDATE accounts SET balance = balance + ? WHERE id = ?', [amount, to_id]);
        await dbRun('COMMIT');

        const updatedSender = await dbGet('SELECT balance FROM accounts WHERE id = ?', [from_id]);
        return { status: 200, body: { status: 'SUCCESS', balance_before: balanceBefore, balance_after: updatedSender.balance } };
      } catch (txErr) {
        await dbRun('ROLLBACK').catch(() => {});
        throw txErr;
      }
    });
    res.status(result.status).json(result.body);
  } catch (err) {
    res.status(500).json({ error: `Transaction failed: ${err.message}` });
  }
});

console.log('[DB] Seeding accounts with bcrypt hashes (this takes a moment)...');
seedDatabase().then(() => {
  app.listen(PORT, () => {
    console.log(`[DB] Seeded. alice=$500  bob=$100  password=password123`);
    console.log(`[SECURE SERVER] http://localhost:${PORT}`);
    console.log(`  Flaw 3 FIX: bcrypt (cost=12) + crypto.randomBytes() OTP`);
    console.log(`  Flaw 6 FIX: Serialized BEGIN IMMEDIATE transaction (atomic lock)`);
  });
});

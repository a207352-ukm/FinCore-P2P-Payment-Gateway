const express = require('express');
const crypto = require('crypto');
const pool = require('../config/db');
const { requireAuth } = require('../middleware/auth');

const router = express.Router();

// ==========================================
// Flaw 3 (Vulnerable 1): POST /api/vulnerable/auth/register

// ==========================================
router.post('/auth/register', async (req, res, next) => {
  const { name, email, password } = req.body || {};
  if (!name || !email || typeof password !== 'string') {
    return res.status(400).json({ error: 'Name, email and password are required' });
  }

  const normalizedEmail = String(email).trim().toLowerCase();
  const client = await pool.connect();
  try {
    await client.query('BEGIN');


    const md5PasswordHash = crypto.createHash('md5').update(password).digest('hex');

    const userResult = await client.query(
      'INSERT INTO users (name, email, password_hash) VALUES ($1, $2, $3) RETURNING id, name, email, password_hash',
      [String(name).trim(), normalizedEmail, md5PasswordHash]
    );
    await client.query(
      'INSERT INTO wallets (user_id, balance) VALUES ($1, $2)',
      [userResult.rows[0].id, '5000.00']
    );
    await client.query('COMMIT');

    return res.status(201).json({
      user: userResult.rows[0],
      message: 'Account created (VULNERABLE: Password hashed with unsalted MD5)'
    });
  } catch (err) {
    await client.query('ROLLBACK');
    if (err.code === '23505') return res.status(409).json({ error: 'Email already registered' });
    return next(err);
  } finally {
    client.release();
  }
});

// ==========================================
// Flaw 3 (Vulnerable 2): POST /api/vulnerable/pin/generate

// ==========================================
router.post('/pin/generate', requireAuth, async (req, res, next) => {
  try {
 
    const pin = Math.floor(100000 + Math.random() * 900000).toString();

  
    const md5PinHash = crypto.createHash('md5').update(pin).digest('hex');

    await pool.query(
      'UPDATE users SET pin_hash = $1 WHERE id = $2',
      [md5PinHash, req.user.id]
    );

    return res.json({
      message: 'Vulnerable PIN generated and stored with unsalted MD5',
      pin,
      storedHash: md5PinHash,
      algorithm: 'Weak PRNG (Math.random) + Unsalted MD5'
    });
  } catch (err) {
    return next(err);
  }
});

// ==========================================
// Flaw 4 (Vulnerable): GET /api/vulnerable/ledger/search?keyword=

// ==========================================
router.get('/ledger/search', async (req, res) => {
  try {
    const keyword = req.query.keyword || '';


    const vulnerableQuery = `
      SELECT t.id, t.amount, t.currency, t.status, t.created_at,
             su.email AS sender_email, ru.email AS recipient_email
      FROM transactions t
      JOIN wallets sw ON sw.id = t.sender_wallet_id
      JOIN wallets rw ON rw.id = t.recipient_wallet_id
      JOIN users su ON su.id = sw.user_id
      JOIN users ru ON ru.id = rw.user_id
      WHERE su.email LIKE '%${keyword}%'
         OR ru.email LIKE '%${keyword}%'
         OR t.status LIKE '%${keyword}%'
      ORDER BY t.created_at DESC
    `;

    const result = await pool.query(vulnerableQuery);

    return res.json({
      executedQuery: vulnerableQuery.trim(), 
      count: result.rows.length,
      transactions: result.rows
    });
  } catch (err) {

    return res.status(500).json({
      error: 'Database SQL syntax error',
      details: err.message
    });
  }
});

module.exports = router;
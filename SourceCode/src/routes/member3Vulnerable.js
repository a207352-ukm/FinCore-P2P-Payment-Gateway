
const express = require('express');
const crypto = require('crypto');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const pool = require('../config/db');
const { requireAuth } = require('../middleware/auth');
const { requireVulnerableAuth } = require('../middleware/vulnerableAuth');

const router = express.Router();

const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));

async function verifyPassword(plain, stored) {
  if (/^[a-f0-9]{32}$/i.test(stored)) {
    return crypto.createHash('md5').update(plain).digest('hex') === stored.toLowerCase();
  }
  return bcrypt.compare(plain, stored);
}

// Flaw 5: Vulnerable JWT login
router.post('/auth/login', async (req, res, next) => {
  const { email, password } = req.body || {};

  if (!email || typeof password !== 'string') {
    return res.status(400).json({ error: 'Email and password are required' });
  }

  try {
    const result = await pool.query(
      'SELECT id, name, email, password_hash FROM users WHERE email = $1',
      [String(email).trim().toLowerCase()]
    );

    const user = result.rows[0];

    if (!user || !(await verifyPassword(password, user.password_hash))) {
      return res.status(401).json({ error: 'Invalid email or password' });
    }

    const token = jwt.sign(
      { email: user.email },
      process.env.JWT_SECRET,
      {
        algorithm: 'HS256',
        subject: String(user.id),
        expiresIn: process.env.JWT_EXPIRES_IN || '1h'
      }
    );

    return res.json({
      token,
      user: { id: user.id, name: user.name, email: user.email },
      warning: 'VULNERABLE: this token is verified by /api/vulnerable/auth/me, which accepts alg:none'
    });
  } catch (err) {
    return next(err);
  }
});

// Flaw 5: Vulnerable JWT verification endpoint
router.get('/auth/me', requireVulnerableAuth, async (req, res, next) => {
  try {
    const result = await pool.query(
      `SELECT u.id, u.name, u.email, w.id AS wallet_id, w.balance, w.currency
       FROM users u JOIN wallets w ON w.user_id = u.id
       WHERE u.id = $1`,
      [req.user.id]
    );

    if (!result.rows[0]) {
      return res.status(404).json({ error: 'User not found' });
    }

    const row = result.rows[0];

    return res.json({
      jwtAlg: req.jwtAlg,
      user: { id: row.id, name: row.name, email: row.email },
      wallet: {
        id: row.wallet_id,
        balance: row.balance,
        currency: row.currency
      }
    });
  } catch (err) {
    return next(err);
  }
});

// Flaw 6: Vulnerable race condition with diagnostic logs
let raceRequestCounter = 0;

router.post('/race-transfer', requireAuth, async (req, res, next) => {
  const requestId = ++raceRequestCounter;
  const startedAt = Date.now();

  const log = (stage, details = '') => {
    console.log(
      `[RACE ${requestId}] +${Date.now() - startedAt}ms ${stage}`,
      details
    );
  };

  log('ENTER', `user=${req.user.id}`);

  const recipientEmail = String(req.body?.recipientEmail || '').trim().toLowerCase();
  const amount = Number(req.body?.amount);

  if (!recipientEmail || !Number.isFinite(amount) || amount <= 0 || amount > 10000) {
    log('REJECTED', 'Invalid input');
    return res.status(400).json({
      error: 'Valid recipientEmail and amount (0-10000) are required'
    });
  }

  const configuredDelay = Number(process.env.RACE_DELAY_MS);
  const delayMs = Number.isFinite(configuredDelay)
    ? Math.max(configuredDelay, 3000)
    : 3000;

  let client;

  try {
    log('WAITING FOR DB CONNECTION', {
      total: pool.totalCount,
      idle: pool.idleCount,
      waiting: pool.waitingCount
    });

    client = await pool.connect();

    log('DB CONNECTION ACQUIRED');

    const recipientResult = await client.query(
      `SELECT w.id, w.user_id FROM wallets w
       JOIN users u ON u.id = w.user_id
       WHERE u.email = $1`,
      [recipientEmail]
    );

    const recipient = recipientResult.rows[0];

    if (!recipient) {
      log('REJECTED', 'Recipient not found');
      return res.status(404).json({ error: 'Recipient not found' });
    }

    if (Number(recipient.user_id) === req.user.id) {
      log('REJECTED', 'Cannot transfer to yourself');
      return res.status(400).json({ error: 'Cannot transfer to yourself' });
    }

    const senderResult = await client.query(
      'SELECT id, balance FROM wallets WHERE user_id = $1',
      [req.user.id]
    );

    const sender = senderResult.rows[0];

    if (!sender) {
      log('REJECTED', 'Wallet not found');
      return res.status(404).json({ error: 'Wallet not found' });
    }

    log('BALANCE READ', `balance=${sender.balance}, amount=${amount}`);

    if (Number(sender.balance) < amount) {
      log('REJECTED', `Insufficient balance: ${sender.balance}`);
      return res.status(400).json({ error: 'Insufficient balance' });
    }

    log('SLEEP START', `${delayMs}ms`);
    await sleep(delayMs);
    log('SLEEP END', `stale balance still=${sender.balance}`);

    const newSenderBalance = (Number(sender.balance) - amount).toFixed(2);

    log('SENDER UPDATE START', `new balance=${newSenderBalance}`);

    await client.query(
      'UPDATE wallets SET balance = $1, updated_at = NOW() WHERE id = $2',
      [newSenderBalance, sender.id]
    );

    log('SENDER UPDATE DONE');

    await client.query(
      'UPDATE wallets SET balance = balance + $1, updated_at = NOW() WHERE id = $2',
      [amount.toFixed(2), recipient.id]
    );

    log('RECIPIENT UPDATE DONE');

    const tx = await client.query(
      `INSERT INTO transactions (sender_wallet_id, recipient_wallet_id, amount)
       VALUES ($1, $2, $3)
       RETURNING id, amount, status, created_at`,
      [sender.id, recipient.id, amount.toFixed(2)]
    );

    log('SUCCESS', `transaction=${tx.rows[0].id}`);

    return res.status(201).json({
      transaction: tx.rows[0]
    });
  } catch (err) {
    log('ERROR', err.message);
    return next(err);
  } finally {
    if (client) {
      client.release();
      log('DB CONNECTION RELEASED');
    }
  }
});

module.exports = router;

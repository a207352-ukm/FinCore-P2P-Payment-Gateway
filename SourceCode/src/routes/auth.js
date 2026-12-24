const express = require('express');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const pool = require('../config/db');

const router = express.Router();

router.post('/register', async (req, res, next) => {
  const { name, email, password } = req.body || {};
  if (!name || !email || typeof password !== 'string' || password.length < 12) {
    return res.status(400).json({ error: 'Name, valid email and password (12+ characters) are required' });
  }

  const normalizedEmail = String(email).trim().toLowerCase();
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const passwordHash = await bcrypt.hash(password, 12);
    const userResult = await client.query(
      'INSERT INTO users (name, email, password_hash) VALUES ($1, $2, $3) RETURNING id, name, email',
      [String(name).trim(), normalizedEmail, passwordHash]
    );
    await client.query(
      'INSERT INTO wallets (user_id, balance) VALUES ($1, $2)',
      [userResult.rows[0].id, '5000.00']
    );
    await client.query('COMMIT');
    return res.status(201).json({ user: userResult.rows[0], message: 'Account created' });
  } catch (err) {
    await client.query('ROLLBACK');
    if (err.code === '23505') return res.status(409).json({ error: 'Email already registered' });
    return next(err);
  } finally {
    client.release();
  }
});

router.post('/login', async (req, res, next) => {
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
    if (!user || !(await bcrypt.compare(password, user.password_hash))) {
      return res.status(401).json({ error: 'Invalid email or password' });
    }

    const token = jwt.sign(
      { email: user.email },
      process.env.JWT_SECRET,
      { algorithm: 'HS256', subject: String(user.id), expiresIn: process.env.JWT_EXPIRES_IN || '1h' }
    );
    return res.json({ token, user: { id: user.id, name: user.name, email: user.email } });
  } catch (err) {
    return next(err);
  }
});

module.exports = router;

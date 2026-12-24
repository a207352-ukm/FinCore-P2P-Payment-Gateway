const express = require('express');
const pool = require('../config/db');
const { requireAuth } = require('../middleware/auth');

const router = express.Router();

// ==========================================
// Flaw 5 (Secure): GET /api/auth/me
// Counterpart of GET /api/vulnerable/auth/me. Protected by requireAuth, which pins
// HS256 and therefore rejects alg:none / unsigned / tampered tokens.
// (Secure login is POST /api/auth/login; secure CORS is configured in src/server.js.)
// Flaw 6 (Secure) is the existing POST /api/transfer (transaction + FOR UPDATE row locks).
// ==========================================
router.get('/auth/me', requireAuth, async (req, res, next) => {
  try {
    const result = await pool.query(
      `SELECT u.id, u.name, u.email, w.id AS wallet_id, w.balance, w.currency
       FROM users u JOIN wallets w ON w.user_id = u.id
       WHERE u.id = $1`,
      [req.user.id]
    );
    if (!result.rows[0]) return res.status(404).json({ error: 'User not found' });
    const row = result.rows[0];
    return res.json({
      user: { id: row.id, name: row.name, email: row.email },
      wallet: { id: row.wallet_id, balance: row.balance, currency: row.currency }
    });
  } catch (err) {
    return next(err);
  }
});

module.exports = router;

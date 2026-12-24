const express = require('express');
const pool = require('../config/db');
const { requireAuth } = require('../middleware/auth');

const router = express.Router();

router.get('/', requireAuth, async (req, res, next) => {
  try {
    const result = await pool.query(
      `SELECT t.id, t.amount, t.currency, t.status, t.created_at,
              su.email AS sender_email, ru.email AS recipient_email
       FROM transactions t
       JOIN wallets sw ON sw.id = t.sender_wallet_id
       JOIN wallets rw ON rw.id = t.recipient_wallet_id
       JOIN users su ON su.id = sw.user_id
       JOIN users ru ON ru.id = rw.user_id
       WHERE sw.user_id = $1 OR rw.user_id = $1
       ORDER BY t.created_at DESC
       LIMIT 100`,
      [req.user.id]
    );
    return res.json({ transactions: result.rows });
  } catch (err) {
    return next(err);
  }
});

module.exports = router;

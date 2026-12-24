const express = require('express');
const crypto = require('crypto');
const bcrypt = require('bcrypt');
const pool = require('../config/db');
const { requireAuth } = require('../middleware/auth');

const router = express.Router();

// ==========================================
// Flaw 3 (Secure): POST /api/pin/generate

// ==========================================
router.post('/pin/generate', requireAuth, async (req, res, next) => {
  try {
    
    const pin = crypto.randomInt(100000, 1000000).toString();

  
    const pinHash = await bcrypt.hash(pin, 12);

    
    await pool.query(
      'UPDATE users SET pin_hash = $1 WHERE id = $2',
      [pinHash, req.user.id]
    );

    return res.json({
      message: 'Secure PIN generated and stored with bcrypt',
      pin,
      algorithm: 'CSPRNG (crypto.randomInt) + bcrypt (saltRounds=12)'
    });
  } catch (err) {
    return next(err);
  }
});

// ==========================================
// Flaw 4 (Secure): GET /api/ledger/search?keyword=

// ==========================================
router.get('/ledger/search', requireAuth, async (req, res, next) => {
  try {
    const keyword = String(req.query.keyword || '').trim();


    const query = `
      SELECT t.id, t.amount, t.currency, t.status, t.created_at,
             su.email AS sender_email, ru.email AS recipient_email
      FROM transactions t
      JOIN wallets sw ON sw.id = t.sender_wallet_id
      JOIN wallets rw ON rw.id = t.recipient_wallet_id
      JOIN users su ON su.id = sw.user_id
      JOIN users ru ON ru.id = rw.user_id
      WHERE (sw.user_id = $1 OR rw.user_id = $1)
        AND (su.email ILIKE $2 OR ru.email ILIKE $2 OR t.status ILIKE $2 OR CAST(t.amount AS TEXT) ILIKE $2)
      ORDER BY t.created_at DESC
      LIMIT 100
    `;

    const result = await pool.query(query, [req.user.id, `%${keyword}%`]);

    return res.json({
      count: result.rows.length,
      transactions: result.rows
    });
  } catch (err) {
    return next(err);
  }
});

module.exports = router;
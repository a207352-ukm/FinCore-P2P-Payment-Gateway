const express = require('express');
const pool = require('../config/db');
const { requireAuth } = require('../middleware/auth');

const router = express.Router();

router.post('/', requireAuth, async (req, res, next) => {
  const recipientEmail = String(req.body?.recipientEmail || '').trim().toLowerCase();
  const amount = Number(req.body?.amount);

  if (!recipientEmail || !Number.isFinite(amount) || amount <= 0 || amount > 10000) {
    return res.status(400).json({ error: 'Valid recipientEmail and amount (0–10000) are required' });
  }

  const client = await pool.connect();
  try {
    await client.query('BEGIN');

    const recipientResult = await client.query(
      'SELECT id FROM users WHERE email = $1',
      [recipientEmail]
    );
    if (!recipientResult.rows[0]) {
      await client.query('ROLLBACK');
      return res.status(404).json({ error: 'Recipient not found' });
    }
    if (Number(recipientResult.rows[0].id) === req.user.id) {
      await client.query('ROLLBACK');
      return res.status(400).json({ error: 'Cannot transfer to yourself' });
    }

    // Lock both wallet rows in a consistent order to reduce deadlock risk.
    const userIds = [req.user.id, Number(recipientResult.rows[0].id)];
    const walletsResult = await client.query(
      `SELECT id, user_id, balance FROM wallets
       WHERE user_id = ANY($1::bigint[])
       ORDER BY id
       FOR UPDATE`,
      [userIds]
    );
    const sender = walletsResult.rows.find(w => Number(w.user_id) === req.user.id);
    const recipient = walletsResult.rows.find(w => Number(w.user_id) === Number(recipientResult.rows[0].id));
    if (!sender || !recipient) {
      await client.query('ROLLBACK');
      return res.status(404).json({ error: 'Wallet not found' });
    }
    if (Number(sender.balance) < amount) {
      await client.query('ROLLBACK');
      return res.status(400).json({ error: 'Insufficient balance' });
    }

    await client.query(
      'UPDATE wallets SET balance = balance - $1, updated_at = NOW() WHERE id = $2',
      [amount.toFixed(2), sender.id]
    );
    await client.query(
      'UPDATE wallets SET balance = balance + $1, updated_at = NOW() WHERE id = $2',
      [amount.toFixed(2), recipient.id]
    );
    const tx = await client.query(
      `INSERT INTO transactions (sender_wallet_id, recipient_wallet_id, amount)
       VALUES ($1, $2, $3) RETURNING id, amount, status, created_at`,
      [sender.id, recipient.id, amount.toFixed(2)]
    );

    await client.query('COMMIT');
    return res.status(201).json({ transaction: tx.rows[0] });
  } catch (err) {
    await client.query('ROLLBACK');
    return next(err);
  } finally {
    client.release();
  }
});

module.exports = router;

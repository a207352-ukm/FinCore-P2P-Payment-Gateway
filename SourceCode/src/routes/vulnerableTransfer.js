const express = require('express');
const pool = require('../config/db');
const { requireAuth } = require('../middleware/auth');

const router = express.Router();

// INTENTIONALLY VULNERABLE: IDOR / Parameter Tampering
router.post('/', requireAuth, async (req, res, next) => {
  const senderAcc = Number(req.body?.sender_acc);
  const recipientEmail = String(req.body?.recipientEmail || '').trim().toLowerCase();
  const amount = Number(req.body?.amount);

  if (!Number.isInteger(senderAcc) || senderAcc <= 0 ||
      !recipientEmail || !Number.isFinite(amount) ||
      amount <= 0 || amount > 10000) {
    return res.status(400).json({ error: 'Invalid transfer details' });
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

    // VULNERABILITY: Trusts client-supplied sender_acc.
    // Does not verify ownership against req.user.id.
    const walletsResult = await client.query(
      `SELECT id, user_id, balance FROM wallets
       WHERE id = $1 OR user_id = $2
       ORDER BY id
       FOR UPDATE`,
      [senderAcc, Number(recipientResult.rows[0].id)]
    );

    const sender = walletsResult.rows.find(
      w => Number(w.id) === senderAcc
    );

    const recipient = walletsResult.rows.find(
      w => Number(w.user_id) === Number(recipientResult.rows[0].id)
    );

    if (!sender || !recipient) {
      await client.query('ROLLBACK');
      return res.status(404).json({ error: 'Wallet not found' });
    }

    if (Number(sender.id) === Number(recipient.id)) {
      await client.query('ROLLBACK');
      return res.status(400).json({ error: 'Cannot transfer to the same wallet' });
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
       VALUES ($1, $2, $3)
       RETURNING id, amount, status, created_at`,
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

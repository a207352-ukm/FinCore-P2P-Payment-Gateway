
const express = require('express');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const crypto = require('crypto');
const pool = require('../config/db');
const { requireAuth } = require('../middleware/auth');

const router = express.Router();

// Read cookies from the request header.
function getCookie(req, name) {
  const cookies = (req.headers.cookie || '').split(';');

  for (const cookie of cookies) {
    const [key, ...value] = cookie.trim().split('=');
    if (key === name) {
      return decodeURIComponent(value.join('='));
    }
  }

  return null;
}

// Verify the session stored in the cookie.
function requireCookieSession(req, res, next) {
  const token = getCookie(req, 'fincore_session');

  if (!token) {
    return res.status(401).json({ error: 'Session cookie missing' });
  }

  try {
    const payload = jwt.verify(token, process.env.JWT_SECRET, {
      algorithms: ['HS256']
    });

    req.user = { id: Number(payload.sub) };
    next();
  } catch {
    return res.status(401).json({ error: 'Invalid session' });
  }
}

// Create a cookie-based session for testing.
// First authenticate using the existing Bearer JWT.
router.post('/demo-session', requireAuth, (req, res) => {
  const bearerToken = req.headers.authorization.split(' ')[1];
  const csrfToken = crypto.randomBytes(32).toString('hex');

  // Deliberately use SameSite=None for the CSRF demonstration.
  res.cookie('fincore_session', bearerToken, {
    httpOnly: true,
    secure: true,
    sameSite: 'none'
  });

  res.cookie('csrf_token', csrfToken, {
    httpOnly: false,
    secure: true,
    sameSite: 'none'
  });

  res.json({
    message: 'Demo session created',
    csrfToken
  });
});

// Cookie authentication is used, but no CSRF token is checked.
router.post('/update-password', requireCookieSession, async (req, res, next) => {
  try {
    const { newPassword } = req.body || {};

    if (!newPassword || newPassword.length < 12) {
      return res.status(400).json({
        error: 'Password must contain at least 12 characters'
      });
    }

    const passwordHash = await bcrypt.hash(newPassword, 12);

    await pool.query(
      'UPDATE users SET password_hash = $1 WHERE id = $2',
      [passwordHash, req.user.id]
    );

    res.json({
      message: 'Password updated (vulnerable endpoint)'
    });
  } catch (error) {
    next(error);
  }
});

// SECURE VERSION: Require a matching CSRF cookie and request header.
router.post('/update-password-secure', requireCookieSession, async (req, res, next) => {
  try {
    const csrfCookie = getCookie(req, 'csrf_token');
    const csrfHeader = req.headers['x-csrf-token'];

    if (
      !csrfCookie ||
      !csrfHeader ||
      csrfCookie.length !== csrfHeader.length ||
      !crypto.timingSafeEqual(
        Buffer.from(csrfCookie),
        Buffer.from(csrfHeader)
      )
    ) {
      return res.status(403).json({
        error: 'CSRF validation failed'
      });
    }

    const { newPassword } = req.body || {};

    if (!newPassword || newPassword.length < 12) {
      return res.status(400).json({
        error: 'Password must contain at least 12 characters'
      });
    }

    const passwordHash = await bcrypt.hash(newPassword, 12);

    await pool.query(
      'UPDATE users SET password_hash = $1 WHERE id = $2',
      [passwordHash, req.user.id]
    );

    res.json({
      message: 'Password updated securely'
    });
  } catch (error) {
    next(error);
  }
});

module.exports = router;
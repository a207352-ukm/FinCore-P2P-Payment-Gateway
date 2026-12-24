
require('dotenv').config();

const express = require('express');
const cors = require('cors');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');

const authRoutes = require('./routes/auth');
const walletRoutes = require('./routes/wallet');
const transferRoutes = require('./routes/transfer');
const vulnerableTransferRoutes = require('./routes/vulnerableTransfer');
const transactionRoutes = require('./routes/transactions');
const securityRoutes = require('./routes/security');
const member2SecureRoutes = require('./routes/member2Secure');
const member2VulnerableRoutes = require('./routes/member2Vulnerable');
const member3SecureRoutes = require('./routes/member3Secure');
const member3VulnerableRoutes = require('./routes/member3Vulnerable');

if (!process.env.DATABASE_URL || !process.env.JWT_SECRET || process.env.JWT_SECRET.length < 32) {
  throw new Error('Set DATABASE_URL and a JWT_SECRET of at least 32 characters in .env');
}

const app = express();
app.use(helmet());
// Secure CORS: only the configured frontend origin is allowed.
const strictCors = cors({
  origin: process.env.FRONTEND_ORIGIN || 'http://localhost:5173',
  credentials: true,
  methods: ['GET', 'POST'],
  allowedHeaders: ['Content-Type', 'Authorization', 'X-CSRF-Token']
});

// Flaw 5: permissive CORS for vulnerable demonstration routes only.
const permissiveCors = cors({
  origin: true,
  credentials: true,
  methods: ['GET', 'POST'],
  allowedHeaders: ['Content-Type', 'Authorization']
});

const VULNERABLE_CORS_PATHS = /^\/api\/vulnerable\/auth\/(login|me)\/?$/;

app.use((req, res, next) =>
  VULNERABLE_CORS_PATHS.test(req.path)
    ? permissiveCors(req, res, next)
    : strictCors(req, res, next)
);
app.use(express.json({ limit: '20kb' }));
app.use(rateLimit({ windowMs: 15 * 60 * 1000, limit: 200 }));

app.get('/api/health', (_req, res) => res.json({ status: 'ok', service: 'FinCore API' }));
app.use('/api/auth', authRoutes);
app.use('/api/wallet', walletRoutes);
app.use('/api/transfer', transferRoutes);
app.use('/api/vulnerable/transfer', vulnerableTransferRoutes);
app.use('/api/transactions', transactionRoutes);
app.use('/account/security', securityRoutes);
app.use('/api', member2SecureRoutes);
app.use('/api/vulnerable', member2VulnerableRoutes);
app.use('/api', member3SecureRoutes);
app.use('/api/vulnerable', member3VulnerableRoutes);

app.use((err, _req, res, _next) => {
  // Do not expose stack traces or database details to clients.
  console.error(err);
  res.status(500).json({ error: 'Internal server error' });
});

const port = Number(process.env.PORT || 3000);
app.listen(port, () => console.log(`FinCore API listening on http://localhost:${port}`));
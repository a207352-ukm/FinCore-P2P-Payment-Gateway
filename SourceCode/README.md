# FinCore P2P Payment Gateway

**Course:** TTTN3133 Secure Programming  
**Case Study 2:** FinCore Enterprise P2P Payment Gateway & Banking API

## Setup

Requirements: Node.js 20+, PostgreSQL 14+.

```bash
npm install
psql -d fincore -f database/schema.sql
npm run dev
```

Rename `.env.example` to `.env`, configure `.env` before starting the server.

Server: `http://localhost:3000`


### Flaw 1 – IDOR / Parameter Tampering

- Vulnerable: `POST /api/vulnerable/transfer`
- Secure: `POST /api/transfer`

### Flaw 2 – CSRF

- Vulnerable: `POST /account/security/update-password`
- Secure: `POST /account/security/update-password-secure`

### Flaw 3 – Insecure Password Storage & PRNG

- Vulnerable: `POST /api/vulnerable/auth/register`
- Vulnerable: `POST /api/vulnerable/pin/generate`
- Secure: `POST /api/auth/register`
- Secure: `POST /api/pin/generate`

### Flaw 4 – SQL Injection

- Vulnerable: `GET /api/vulnerable/ledger/search?keyword=`
- Secure: `GET /api/ledger/search?keyword=`

### Flaw 5 – Broken JWT & Permissive CORS

- Vulnerable: `POST /api/vulnerable/auth/login`, `GET /api/vulnerable/auth/me`
- Secure: `POST /api/auth/login`, `GET /api/auth/me`

### Flaw 6 – Balance Race Condition

- Vulnerable: `POST /api/vulnerable/race-transfer`
- Secure: `POST /api/transfer`

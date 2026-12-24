const crypto = require('crypto');

// ============================================================
// Flaw 5 (VULNERABLE) - Broken JWT verification
// ------------------------------------------------------------
// INTENTIONALLY INSECURE. Used ONLY by the Member 3 demonstration
// routes under /api/vulnerable/auth/*. Never use in production.
//
// Weakness (CWE-347): the verifier trusts the `alg` field that is
// supplied by the (untrusted) token header. If the attacker sets
// "alg":"none" the signature check is skipped completely, so anyone
// can forge a token for any user id without knowing JWT_SECRET.
// ============================================================

function b64urlDecode(segment) {
  return Buffer.from(segment, 'base64url').toString('utf8');
}

function verifyVulnerableJwt(token) {
  const parts = String(token || '').split('.');
  if (parts.length < 2 || parts.length > 3) throw new Error('Malformed token');

  const header = JSON.parse(b64urlDecode(parts[0]));
  const payload = JSON.parse(b64urlDecode(parts[1]));

  // VULNERABILITY: the algorithm is chosen by the token itself.
  if (String(header.alg || '').toLowerCase() === 'none') {
    // No signature verification at all.
  } else if (header.alg === 'HS256') {
    if (parts.length !== 3) throw new Error('Signature missing');
    const expected = crypto
      .createHmac('sha256', process.env.JWT_SECRET)
      .update(`${parts[0]}.${parts[1]}`)
      .digest();
    const actual = Buffer.from(parts[2], 'base64url');
    if (expected.length !== actual.length || !crypto.timingSafeEqual(expected, actual)) {
      throw new Error('Bad signature');
    }
  } else {
    throw new Error('Unsupported algorithm');
  }

  if (payload.exp && Math.floor(Date.now() / 1000) > payload.exp) {
    throw new Error('Token expired');
  }
  return { header, payload };
}

function requireVulnerableAuth(req, res, next) {
  const [scheme, token] = (req.headers.authorization || '').split(' ');
  if (scheme !== 'Bearer' || !token) {
    return res.status(401).json({ error: 'Authentication required' });
  }
  try {
    const { header, payload } = verifyVulnerableJwt(token);
    const id = Number(payload.sub);
    if (!Number.isInteger(id) || id <= 0) throw new Error('Bad subject');
    req.user = { id, email: payload.email };
    req.jwtAlg = header.alg;
    return next();
  } catch {
    return res.status(401).json({ error: 'Invalid or expired token' });
  }
}

module.exports = { requireVulnerableAuth, verifyVulnerableJwt };

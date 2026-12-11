const express = require('express');
const jwt = require('jsonwebtoken');
const cors = require('cors');
const { exec } = require('child_process');
const router = express.Router();

router.use(cors({ origin: true, credentials: true }));          // A02 CORS any origin + credentials

// A01 / API1 BOLA: any signed-in user can read any portfolio
router.get('/portfolios/:id', async (req, res) => {
  const p = await Portfolio.findById(req.params.id);
  res.json(p);
});

// OK: scoped to the caller
router.get('/portfolios/:id/safe', async (req, res) => {
  const p = await Portfolio.findOne({ where: { id: req.params.id, ownerId: req.user.sub } });
  res.json(p);
});

// A01 / API3 mass assignment
router.patch('/me', async (req, res) => {
  const user = await User.findByPk(req.user.sub);
  Object.assign(user, req.body);
  await user.save();
  res.json(user);
});

// A07: token decoded without verification
function currentUser(req) {
  const token = req.headers.authorization.split(' ')[1];
  return jwt.decode(token);
}

// A07: verify without issuer/audience, HS256 allowed
function verify(token, key) {
  return jwt.verify(token, key, { algorithms: ['RS256', 'HS256'] });
}

// A05 SQL injection + A10 error details to client
router.get('/search', async (req, res) => {
  try {
    const rows = await db.query(`SELECT * FROM portfolio WHERE title LIKE '%${req.query.q}%'`);
    res.json(rows);
  } catch (err) {
    res.status(500).json({ error: err.stack });
  }
});

// A05 command injection
router.post('/convert', (req, res) => {
  exec(`libreoffice --convert-to pdf ${req.body.file}`, () => res.sendStatus(202));
});

// A01 SSRF: import evidence from any URL
router.post('/import', async (req, res) => {
  const r = await fetch(req.body.url);
  res.json(await r.json());
});

// A09 PII in logs
router.post('/verify-id', async (req, res) => {
  console.log('verifying learner', req.body.citizenId, req.body.email);
  res.sendStatus(204);
});

// A10 fail open
async function checkConsent(req, res, next) {
  try {
    await p7.assertConsent(req.user.sub, 'portfolio.share');
    next();
  } catch (e) {
    next();
  }
}

const shareToken = Math.random().toString(36).slice(2);         // A04 weak random
module.exports = router;

import express from 'express';
import { readFileSync, writeFileSync } from 'fs';
import {
  generateRegistrationOptions,
  verifyRegistrationResponse,
  generateAuthenticationOptions,
  verifyAuthenticationResponse,
} from '@simplewebauthn/server';
import { isoBase64URL } from '@simplewebauthn/server/helpers';
import path from 'path';
import { fileURLToPath } from 'url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const app = express();
app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

const PORT = 3456;
const RP_NAME = 'GatePass';
const RP_ID = 'localhost';
const ORIGIN = `http://localhost:${PORT}`;
const DB_FILE = path.join(__dirname, 'users.json');

// ── SSE log stream ────────────────────────────────────────────────────────────
// Clients connect to GET /events and receive server log lines in real time.

const sseClients = new Set();

function slog(msg, kind = '') {
  console.log(msg);
  const payload = JSON.stringify({ msg, kind });
  for (const res of sseClients) res.write(`data: ${payload}\n\n`);
}

app.get('/events', (req, res) => {
  res.setHeader('Content-Type', 'text/event-stream');
  res.setHeader('Cache-Control', 'no-cache');
  res.setHeader('Connection', 'keep-alive');
  res.flushHeaders();
  sseClients.add(res);
  res.write(`data: ${JSON.stringify({ msg: 'log stream connected', kind: 'dim' })}\n\n`);
  req.on('close', () => sseClients.delete(res));
});

// ── Persistence ───────────────────────────────────────────────────────────────

function loadUsers() {
  try {
    const raw = JSON.parse(readFileSync(DB_FILE, 'utf8'));
    for (const user of Object.values(raw)) {
      for (const cred of user.credentials) {
        // publicKey is stored as base64 in JSON; restore to Uint8Array for crypto ops
        cred.publicKey = Buffer.from(cred.publicKey, 'base64');
      }
    }
    console.log(`Loaded ${Object.keys(raw).length} user(s) from ${DB_FILE}`);
    return raw;
  } catch {
    return {};
  }
}

function saveUsers() {
  const out = {};
  for (const [username, user] of Object.entries(users)) {
    out[username] = {
      ...user,
      credentials: user.credentials.map((c) => ({
        ...c,
        publicKey: Buffer.from(c.publicKey).toString('base64'),
      })),
    };
  }
  writeFileSync(DB_FILE, JSON.stringify(out, null, 2));
}

const users = loadUsers();
const challenges = {};

function getOrCreateUser(username) {
  if (!users[username]) {
    users[username] = {
      id: isoBase64URL.fromBuffer(crypto.getRandomValues(new Uint8Array(16))),
      credentials: [],
    };
  }
  return users[username];
}

// ── Registration ──────────────────────────────────────────────────────────────

app.post('/register/start', async (req, res) => {
  const { username } = req.body;
  if (!username) return res.status(400).json({ error: 'username required' });

  const user = getOrCreateUser(username);

  slog(`── registration start: "${username}"`);
  slog(`   rpID = "${RP_ID}" — the authenticator will hash this and include it in the signed data`);
  slog(`   residentKey = preferred — passkey will live on the device, enabling passwordless login`);
  slog(`   userVerification = preferred — Touch ID / Face ID will be requested if available`);
  if (user.credentials.length > 0) {
    slog(`   excludeCredentials: ${user.credentials.length} existing key(s) — prevents duplicate registration`);
  }

  const options = await generateRegistrationOptions({
    rpName: RP_NAME,
    rpID: RP_ID,
    userName: username,
    userID: isoBase64URL.toBuffer(user.id),
    attestationType: 'none',
    excludeCredentials: user.credentials.map((c) => ({ id: c.id, type: 'public-key' })),
    authenticatorSelection: {
      residentKey: 'preferred',
      userVerification: 'preferred',
    },
  });

  challenges[username] = options.challenge;
  slog(`   challenge: ${options.challenge.slice(0, 22)}… (random nonce — binds the authenticator response to this exact request)`);
  slog(`   → sending options to browser`, 'ok');

  res.json(options);
});

app.post('/register/finish', async (req, res) => {
  const { username, credential } = req.body;
  if (!username || !credential)
    return res.status(400).json({ error: 'username and credential required' });

  const user = users[username];
  if (!user) return res.status(400).json({ error: 'unknown user' });

  const expectedChallenge = challenges[username];
  if (!expectedChallenge) return res.status(400).json({ error: 'no pending challenge' });

  slog(`── registration finish: "${username}"`);
  slog(`   response type: ${credential.type}  id: ${credential.id.slice(0, 22)}…`);
  slog(`   verifying clientDataJSON.challenge matches what we sent`);
  slog(`   verifying clientDataJSON.origin = "${ORIGIN}"`);
  slog(`   parsing authenticatorData from attestation object`);

  let verification;
  try {
    verification = await verifyRegistrationResponse({
      response: credential,
      expectedChallenge,
      expectedOrigin: ORIGIN,
      expectedRPID: RP_ID,
    });
  } catch (err) {
    slog(`   ✗ ${err.message}`, 'err');
    return res.status(400).json({ error: err.message });
  }

  if (!verification.verified) {
    slog(`   ✗ verification failed`, 'err');
    return res.status(400).json({ error: 'verification failed' });
  }

  const { credential: cred } = verification.registrationInfo;
  const algNames = { '-7': 'ES256 (ECDSA / P-256)', '-257': 'RS256 (RSA-PKCS1)', '-8': 'EdDSA (Ed25519)' };
  const alg = verification.registrationInfo.credentialType;

  slog(`   ✓ rpIdHash in authenticatorData matches SHA-256("${RP_ID}")`);
  slog(`   ✓ user presence flag set (UP=1) — device confirmed user was there`);
  slog(`   credential id: ${cred.id.slice(0, 22)}… (the public handle for this passkey)`);
  slog(`   public key size: ${cred.publicKey.byteLength} bytes — this is what we store to verify future logins`);
  slog(`   counter: ${cred.counter} — will increment on every use; a rollback means cloned key`);
  slog(`   transports: [${(cred.transports ?? ['unknown']).join(', ')}] — how the authenticator communicates`);
  slog(`   private key never leaves the device — we only receive a signature and the public key`);

  user.credentials.push(cred);
  delete challenges[username];
  saveUsers();

  slog(`   saved — "${username}" now has ${user.credentials.length} passkey(s)`, 'ok');
  res.json({ verified: true });
});

// ── Authentication ────────────────────────────────────────────────────────────

app.post('/login/start', async (req, res) => {
  const { username } = req.body;

  if (!username) {
    // Conditional UI: discoverable credential, browser decides what to show
    const sessionId = crypto.randomUUID();
    const options = await generateAuthenticationOptions({
      rpID: RP_ID,
      userVerification: 'preferred',
      allowCredentials: [],
    });
    challenges[`__s:${sessionId}`] = options.challenge;

    slog(`── login/start (conditional UI)`);
    slog(`   allowCredentials: [] — no filter, browser shows all passkeys it has for "${RP_ID}"`);
    slog(`   challenge: ${options.challenge.slice(0, 22)}… (fresh nonce — prevents replay of a captured assertion)`);
    slog(`   → browser will display passkey picker in the username field autocomplete`, 'ok');

    return res.json({ ...options, sessionId });
  }

  const user = users[username];
  if (!user || user.credentials.length === 0)
    return res.status(400).json({ error: 'no passkeys registered for this user' });

  const options = await generateAuthenticationOptions({
    rpID: RP_ID,
    userVerification: 'preferred',
    allowCredentials: user.credentials.map((c) => ({ id: c.id, type: 'public-key' })),
  });
  challenges[username] = options.challenge;

  slog(`── login/start: "${username}"`);
  slog(`   allowCredentials: ${user.credentials.length} key(s) — browser will only offer these specific passkeys`);
  slog(`   challenge: ${options.challenge.slice(0, 22)}… (a new one is generated every time — single-use)`);
  slog(`   → waiting for authenticator response`, 'ok');

  res.json(options);
});

app.post('/login/finish', async (req, res) => {
  const { username, credential, sessionId } = req.body;
  if (!credential) return res.status(400).json({ error: 'credential required' });

  let expectedChallenge, storedCred, resolvedUsername;

  if (sessionId) {
    const key = `__s:${sessionId}`;
    expectedChallenge = challenges[key];
    if (!expectedChallenge) return res.status(400).json({ error: 'no pending challenge' });
    delete challenges[key];

    slog(`── login/finish (conditional UI)`);
    slog(`   credential id: ${credential.id.slice(0, 22)}… — scanning all users to find owner`);

    for (const [uname, u] of Object.entries(users)) {
      const found = u.credentials.find((c) => c.id === credential.id);
      if (found) { storedCred = found; resolvedUsername = uname; break; }
    }
    if (!storedCred) {
      slog(`   ✗ credential not found in store (stale passkey from before persistence was added?)`, 'err');
      return res.status(400).json({ error: 'credential not found' });
    }
    slog(`   found — credential belongs to "${resolvedUsername}"`);
  } else {
    if (!username) return res.status(400).json({ error: 'username required' });
    const user = users[username];
    if (!user) return res.status(400).json({ error: 'unknown user' });

    expectedChallenge = challenges[username];
    if (!expectedChallenge) return res.status(400).json({ error: 'no pending challenge' });
    delete challenges[username];

    slog(`── login/finish: "${username}"`);
    slog(`   credential id: ${credential.id.slice(0, 22)}…`);

    storedCred = user.credentials.find((c) => c.id === credential.id);
    if (!storedCred) {
      slog(`   ✗ credential not found`, 'err');
      return res.status(400).json({ error: 'credential not found' });
    }
    resolvedUsername = username;
    slog(`   matched stored credential`);
  }

  slog(`   verifying assertion:`);
  slog(`     1. clientDataJSON.challenge = expected challenge ✓ (proves response is fresh)`);
  slog(`     2. clientDataJSON.origin = "${ORIGIN}" (proves same site, not phished)`);
  slog(`     3. rpIdHash in authenticatorData = SHA-256("${RP_ID}") (proves same RP)`);
  slog(`     4. signature over (authenticatorData + hash(clientDataJSON)) using stored public key`);

  const counterBefore = storedCred.counter;

  let verification;
  try {
    verification = await verifyAuthenticationResponse({
      response: credential,
      expectedChallenge,
      expectedOrigin: ORIGIN,
      expectedRPID: RP_ID,
      credential: storedCred,
    });
  } catch (err) {
    slog(`   ✗ ${err.message}`, 'err');
    return res.status(400).json({ error: err.message });
  }

  if (!verification.verified) {
    slog(`   ✗ verification failed`, 'err');
    return res.status(400).json({ error: 'verification failed' });
  }

  const counterAfter = verification.authenticationInfo.newCounter;
  storedCred.counter = counterAfter;
  saveUsers();

  slog(`   ✓ signature valid — private key on device produced a valid signature`);
  slog(`   counter: ${counterBefore} → ${counterAfter} (monotonically increasing = key not cloned)`, 'ok');
  slog(`   ✓ "${resolvedUsername}" authenticated`, 'ok');

  res.json({ verified: true, username: resolvedUsername });
});

app.listen(PORT, () => {
  console.log(`GatePass running → http://localhost:${PORT}`);
});

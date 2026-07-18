const ADMIN_EMAIL = 'daxxse5@gmail.com';
const FIREBASE_PROJECT_ID = 'anom-ai-b80ef';
const JWKS_URL = 'https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com';

const HDRS = {
  'Content-Type': 'application/json',
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'GET,POST,OPTIONS',
  'Access-Control-Allow-Headers': 'Content-Type,Authorization'
};

let memUsers = [];
let memConvs = [];
let jwks = null;

async function verifyToken(authHeader) {
  if (!authHeader || !authHeader.toLowerCase().startsWith('bearer ')) return null;
  const idToken = authHeader.slice(7).trim();
  if (!idToken) return null;
  try {
    const { jwtVerify, createRemoteJWKSet } = await import('jose');
    if (!jwks) jwks = createRemoteJWKSet(new URL(JWKS_URL));
    const { payload } = await jwtVerify(idToken, jwks, {
      issuer: `https://securetoken.google.com/${FIREBASE_PROJECT_ID}`,
      audience: FIREBASE_PROJECT_ID
    });
    if (!payload.email) return null;
    return { email: payload.email, emailVerified: !!payload.email_verified };
  } catch (e) {
    return null;
  }
}

exports.handler = async (event) => {
  if (event.httpMethod === 'OPTIONS') return { statusCode: 200, headers: HDRS, body: 'OK' };

  const authHeader = event.headers?.authorization || event.headers?.Authorization || '';
  const caller = await verifyToken(authHeader);

  if (!caller) {
    return { statusCode: 401, headers: HDRS, body: JSON.stringify({ error: 'Missing or invalid authentication token.' }) };
  }
  const isAdmin = caller.email === ADMIN_EMAIL;

  try {
    let store;
    try {
      const { getStore } = require('@netlify/blobs');
      store = getStore('anom-admin');
    } catch (e) {
      store = null;
    }

    async function loadUsers() {
      if (store) {
        try {
          const raw = await store.get('users');
          if (raw) return JSON.parse(raw);
        } catch (e) {}
      }
      return memUsers;
    }

    async function saveUsers(users) {
      memUsers = users;
      if (store) {
        try { await store.set('users', JSON.stringify(users)); } catch (e) {}
      }
    }

    async function loadConvs() {
      if (store) {
        try {
          const raw = await store.get('convs');
          if (raw) return JSON.parse(raw);
        } catch (e) {}
      }
      return memConvs;
    }

    async function saveConvs(convs) {
      memConvs = convs;
      if (store) {
        try { await store.set('convs', JSON.stringify(convs)); } catch (e) {}
      }
    }

    if (event.httpMethod === 'GET') {
      // Reading the full user/conversation list is admin-only — this used to be
      // publicly readable by anyone who knew the URL.
      if (!isAdmin) return { statusCode: 403, headers: HDRS, body: JSON.stringify({ error: 'Admin access required.' }) };

      const type = event.queryStringParameters?.type;
      if (type === 'users') {
        const users = await loadUsers();
        return { statusCode: 200, headers: HDRS, body: JSON.stringify({ users }) };
      }
      if (type === 'convs') {
        const convs = await loadConvs();
        return { statusCode: 200, headers: HDRS, body: JSON.stringify({ convs }) };
      }
      return { statusCode: 400, headers: HDRS, body: JSON.stringify({ error: 'Missing type' }) };
    }

    if (event.httpMethod === 'POST') {
      const body = JSON.parse(event.body || '{}');

      if (body.type === 'user') {
        const u = body.data;
        if (!u) return { statusCode: 400, headers: HDRS, body: JSON.stringify({ error: 'No user data' }) };
        // A user can only ever report their own login — the verified token email
        // always wins over whatever email the client sent, so nobody can spoof
        // another account's activity.
        const email = caller.email;
        const users = await loadUsers();
        const idx = users.findIndex(x => x.email === email);
        const now = new Date().toLocaleString('pl-PL');
        if (idx >= 0) {
          users[idx].lastSeen = now;
          users[idx].sessions = (users[idx].sessions || 1) + 1;
          users[idx].name = u.name || users[idx].name;
          users[idx].photo = u.photo || users[idx].photo;
        } else {
          users.push({
            email,
            name: u.name || 'Unknown',
            photo: u.photo || null,
            firstSeen: now,
            lastSeen: now,
            sessions: 1,
            blocked: false
          });
        }
        await saveUsers(users);
        return { statusCode: 200, headers: HDRS, body: JSON.stringify({ ok: true }) };
      }

      if (body.type === 'conv') {
        const c = body.data;
        if (!c) return { statusCode: 400, headers: HDRS, body: JSON.stringify({ error: 'No conv data' }) };
        // Same rule: a conversation can only be saved under the authenticated
        // caller's own email, never an arbitrary one supplied by the client.
        const userEmail = caller.email;
        const convs = await loadConvs();
        const idx = convs.findIndex(x => x.id === c.id && x.userEmail === userEmail);
        if (idx >= 0) {
          convs[idx] = { ...convs[idx], ...c, userEmail };
        } else {
          convs.unshift({ ...c, userEmail });
          if (convs.length > 500) convs.splice(500);
        }
        await saveConvs(convs);
        return { statusCode: 200, headers: HDRS, body: JSON.stringify({ ok: true }) };
      }

      if (body.type === 'block') {
        // Blocking/unblocking any account is admin-only.
        if (!isAdmin) return { statusCode: 403, headers: HDRS, body: JSON.stringify({ error: 'Admin access required.' }) };
        const { email, blocked } = body;
        if (email === ADMIN_EMAIL) return { statusCode: 400, headers: HDRS, body: JSON.stringify({ error: 'Cannot block the owner account.' }) };
        const users = await loadUsers();
        const u = users.find(x => x.email === email);
        if (u) { u.blocked = blocked; await saveUsers(users); }
        return { statusCode: 200, headers: HDRS, body: JSON.stringify({ ok: true }) };
      }

      return { statusCode: 400, headers: HDRS, body: JSON.stringify({ error: 'Unknown type' }) };
    }

    return { statusCode: 405, headers: HDRS, body: JSON.stringify({ error: 'Method not allowed' }) };
  } catch (err) {
    return { statusCode: 500, headers: HDRS, body: JSON.stringify({ error: err.message }) };
  }
};

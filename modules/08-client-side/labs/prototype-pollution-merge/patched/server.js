'use strict';
// PATCHED settings service.
//   POST /api/settings  JSON body merged into the user's settings with deepMerge
//   GET  /api/admin     returns the admin report if the request's session isAdmin
// Usage: node server.js <port>
const http = require('http');
const { deepMerge } = require('./merge');

const port = parseInt(process.argv[2] || '19083', 10);
const settings = { theme: 'light', notifications: { email: true } };

function sessionFor(req) {
  // Sessions are plain objects; isAdmin is only set for real admins.
  const s = { user: 'guest' };
  if (req.headers['x-admin-key'] === 'real-admin-key-123') s.isAdmin = true;
  return s;
}

function isAdmin(session) {
  return Object.hasOwn(session, 'isAdmin') && session.isAdmin === true;   // own property only
}

function send(res, code, obj) {
  const body = JSON.stringify(obj);
  res.writeHead(code, { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(body) });
  res.end(body);
}

http.createServer((req, res) => {
  if (req.method === 'POST' && req.url === '/api/settings') {
    let raw = '';
    req.on('data', (c) => { raw += c; if (raw.length > 1e5) req.destroy(); });
    req.on('end', () => {
      let body;
      try { body = JSON.parse(raw); } catch { return send(res, 400, { error: 'bad json' }); }
      // JSON.parse creates an OWN property literally named "__proto__", so it survives parsing.
      deepMerge(settings, body);
      return send(res, 200, { ok: true, settings });
    });
    return;
  }
  if (req.method === 'GET' && req.url === '/api/admin') {
    const s = sessionFor(req);
    if (!isAdmin(s)) return send(res, 403, { error: 'admins only' });
    return send(res, 200, { report: 'FLAG{polluted_prototype_admin}' });
  }
  if (req.method === 'GET' && req.url === '/api/probe') {
    return send(res, 200, { emptyObjectHasIsAdmin: ({}).isAdmin === true });
  }
  send(res, 404, { error: 'not found' });
}).listen(port, '127.0.0.1');

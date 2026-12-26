import test from 'node:test';
import assert from 'node:assert/strict';
import express from 'express';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { randomBytes } from 'node:crypto';
import { once } from 'node:events';
import { Store } from '../src/store.js';
import { Owner } from '../src/auth/owner.js';
import { Security, Challenge, authenticator } from '../src/auth/security.js';
const pass = () => randomBytes(24).toString('hex');
test('pairing, backup codes, replay prevention, persistence and password rotation', () => {
  const dir = mkdtempSync(tmpdir() + '/perch-sec-'),
    store = new Store(':memory:');
  try {
    const old = pass(),
      fresh = pass(),
      sec = new Security(store, dir, old);
    const secret = sec.newSecret(),
      code = authenticator(secret, 'perch').generate();
    assert.equal(sec.enable(secret, 'invalid'), null);
    const codes = sec.enable(secret, code)!;
    assert.equal(codes.length, 8);
    assert.equal(sec.factor(code), false);
    assert.equal(sec.factor(codes[0]), true);
    assert.equal(sec.factor(codes[0]), false);
    sec.change(fresh);
    const next = new Security(store, dir, old);
    assert.equal(next.password(old), false);
    assert.equal(next.password(fresh), true);
    assert.equal(next.remaining, 7);
    assert.equal(next.factor(code), false);
    assert.equal(next.factor(codes[0]), false);
    assert.ok(next.factor(codes[1]));
    assert.ok(!JSON.stringify(store.db.prepare('SELECT * FROM owner_settings').get()).includes(secret));
  } finally {
    store.db.close();
    rmSync(dir, { recursive: true, force: true });
  }
});
test('email codes expire, are single-use and have an attempt limit', (t) => {
  t.mock.timers.enable({ apis: ['Date'], now: Date.now() });
  const c = new Challenge('12345678');
  assert.ok(c.consume('12345678'));
  assert.ok(!c.consume('12345678'));
  const d = new Challenge('12345678');
  for (let i = 0; i < 5; i++) assert.ok(!d.consume('00000000'));
  assert.ok(!d.consume('12345678'));
  const e = new Challenge('12345678');
  t.mock.timers.tick(600001);
  assert.ok(!e.consume('12345678'));
});
test('verified email reset keeps MFA, rejects stale sessions and requires fresh codes', async () => {
  const dir = mkdtempSync(tmpdir() + '/perch-http-sec-'),
    store = new Store(':memory:');
  const initial = pass(),
    fresh = pass(),
    app = express(),
    owner = new Owner(initial, false, store, dir, 'localhost');
  app.use(express.urlencoded({ extended: false }));
  owner.mount(app);
  app.get('/login', owner.loginPage);
  app.post('/login', owner.login);
  const server = app.listen(0, '127.0.0.1');
  await once(server, 'listening');
  const original = global.fetch;
  try {
    let code = '',
      cookie = '',
      csrf = '';
    global.fetch = async (url, options) => {
      assert.equal(url, 'https://api.resend.com/emails');
      code = String(options?.body).match(/Use (\d{8})/)![1];
      return Response.json({ id: 'mock' });
    };
    const addr = server.address();
    assert.ok(addr && typeof addr !== 'string');
    const url = 'http://127.0.0.1:' + addr.port;
    async function send(path: string, body?: Record<string, string>, status = 200) {
      const reply = await original(url + path, {
        redirect: 'manual',
        headers: { Cookie: cookie },
        method: body ? 'POST' : 'GET',
        body: body ? new URLSearchParams({ csrf, ...body }) : undefined,
      });
      const html = await reply.text();
      assert.equal(reply.status, status, path);
      cookie = reply.headers.get('set-cookie')?.split(';')[0] ?? cookie;
      csrf = html.match(/name="csrf" value="([a-f0-9]+)"/)?.[1] ?? csrf;
      return html;
    }
    await send('/login');
    await send('/login', { password: initial }, 303);
    await send('/security');
    const email = 'owner@example.org';
    await send(
      '/security/email',
      { email, from: 'mail@example.org', key: 're_' + pass(), password: initial, csrf: 'invalid' },
      403,
    );
    assert.equal(code, '');
    await send('/security/email', {
      email,
      from: 'mail@example.org',
      key: 're_' + pass(),
      password: initial,
    });
    await send('/security/verify', { proof: 'bad' }, 400);
    await send('/security/verify', { proof: code }, 303);
    await send('/security');
    const pairing = await send('/security/setup', { password: initial });
    const secret = pairing.match(/<pre>([A-Z2-7]+)<\/pre>/)![1];
    const otp = authenticator(secret, 'localhost').generate();
    const saved = await send('/security/confirm', { otp });
    const backups = saved.match(/[a-f0-9]{24}/g)!;
    await send('/security');
    const authenticated = cookie;
    cookie = '';
    code = '';
    await send('/recover');
    await send('/recover', { email: 'other@example.org' });
    assert.equal(code, '');
    await send('/recover', { email });
    assert.match(code, /^\d{8}$/);
    await send('/reset', { proof: code, otp: backups[0], fresh, repeat: fresh }, 303);
    cookie = authenticated;
    await send('/security', undefined, 303);
    await send('/recover');
    await send('/reset', { proof: code, otp: backups[1], fresh, repeat: fresh }, 400);
    await send('/login');
    await send('/login', { password: initial, otp: backups[1] }, 401);
    await send('/login', { password: fresh }, 401);
    await send('/login', { password: fresh, otp: backups[0] }, 401);
    await send('/login', { password: fresh, otp: backups[1] }, 303);
    await send('/security');
    await send(
      '/security/password',
      { password: fresh, otp: backups[2], fresh: initial, repeat: initial },
      303,
    );
    await send('/login');
    await send('/login', { password: initial, otp: backups[3] }, 303);
  } finally {
    global.fetch = original;
    server.close();
    store.db.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

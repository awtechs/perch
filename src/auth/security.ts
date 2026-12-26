import { randomBytes, randomInt, scryptSync, timingSafeEqual } from 'node:crypto';
import { Secret, TOTP } from 'otpauth';
import { z } from 'zod';
import { Store, hash } from '../store.js';
import { Vault } from './vault.js';

const mail = z.object({
  email: z.string().email().max(254),
  from: z.string().email().max(254),
  key: z.string().regex(/^re_[\w-]{10,200}$/),
});
export type Mail = z.infer<typeof mail>;
const data = z.object({
  salt: z.string(),
  digest: z.string(),
  secret: z.string().optional(),
  last: z.number().optional(),
  backups: z.array(z.string()),
  mail: mail.optional(),
});
type Settings = z.infer<typeof data>;
export const address = mail;
export function authenticator(secret: string, label: string) {
  return new TOTP({
    issuer: 'Perch',
    label,
    secret: Secret.fromBase32(secret),
    digits: 6,
    period: 30,
    algorithm: 'SHA1',
  });
}
export async function deliver(m: Mail, code: string, verify: boolean) {
  const action = verify ? 'verify your recovery address' : 'reset your owner password';
  const result = await fetch('https://api.resend.com/emails', {
    method: 'POST',
    redirect: 'error',
    signal: AbortSignal.timeout(9000),
    headers: { Authorization: 'Bearer ' + m.key, 'Content-Type': 'application/json' },
    body: JSON.stringify({
      from: 'Perch <' + m.from + '>',
      to: [m.email],
      subject: verify ? 'Verify your Perch recovery email' : 'Perch password reset',
      text:
        'Use ' +
        code +
        ' to ' +
        action +
        '. It expires in ten minutes. Never share this code. If you did not request this, ignore this email.',
    }),
  });
  if (!result.ok) throw new Error('Delivery failed');
}
export class Challenge {
  private readonly digest: string;
  private readonly expires = Date.now() + 600000;
  private attempts = 5;
  constructor(code: string) {
    this.digest = hash(code);
  }
  static code() {
    return randomInt(10000000, 100000000).toString();
  }
  consume(code: string) {
    if (
      this.attempts-- <= 0 ||
      Date.now() >= this.expires ||
      !timingSafeEqual(Buffer.from(hash(code)), Buffer.from(this.digest))
    )
      return false;
    this.attempts = 0;
    return true;
  }
}
function passwordData(password: string, salt = randomBytes(32).toString('hex')) {
  return {
    salt,
    digest: scryptSync(password, salt, 64, { N: 32768, r: 8, p: 3, maxmem: 64 * 1024 * 1024 }).toString(
      'hex',
    ),
  };
}
export class Security {
  private settings: Settings;
  private readonly vault: Vault;
  constructor(
    private store: Store,
    dir: string,
    initial: string,
  ) {
    this.vault = new Vault(dir + '/oauth.key');
    store.db.exec(
      'CREATE TABLE IF NOT EXISTS owner_settings(id INTEGER PRIMARY KEY CHECK(id=1),payload TEXT NOT NULL)',
    );
    const row = store.db.prepare('SELECT payload FROM owner_settings WHERE id=1').get();
    this.settings = row
      ? data.parse(JSON.parse(this.vault.open(z.string().parse(row.payload), 'owner-v1')))
      : { ...passwordData(initial), backups: [] };
  }
  private save(next: Settings, event: string) {
    this.store.transaction(() => {
      this.store.db
        .prepare('INSERT OR REPLACE INTO owner_settings VALUES(1,?)')
        .run(this.vault.seal(JSON.stringify(next), 'owner-v1'));
      this.store.audit('owner', event, 'security');
    });
    this.settings = next;
  }
  password(value: string) {
    return timingSafeEqual(
      Buffer.from(passwordData(value, this.settings.salt).digest),
      Buffer.from(this.settings.digest),
    );
  }
  get enabled() {
    return !!this.settings.secret;
  }
  get remaining() {
    return this.settings.backups.length;
  }
  get email() {
    return this.settings.mail;
  }
  setMail(m?: Mail) {
    this.save({ ...this.settings, mail: m }, m ? 'email_verified' : 'email_removed');
  }
  change(password: string) {
    this.save({ ...this.settings, ...passwordData(password) }, 'password_changed');
  }
  disable() {
    this.save(
      { ...this.settings, secret: undefined, last: undefined, backups: [] },
      'authenticator_disabled',
    );
  }
  newSecret() {
    return new Secret({ size: 20 }).base32;
  }
  private counter(secret: string, value: string) {
    if (!/^\d{6}$/.test(value)) return null;
    const now = Date.now(),
      delta = authenticator(secret, 'owner').validate({ token: value, timestamp: now, window: 1 });
    return delta === null ? null : Math.floor(now / 30000) + delta;
  }
  enable(secret: string, code: string) {
    const last = this.counter(secret, code);
    if (last === null || this.enabled) return null;
    const codes = Array.from({ length: 8 }, () => randomBytes(12).toString('hex'));
    this.save({ ...this.settings, secret, last, backups: codes.map(hash) }, 'authenticator_enabled');
    return codes;
  }
  factor(code: string) {
    const s = this.settings;
    if (!s.secret) return true;
    const counter = this.counter(s.secret, code);
    if (counter !== null && counter > (s.last ?? 0)) {
      this.save({ ...s, last: counter }, 'authenticator_used');
      return true;
    }
    const digest = hash(code);
    if (!s.backups.includes(digest)) return false;
    this.save({ ...s, backups: s.backups.filter((b) => b !== digest) }, 'backup_used');
    return true;
  }
}

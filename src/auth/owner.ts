import { randomBytes } from 'node:crypto';
import { type Request, type Response, type RequestHandler, type Express } from 'express';
import { z } from 'zod';
import { Store, hash } from '../store.js';
import { page, escape } from '../http/views.js';

import QRCode from 'qrcode';
import { Security, Challenge, address, deliver, authenticator, type Mail } from './security.js';
import { password, fresh, proof, factor, securityPage } from './forms.js';
import { field } from '../http/views.js';
type Session = {
  enrol?: { secret: string; until: number };
  pending?: { mail: Mail; challenge: Challenge };
  csrf: string;
  expires: number;
  authenticated: boolean;
};
export class Owner {
  private readonly sessions = new Map<string, Session>();
  private readonly attempts = new Map<string, { count: number; expires: number }>();
  private readonly sec: Security;
  private reset?: Challenge;
  private sent = 0;
  private verifying = 0;
  private generation = 0;
  constructor(
    password: string,
    private readonly secure: boolean,
    private readonly store: Store,
    dir: string,
    private readonly label: string,
  ) {
    this.sec = new Security(store, dir, password);
  }
  private cookie(req: Request): string | undefined {
    return req.headers.cookie
      ?.split(';')
      .map((part) => part.trim())
      .find((part) => part.startsWith('perch_owner='))
      ?.slice(12);
  }
  get(req: Request): Session | undefined {
    const cookie = this.cookie(req);
    if (!cookie) return undefined;
    const session = this.sessions.get(hash(cookie));
    if (session && session.expires > Date.now()) return session;
    this.sessions.delete(hash(cookie));
    return undefined;
  }
  private create(res: Response, authenticated: boolean): Session {
    for (const [id, value] of this.sessions) if (value.expires < Date.now()) this.sessions.delete(id);
    if (this.sessions.size >= 100) {
      const guest = [...this.sessions.entries()].find(([, session]) => !session.authenticated);
      if (guest) this.sessions.delete(guest[0]);
      else throw new Error('Owner session limit reached');
    }
    const token = randomBytes(32).toString('hex');
    const session = {
      csrf: randomBytes(32).toString('hex'),
      expires: Date.now() + 3_600_000,
      authenticated,
    };
    this.sessions.set(hash(token), session);
    res.setHeader(
      'Set-Cookie',
      `perch_owner=${token}; HttpOnly; SameSite=Strict; Path=/; Max-Age=3600${this.secure ? '; Secure' : ''}`,
    );
    return session;
  }
  private next(req: Request): string {
    const raw = z
      .object({ next: z.string().max(512).optional() })
      .safeParse(req.method === 'GET' ? req.query : req.body);
    const next = raw.success ? raw.data.next : undefined;
    return next && /^\/(?:security|clients|rules|oauth\/consent\?request=[a-f0-9]{64})$/.test(next)
      ? next
      : '/approvals';
  }
  loginPage: RequestHandler = (req, res): void => {
    const session = this.get(req) ?? this.create(res, false);
    res.send(
      page(
        `<p class="eyebrow">Owner access</p><h1>Sign in to Perch</h1><p>Review server commands and manage access.</p><form method="post" action="/login">${field(session.csrf)}<input type="hidden" name="next" value="${escape(this.next(req))}">${password.replace('Current password', 'Owner password')}${this.sec.enabled ? factor : ''}<button>Sign in</button></form><a href="/recover">Forgot your password?</a>`,
      ),
    );
  };
  private error(res: Response, message: string, status = 400) {
    res
      .status(status)
      .send(
        page(
          `<h1>Check your details</h1><p>${escape(message)}</p><a href="/login">Return to sign in</a> · <a href="/security">Security</a>`,
        ),
      );
  }
  private allowed(req: Request, res: Response) {
    const now = Date.now();
    for (const [key, value] of this.attempts) if (value.expires <= now) this.attempts.delete(key);
    const key = req.ip ?? req.socket.remoteAddress ?? 'unknown',
      previous = this.attempts.get(key);
    if ((previous?.count ?? 0) >= 5 || this.attempts.size >= 4096) {
      res.set('Retry-After', '900');
      this.error(res, 'Too many attempts. Try again in 15 minutes.', 429);
      return false;
    }
    this.attempts.set(key, {
      count: (previous?.count ?? 0) + 1,
      expires: previous?.expires ?? now + 900000,
    });
    return true;
  }
  private valid(req: Request, res: Response) {
    const parsed = z
      .object({ password: z.string().max(256), otp: z.string().trim().max(24).default('') })
      .safeParse(req.body);
    if (!this.allowed(req, res)) return false;
    if (
      !parsed.success ||
      !this.sec.password(parsed.data.password) ||
      !this.sec.factor(parsed.data.otp)
    ) {
      this.error(
        res,
        'Invalid password or code. If you just used an authenticator code, wait for the next one.',
        401,
      );
      return false;
    }
    this.attempts.delete(req.ip ?? req.socket.remoteAddress ?? 'unknown');
    return true;
  }
  verifyRootApproval(req:Request,res:Response):boolean {
    if (!this.sec.enabled) { this.error(res,'Enable your authenticator before approving root access.',403); return false; }
    return this.valid(req,res);
  }
  login: RequestHandler = (req, res) => {
    const s = this.get(req);
    if (!s || s.csrf !== req.body?.csrf) {
      this.error(res, 'Invalid sign-in session', 403);
      return;
    }
    if (!this.valid(req, res)) return;
    const old = this.cookie(req);
    if (old) this.sessions.delete(hash(old));
    this.create(res, true);
    res.redirect(303, this.next(req));
  };
  require: RequestHandler = (req, res, next): void => {
    const session = this.get(req);
    if (!session?.authenticated) {
      res.redirect(
        303,
        `/login?next=${encodeURIComponent(/^\/(?:security|clients|rules|oauth\/consent\?request=[a-f0-9]{64})$/.test(req.originalUrl) ? req.originalUrl : '/approvals')}`,
      );
      return;
    }
    if (req.method === 'POST') {
      const parsed = z.object({ csrf: z.string() }).safeParse(req.body);
      if (!parsed.success || parsed.data.csrf !== session.csrf) {
        res.status(403).send('Invalid approval session');
        return;
      }
    }
    next();
  };
  logout: RequestHandler = (req, res): void => {
    const old = this.cookie(req);
    if (old) this.sessions.delete(hash(old));
    res.setHeader(
      'Set-Cookie',
      `perch_owner=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0${this.secure ? '; Secure' : ''}`,
    );
    res.redirect(303, '/login');
  };
  private clear() {
    this.store.revokeRootApprovals();
    this.sessions.clear();
    this.reset = undefined;
    this.generation++;
  }
  private newPassword(req: Request) {
    const result = z
      .object({ fresh: z.string().min(16).max(256), repeat: z.string().max(256) })
      .safeParse(req.body);
    return result.success && result.data.fresh === result.data.repeat ? result.data.fresh : null;
  }
  mount(app: Express) {
    app.get('/security', this.require, (req, res) =>
      res.send(securityPage(this.sec, this.get(req)!.csrf)),
    );
    app.post('/security/:action', this.require, async (req, res) => {
      const session = this.get(req)!;
      const action = req.params.action;
      if (action === 'confirm') {
        const enrol = session.enrol;
        if (!this.allowed(req, res)) return;
        const codes =
          enrol && enrol.until > Date.now() ? this.sec.enable(enrol.secret, String(req.body.otp)) : null;
        if (!codes) {
          this.error(res, 'Invalid or expired pairing code. Start setup again.');
          return;
        }
        this.attempts.delete(req.ip ?? req.socket.remoteAddress ?? 'unknown');
        this.clear();
        this.create(res, true);
        res.send(
          page(
            `<h1>Authenticator on</h1><p>Save these single-use backup codes somewhere private. They will only appear once. Each replaces an authenticator code, never your password.</p><pre>${codes.join('\n')}</pre><a class="button" href="/security">I saved my codes</a>`,
          ),
        );
        return;
      }
      if (action === 'verify') {
        const pending = session.pending;
        if (!pending?.challenge.consume(String(req.body.proof))) {
          this.error(res, 'Invalid or expired verification code.');
          return;
        }
        this.sec.setMail(pending.mail);
        this.attempts.delete(req.ip ?? req.socket.remoteAddress ?? 'unknown');
        this.clear();
        this.create(res, true);
        res.redirect(303, '/security');
        return;
      }
      if (!this.valid(req, res)) return;
      switch (action) {
        case 'setup': {
          if (this.sec.enabled) {
            this.error(res, 'Authenticator is already enabled.');
            return;
          }
          const secret = this.sec.newSecret();
          session.enrol = { secret, until: Date.now() + 600000 };
          const qr = await QRCode.toDataURL(authenticator(secret, this.label).toString(), {
            width: 260,
            margin: 4,
          });
          res.send(
            page(
              `<h1>Pair your authenticator</h1><p>Scan this QR or enter the setup key manually. Confirm within ten minutes.</p><img class="qr" alt="Authenticator setup QR" src="${qr}"><details><summary>Manual setup key</summary><pre>${secret}</pre></details><form method="post" action="/security/confirm">${field(session.csrf)}<label>Six-digit code<input required name="otp" inputmode="numeric" pattern="[0-9]{6}" autocomplete="one-time-code"></label><button>Enable authenticator</button></form><a href="/security">Cancel</a>`,
            ),
          );
          return;
        }
        case 'email': {
          const m = address.safeParse(req.body);
          if (!m.success) {
            this.error(res, 'Check the addresses and Resend key.');
            return;
          }
          if (Date.now() - this.verifying < 60000) {
            this.error(res, 'Wait one minute before requesting another code.', 429);
            return;
          }
          this.verifying = Date.now();
          const code = Challenge.code();
          try {
            await deliver(m.data, code, true);
          } catch {
            this.error(res, 'Delivery failed. Check the verified sender and sending key.');
            return;
          }
          session.pending = { mail: m.data, challenge: new Challenge(code) };
          res.send(
            page(
              `<h1>Check your inbox</h1><p>Enter the code sent to ${escape(m.data.email)} within ten minutes.</p><form method="post" action="/security/verify">${field(session.csrf)}${proof}<button>Verify address</button></form>`,
            ),
          );
          return;
        }
        case 'password': {
          const value = this.newPassword(req);
          if (!value) {
            this.error(res, 'Use matching passwords of at least 16 characters.');
            return;
          }
          this.sec.change(value);
          break;
        }
        case 'remove':
          this.sec.setMail();
          break;
        case 'disable':
          this.sec.disable();
          break;
        case 'sessions':
          break;
        default:
          res.sendStatus(404);
          return;
      }
      this.clear();
      this.logout(req, res, () => {});
    });
    app.get('/recover', (req, res) => {
      const session = this.get(req) ?? this.create(res, false);
      res.send(
        page(
          `<h1>Reset password</h1><p>Use your previously verified recovery email. If you haven’t set one up, contact the server administrator.</p><form method="post" action="/recover">${field(session.csrf)}<label>Recovery email<input type="email" required name="email" autocomplete="email"></label><button>Send reset code</button></form><a href="/login">Return to sign in</a>`,
        ),
      );
    });
    app.post('/recover', (req, res) => {
      const s = this.get(req);
      if (!s || s.csrf !== req.body?.csrf) {
        this.error(res, 'Expired session.', 403);
        return;
      }
      const m = this.sec.email;
      if (
        m &&
        typeof req.body.email === 'string' &&
        req.body.email.toLowerCase() === m.email.toLowerCase() &&
        Date.now() - this.sent > 60000
      ) {
        this.sent = Date.now();
        const code = Challenge.code(),
          generation = this.generation;
        const challenge = new Challenge(code);
        void deliver(m, code, false)
          .then(() => {
            if (generation === this.generation) this.reset = challenge;
          })
          .catch(() => console.error('Perch recovery delivery failed'));
      }
      res.send(
        page(
          `<h1>Check your inbox</h1><p>If the address matches, use the code within ten minutes. Only the newest code works.</p><form method="post" action="/reset">${field(s.csrf)}${proof}${this.sec.enabled ? factor : ''}${fresh}<button>Reset password</button></form><a href="/recover">Request another code</a>`,
        ),
      );
    });
    app.post('/reset', (req, res) => {
      const s = this.get(req);
      if (!s || s.csrf !== req.body?.csrf) {
        this.error(res, 'Expired session.', 403);
        return;
      }
      const value = this.newPassword(req);
      if (!value) {
        this.error(res, 'Use matching passwords of at least 16 characters.');
        return;
      }
      if (!this.allowed(req, res)) return;
      if (
        !this.reset?.consume(String(req.body.proof)) ||
        !this.sec.factor(String(req.body.otp ?? '').trim())
      ) {
        this.error(res, 'Invalid or expired code. Request a fresh reset code.');
        return;
      }
      this.attempts.delete(req.ip ?? req.socket.remoteAddress ?? 'unknown');
      this.sec.change(value);
      this.clear();
      this.logout(req, res, () => {});
    });
  }
}

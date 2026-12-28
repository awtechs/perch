import express, { type ErrorRequestHandler } from 'express';
import { randomBytes, randomUUID } from 'node:crypto';
import { z } from 'zod';
import { mcpAuthRouter, createOAuthMetadata } from '@modelcontextprotocol/sdk/server/auth/router.js';
import { Store } from '../store.js';
import { Runner } from '../runner.js';
import { OAuthProvider, COMMAND_SCOPE } from '../auth/oauth.js';
import { Owner } from '../auth/owner.js';
import { type Configuration } from '../config.js';
import { dashboard, rulesPage } from './dashboard.js';
import { page, icon, escape } from './views.js';
import { mcp } from './mcp.js';
import { EdgeApproval } from '../edge-approval.js';

export function application(
  store: Store,
  runner: Runner,
  oauth: OAuthProvider,
  config: Configuration,
  version: string,
  commit: string,
): express.Express {
  const app = express();
  const edge=config.EDGE_APPROVAL_ORIGIN?new EdgeApproval(config.EDGE_APPROVAL_ORIGIN,config.EDGE_REQUESTER_TOKEN,config.EDGE_DEFAULT_TARGET):undefined;
  app.disable('x-powered-by');
  if (config.TRUST_PROXY)
    app.set(
      'trust proxy',
      config.TRUST_PROXY.split(',').map((address) => address.trim()),
    );
  app.use((req, res, next) => {
    res.set({
      'Cache-Control': 'no-store',
      'X-Content-Type-Options': 'nosniff',
      'X-Frame-Options': 'DENY',
      'Referrer-Policy': 'same-origin',
      'Content-Security-Policy':
        "default-src 'none'; style-src 'unsafe-inline'; img-src 'self' data:; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
    });
    if (config.PUBLIC_URL.startsWith('https:')) res.set('Strict-Transport-Security', 'max-age=31536000');
    // Only known origins and hosts reach owner actions, OAuth or MCP; proxy trust is explicit.
    const origin = new URL(config.PUBLIC_URL);
    const localHealth =
      req.path === '/health' &&
      ['127.0.0.1', '::1', '::ffff:127.0.0.1'].includes(req.socket.remoteAddress ?? '');
    if (req.get('host') !== origin.host && !localHealth) {
      res.status(421).send('Unexpected host');
      return;
    }
    if (
      req.headers.origin &&
      req.headers.origin !== origin.origin &&
      !['/register', '/token', '/revoke'].includes(req.path)
    ) {
      res.status(403).send('Unexpected origin');
      return;
    }
    next();
  });
  app.use(express.json({ limit: '32kb' }));
  app.use(express.urlencoded({ extended: false, limit: '16kb' }));
  const owner = new Owner(
    config.ADMIN_PASSWORD,
    config.PUBLIC_URL.startsWith('https:'),
    store,
    config.DATA_DIR,
    new URL(config.PUBLIC_URL).host,
  );
  owner.mount(app);
  app.get('/icon.svg', (_req, res) => res.type('image/svg+xml').send(icon));
  app.get('/', (_req, res) => res.redirect(303, '/approvals'));
  app.get('/health', (_req, res) => res.json({ status: 'ok', version, commit, approval_mode: edge ? 'independent' : 'local', approval_url: edge?.ownerURL ?? `${config.PUBLIC_URL}/approvals` }));
  app.get('/login', owner.loginPage);
  app.post('/login', owner.login);
  app.post('/logout', owner.require, owner.logout);
  app.get('/approvals', owner.require, (req, res) => {
    if(edge){res.redirect(303,edge.ownerURL);return;}
    const session = owner.get(req);
    if (!session) throw new Error('Owner session missing');
    res.send(
      dashboard(store, session.csrf, typeof req.query.view === 'string' ? req.query.view : '', version),
    );
  });
  app.get('/rules', owner.require, (req, res) => edge?res.status(409).send('Independent approvals do not use local saved rules'):res.send(rulesPage(store, owner.get(req)!.csrf)));
  app.post('/approvals/:id', owner.require, (req, res) => {
    if(edge){res.status(409).send('Approval is controlled by the independent authority');return;}
    const { decision } = z.object({ decision: z.enum(['once', 'always', 'deny']) }).parse(req.body);
    const id=z.string().uuid().parse(req.params.id);
    const job=store.get(id);
    const rootVerified=job.target_mode==='root' && decision==='once';
    if (rootVerified && !owner.verifyRootApproval(req,res)) return;
    store.decide(id,decision,rootVerified);
    res.redirect(303, '/approvals');
  });
  app.post('/rules/:id/revoke', owner.require, (req, res) => {
    store.revoke(z.string().uuid().parse(req.params.id));
    res.redirect(303, '/rules');
  });
  app.get('/clients', owner.require, (req, res) => {
    const session = owner.get(req);
    if (!session) throw new Error('Owner session missing');
    const clients = store
      .clients()
      .map(
        (client) =>
          `<article><strong>${escape(client.name)}</strong><p><code>${escape(client.id)}</code> · ${client.enabled ? 'Enabled' : 'Disabled / awaiting consent'}</p>${client.enabled ? `<details><summary>Disable access</summary><form method="post" action="/clients/${escape(encodeURIComponent(client.id))}/disable"><input type="hidden" name="csrf" value="${session.csrf}"><button class="danger">Disable client and revoke its tokens</button></form></details>` : ''}</article>`,
      )
      .join('');
    res.send(
      page(
        `<h1>Connected clients</h1><p>OAuth clients require owner consent. Each client keeps its own command approvals.</p>${clients}<section><details><summary>Create a token client</summary><form method="post" action="/clients"><input type="hidden" name="csrf" value="${session.csrf}"><label>Client name <input name="name" required maxlength="256"></label><button>Create client</button></form></details></section>`,
        'clients',
        session.csrf,
      ),
    );
  });
  app.post('/clients', owner.require, (req, res) => {
    const { name } = z.object({ name: z.string().trim().min(1).max(256) }).parse(req.body);
    const id = randomUUID();
    const token = randomBytes(48).toString('base64url');
    store.registerClient(id, name, token);
    store.audit('owner', 'token_client_created', id);
    res.send(
      page(
        `<h1>Client created</h1><p>${escape(name)} · <code>${id}</code></p><p>Copy this token now. It cannot be displayed again.</p><pre>${token}</pre><p>Use it as the Bearer token for <code>${escape(config.PUBLIC_URL)}/mcp</code>.</p>`,
      ),
    );
  });
  app.post('/clients/:id/disable', owner.require, async (req, res) => {
    const clientId = z.string().min(1).max(256).parse(req.params.id);
    if(edge)await edge.revoke(clientId);
    oauth.revokeClient(clientId);
    runner.cancelClient(clientId);
    res.redirect(303, '/clients');
  });
  app.get('/oauth/consent', owner.require, (req, res) => {
    const { request } = z.object({ request: z.string().regex(/^[a-f0-9]{64}$/) }).parse(req.query);
    const consent = oauth.consent(request);
    const session = owner.get(req);
    if (!session) throw new Error('Owner session missing');
    res.send(
      page(
        `<h1>Connect an MCP client</h1><p>App-provided name: <strong>${escape(consent.client.client_name ?? 'Unnamed client')}</strong></p><p>Client ID: <code>${escape(consent.client.client_id)}</code></p><p>Callback: <code>${escape(consent.params.redirectUri)}</code></p><p>This client may request VPS commands and read its own output. Every command still requires approval unless you save a matching rule for this client.</p><form method="post" action="/oauth/consent"><input type="hidden" name="csrf" value="${session.csrf}"><input type="hidden" name="request" value="${request}"><button name="decision" value="allow">Connect this client</button><button name="decision" class="danger" value="deny">Deny</button></form>`,
      ),
    );
  });
  app.post('/oauth/consent', owner.require, (req, res) => {
    const body = z
      .object({ request: z.string().regex(/^[a-f0-9]{64}$/), decision: z.enum(['allow', 'deny']) })
      .parse(req.body);
    const callback = oauth.decide(body.request, body.decision === 'allow').href;
    // A cross-origin redirect after a form POST can be blocked by form-action 'self'.
    // Finish the POST here and navigate from a fresh document to the validated URI.
    if (!req.get('Accept')?.includes('text/html')) {
      res.redirect(303, callback);
      return;
    }
    const destination = escape(callback);
    res.set('Referrer-Policy', 'no-referrer');
    res.send(
      page(
        `<h1>Returning to the client</h1><p><a rel="noreferrer" href="${destination}">Continue to the client</a></p>`,
      ).replace('</head>', () => `<meta http-equiv="refresh" content="0;url=${destination}"></head>`),
    );
  });
  const authOptions = {
    provider: oauth,
    issuerUrl: oauth.issuer,
    resourceServerUrl: oauth.resource,
    scopesSupported: [COMMAND_SCOPE],
    resourceName: 'Perch VPS management',
  };
  app.get('/.well-known/oauth-authorization-server', (_req, res) =>
    res.json({
      ...createOAuthMetadata(authOptions),
      authorization_response_iss_parameter_supported: true,
    }),
  );
  app.use(mcpAuthRouter(authOptions));
  app.post('/mcp', mcp(store, runner, oauth, config, version,edge));
  app.all('/mcp', (_req, res) => {
    res.status(405).set('Allow', 'POST').end();
  });
  app.use((_req, res) => res.status(404).send('Not found'));
  const errors: ErrorRequestHandler = (error: Error, _req, res, _next): void => {
    if (res.headersSent) return;
    if (
      _req.path === '/oauth/consent' &&
      error instanceof Error &&
      error.message === 'Authorization request is no longer pending'
    ) {
      res
        .status(409)
        .send(
          page(
            '<h1>This link has expired or was already used</h1><p>Return to your app to check the connection. If you are still signed out, start a new connection there.</p>',
          ),
        );
      return;
    }
    const badRequest = error instanceof z.ZodError || error instanceof SyntaxError;
    console.error(JSON.stringify({ event: 'request_failed', type: error.name }));
    res
      .status(badRequest ? 400 : 409)
      .send(
        badRequest
          ? 'Invalid request'
          : 'The action could not be completed. Refresh and check the request status.',
      );
  };
  app.use(errors);
  return app;
}

# Independent Cloudflare-hosted approval authority

Perch's approval authority can run as a Cloudflare Worker with one dedicated D1
database. No additional VPS or inbound administrative port is required. This
is an alternative to the independent SSH broker documented in [remote
operator mode](remote-operator.md); do not configure both in one Perch instance.

## Boundary

The server must not hold Cloudflare credentials capable of editing the Worker,
its D1 DB, Access policy, secrets, or deployment pipeline. Check existing
DNS/Tunnel token scopes before onboarding a server. No signing private key,
owner MFA secret or owner session is stored on the managed host. Cloudflare
account maintainers and the approval-service deployment pipeline are trusted.
Root on a target can still act directly on that target and tamper with its own
agent or results; external approvals cannot make root a sandbox. The independent
service prevents an agent token from minting new valid approval tickets.

- Perch MCP retains OAuth client authentication, maps a client to a stable
  hashed identity, and uses a request-only credential. It cannot approve jobs;
  its implicit default must be operator mode, never root.
- Cloudflare Access protects /owner and /owner/*. The Worker independently
  verifies the Access JWT signature against the configured team's JWKS, exact
  issuer, audience, expiry, owner subject and email. No owner authentication is
  inferred from an unverified header or service token.
- Root approvals additionally require a fresh authenticator code from a
  separate secret enrolled directly by the owner. D1 atomically records the
  used timestep and rate-limits attempts. By default approval is per command.
  An authenticated owner may instead explicitly grant one exact OAuth client
  and one exact execution target a bounded trusted session (1–1440 minutes
  for root; 1–10080 minutes for operator). Root requires a fresh single-use
  authenticator code at grant time, shared with one-time root approvals.
  Newly submitted commands for that client/target are approved automatically
  until expiry; unrelated pending commands are not silently approved. Commands
  still require explicit requester dispatch and a fresh one-use signed ticket.
  The owner may revoke a grant at once; unclaimed jobs become denied and
  cannot execute. A ticket already claimed or a command already running cannot
  be recalled. Root means unrestricted target-host control for that period.
- Owner POST forms use a HMAC CSRF token bound to the verified Access session,
  exact action and request ID, expiring after ten minutes. Explicit foreign
  origins and cross-site fetches fail; null or absent Origin on iOS/WebViews
  requires the same valid CSRF proof, never an origin-check bypass.
- A requesting client must explicitly request execution after owner approval.
  A target agent pulls a signed, short-lived, exact execution ticket. The D1
  claim consumes the request atomically; a lost response is not reissued.
  Agent credentials are scoped to one target and cannot request or approve jobs.
- The agent verifies signature, target, UID, physical directory and expiry
  before durably reserving a request ID and spawning the command. It runs as
  its configured OS account; operator and root are separate processes. The root
  agent executes nothing without the independently signed ticket.

## Deployment gate (owner-reviewed)

1. Create a dedicated Worker and one D1 DB under the chosen Cloudflare
   account. Apply cloudflare-approval/schema.sql to an empty D1 database.
   Set one exact HTTPS custom domain and disable workers.dev and preview
   aliases. Establish a dedicated owner-only Access application protecting
   the owner paths; API paths use independently scoped bearer credentials.
   Verify owner email and immutable subject from actual authenticated Access
   claims. Do not guess either or temporarily disable the checks.
2. Generate a P-256 signing key pair from a trusted administrator environment.
   Put the private JWK solely in the Worker secret; pin the public JWK on each
   enrolled agent. Generate independent random 256-bit URL-safe bearer
   credentials for the MCP bridge and each agent, save plaintext only in
   their respective private configs and SHA-256 Base64URL digests in Worker
   secrets. For owner-only authenticator enrollment, configure an independent
   random 32-byte Base64URL MFA_ENCRYPTION_KEY Worker secret and set
   MFA_ENROLLMENT_ENABLED=true. The authenticated owner uses the owner dashboard
   to generate and confirm a one-time TOTP secret; the Worker encrypts it in D1.
   The confirming OTP cannot approve a root command. Disable the enrollment flag
   after confirmation; the active factor remains valid. An existing active
   factor cannot be reset by a normal owner session. Never paste live secrets
   into chat, code, build logs or public repos.
3. Configure TARGETS_JSON with reviewed entries such as
   {"id":"node-one-operator","node":"node-one","mode":"operator","uid":1001,"label":"Node one deployment account"}.
   UID must match the actual account. Audit sudo, Docker socket, writable
   files/services and SSH so the operator is not root-equivalent. Do not add a
   root target merely to get a deployment working. Approve root enrolment
   separately after verifying the actual target, pin and independent authority.
4. Rehearse using a disposable non-root agent. Install the reviewed agent.mjs
   and protocol.mjs plus a private config containing approvalOrigin, exact
   target, token, pinned publicKey and stateDir. Config and state dir must
   belong to the execution account, be mode 0600/0700, have trusted parent
   directories and not be symlinks. Run the existing Node 24 runtime as that
   account. Provision separate root-only config/state and service identity
   only when independently approved. Never run the interactive Perch server
   as root or give it blanket sudo.
5. With an actual protected Access session, verify unapproved, denied and
   expired requests cannot be claimed, operator token cannot claim root,
   repeated ticket IDs and OTPs cannot replay, wrong signing key/UID/target
   fail closed, and a correct operator command returns the actual UID. Root
   testing requires a separately approved harmless root request.
6. After rollback rehearsal, set Perch's three EDGE_* settings for the external
   authority and implicit operator target. Existing local approvals and saved
   rules cannot execute in this mode; local approval page redirects to the
   independent owner site. MCP uses request, execute-approved and status.
   Older client plugins need refresh to expose optional target_id and target
   list. On authority failure, do not fall back to privileged local runs.
   Revoke unused remote approvals before returning to the scoped Perch service.

## Upgrading a deployed independent authority

Before deploying this Worker to an existing pre-session database, apply
`cloudflare-approval/migrations/002_trusted_sessions.sql` once. Verify the
new table, association column, and lookup index before release. No grant is
seeded automatically. Existing manual approvals and factor enrollment remain
valid. Do not roll back to a Worker that does not enforce session revocation
while session-derived jobs are approved or queued: first revoke all sessions
and deny their unclaimed jobs with the new version, verify zero outstanding,
and retain the additive schema and past root proof history. A root proof used
for a session must not become replayable on rollback; wait until all used TOTP
steps are outside the accepted interval before downgrading.

## Costs and operational limits

Use a single Worker/D1 and existing Cloudflare account; no extra compute
purchase is implied. Check actual Cloudflare limits and fees before activation
and monitor polling/query consumption. D1 holds command and output text,
which may be sensitive; never include secrets. Restrict DB administration
to authority owners. Plan log and consumed-marker retention; do not delete
recent OTP or replay history. A claimed job with an uncertain result remains
claimed, not automatically retried. Investigate the target before a new
approved request. A shell can deliberately start persistent processes; a
deadline and process-group cleanup are not a sandbox.

Official references:
[Access JWT validation](https://developers.cloudflare.com/cloudflare-one/access-controls/applications/http-apps/authorization-cookie/validating-json/),
[D1 conditional updates](https://developers.cloudflare.com/d1/best-practices/query-d1/),
[Workers Web Crypto](https://developers.cloudflare.com/workers/runtime-apis/web-crypto/).

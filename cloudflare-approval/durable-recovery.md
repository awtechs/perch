# Durable command result recovery

Deploy from the exact trusted-sessions release branch. No database/schema migration
is needed. Approval, MFA, trust, agent credentials, and signed ticket semantics
are unchanged.

- An authenticated signed ticket is consumed before execution or definitive
  working-directory validation. Missing or noncanonical working directories
  produce an explicit failure: **command was not executed**. An invalid
  signature, changed execution target, expired ticket, already consumed ticket,
  or ambiguous reservation error never produces a fabricated result or retries.
- A claimed job past the last possible valid start time plus commanded timeout
  and 30-second report grace is shown as **outcome unknown**. The existing status
  value is `failed` for legacy clients, with a clear warning and additive
  `phase: outcome_unknown`, `outcome_unknown: true`, and `claimed_at`
  fields for newer clients. Its durable claim is untouched: no replay,
  no inferred command failure, and late original results can reconcile it.
- The enrolled agent has one private, atomically committed, fsynced result spool
  within its existing state directory. It drains the original result before
  requesting another claim. Network failure retains it across process restart;
  an exact duplicate report from the same enrolled target is acknowledged,
  conflicting results are rejected. A crash before committing the result spool
  is inherently uncertain; it is never solved by re-executing the command.
- Output is bounded by actual UTF-8 and JSON payload bytes, not just character
  count. Timeouts settle even if a descendant retains inherited output pipes.
  A timeout does not guarantee external side effects were rolled back.

## Rollout
1. Deploy the independently tested authority Worker (existing D1, no migration).
   Check unauthenticated denial, exact original requests now display a bounded
   unknown outcome, and a harmless enrolled-agent canary. The old agents remain
   compatible. Never retry an old claimed command before inspecting target state.
2. Roll out only the changed agent.mjs to the exact enrolled agent installation
   via owner-authorized operator procedure. Do not alter its private state
   directory, root profile, systemd unit, or enrollment/approval credentials.
   Wait until any existing claimed command settles; restart only the enrolled
   agent service, never the VPS/customer apps. Apply root-agent version through
   independent root authorization, not by extending existing approval scope.
3. Verify real bad-directory canary fails explicitly with no shell execution,
   harmless correct-directory canary succeeds, and later result status remains
   visible. Roll back code if canary fails, but preserve the spool and all
   original consumed-ID markers. Do not delete or resend a pending result by hand.
4. A permanent report conflict intentionally pauses new claims on that target;
   inspect original claim/result and its private spool under owner authorization.
   Never replay a side effect automatically.

The source test exercises exact Worker routing with a disposable SQLite
implementation of D1, signed tickets, actual command timeout/noisy output,
disconnection, lost ACK, replay refusal, pre-execution no-op failure, stale
claims and late reconciliation.

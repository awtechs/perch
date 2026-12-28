# Remote operator and separately approved root access

Remote-target mode extends Perch from its original local service-account shell to
multiple explicitly configured, private server accounts. MCP clients list the
available targets, choose a target ID in a command request, and use the existing
request/approval/result workflow. The approval card identifies the exact account
and host, access level, command, directory, and timeout.

## Trust boundary and prerequisites

Deploy this mode on an independently administered **approval broker**, not on any
server it manages. In particular, a server on which root commands are offered
must not contain or be able to modify the broker's approval database, web
service, deployment pipeline, or SSH credentials. A managed root can compromise
its own server; no same-host application can prevent that. Do not deploy the
broker onto a server which a managed account can administer indirectly.

Operator accounts must be independently verified non-root, with no unrestricted
sudo, privileged container sockets, writable root service definitions, or other
root-equivalent privileges. The root profile is a separate account and key.
Do not enable public root SSH or relax firewalls to install this feature. Use the
existing owner-controlled private administration network and pinned host keys.
An existing server may not satisfy these prerequisites; leave its current
Perch installation unchanged until a safe broker is available.

The approval broker is trusted (including its maintainers and release
pipeline). Keep its database and keys private, and configure an independently
managed audit destination if tamper-resistant evidence is required. Never
execute general local shell requests on the broker: the presence of a valid
nonempty remote target file disables the local target and existing local rules.

## Owner configuration

The optional environment variable `REMOTE_TARGETS_FILE` points at an
administrator-managed JSON file. Empty or invalid configured files fail
startup; no file means the existing local-only mode. File paths must be on the
broker and readable by its service account; use separate keys, restrictive
permissions, administrator-managed target configuration and exact verified
known-host entries. The following is an illustrative configuration, not an
installation script or a request to change any existing server.

```json
[
  {
    "id": "node-one-operator",
    "mode": "operator",
    "host": "node-one.private.example",
    "port": 22,
    "user": "deployment",
    "uid": 1001,
    "identityFile": "/var/lib/perch/keys/node-one-operator",
    "knownHostsFile": "/var/lib/perch/keys/node-one-known-hosts"
  }
]
```

For a separately verified root target, the owner must configure a distinct
profile with mode `root`, user `root`, UID 0, and an independent credential.
Nothing generates, installs or authorises a root key or changes SSH settings
automatically. Require an enrolled authenticator on the broker owner account.
Root approvals require fresh password and authenticator/backup code each time.
Remote operator approvals also require an individual approval; recurring rules
remain available **only** in legacy local mode.

## Execution contract

- `list_execution_targets` provides IDs, access levels and account/host labels.
  No private keys or paths are returned.
- `request_command` accepts `target_id`; the default `local` works only in
  legacy local mode. A target is bound to the approval, including configuration
  and key/host pin fingerprints. An idempotency key cannot change identities.
- The server checks the target before consuming an approval. Approval is
  client-specific, expires after ten minutes, and is consumed at most once.
  Changing the owner's authentication cancels unused root approvals. The
  dashboard lets the owner revoke unused approvals, and client disable also
  revokes them. There are no recurring root rules.
- SSH uses strict host checking, only configured identity, no forwarding or
  agent, no ambient SSH config and no interactive input. The remote script
  verifies the expected UID and physical directory prior to running the exact
  command. A remote timeout is also applied; connection loss does not prove the
  remote process stopped. Check the host before retrying an interrupted job.
- This is general server administration, not a sandbox or a way of making
  untrusted code safe. A command may deliberately start services or persistent
  work. Operator and especially root command text and outputs are sensitive.

## Release and verification

Test target configuration on isolated hosts under ordinary non-root accounts
first. Verify exact UID, directory, timeout, separate root proof, denial,
revocation, expiration, duplicate attempts, identity change and client
isolation; check that existing local-mode tests still pass. Probe root only
after the owner has authorised that specific deployment and root request.
Do not merge or activate the broker on a live system merely because unit tests
passed. Retain the current scoped service as rollback/recovery until the
independent broker and actual protected connections are verified.

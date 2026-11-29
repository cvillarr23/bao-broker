# bao-broker

Phone-approved, time-limited elevation of OpenBao access for AI agent sessions.

An agent normally runs with a narrow baseline OpenBao token. When it needs wider
access, it asks bao-broker. You get a push notification with **Approve 1h**,
**Approve 8h** and **Deny**. When you approve, the agent receives a short-lived,
non-renewable token for its own session, delivered response-wrapped, so the
broker never sees it. Every step is logged.

bao-broker was built for [devbox](https://github.com/cvillarr23/devbox), which
ships the matching client, `devbox bao-elevate`. Any client that speaks the HTTP
API below can use it.

## How it works

1. A client sends `POST /v1/requests` with its baseline OpenBao token, a session
   name, a reason, and the TTL it wants.
2. The broker checks the token against OpenBao (`auth/token/lookup-self`, using the
   caller's own token). It must come from an allowed Kubernetes-auth role,
   namespace and ServiceAccount, and hold that role's baseline policy.
3. The broker publishes an [ntfy](https://ntfy.sh) notification with three links.
   Each link is single-use and valid for 2 minutes. Using any one of them cancels
   the others.
4. The approver opens a link and confirms on a page served by the broker. The
   confirmation is protected by an Origin check, a CSRF cookie and nonce, and,
   when configured, an identity header set by your reverse proxy.
5. The broker creates a token from a fixed OpenBao token role and policy, wrapped
   for 2 minutes. The client long-polls `GET /v1/requests/{id}/wait`, receives the
   wrapping token once, and unwraps it directly against OpenBao.

## Requirements

- OpenBao (or Vault) with the Kubernetes auth method.
- An ntfy server and topic. A publish-only access token is recommended.
- A reverse proxy in front of the approval port that only your approvers can
  reach. Tailscale serve or the Tailscale Kubernetes ingress works well: it
  terminates TLS and sets `Tailscale-User-Login`, which `APPROVER_LOGIN` checks.
- Kubernetes, so the broker and its clients get projected ServiceAccount tokens.

## Installation

The container image is `ghcr.io/cvillarr23/bao-broker`. Images are tagged
`main`, `sha-<commit>` and release versions. Pin a digest in production.

The broker listens on two ports. Expose them differently:

| Port | Purpose | Who reaches it |
|---|---|---|
| `8080` | Client API (`/v1/...`) | Agent pods only (restrict with a NetworkPolicy) |
| `8081` | Approval pages (`/a/...`) | Only the reverse proxy |

Both ports serve `GET /healthz`.

### OpenBao setup

The broker logs in with its own Kubernetes-auth role and needs only the right to
mint tokens from one token role:

```hcl
# policy: bao-broker
path "auth/token/create/devbox-elevated" { capabilities = ["update"] }
path "auth/token/revoke-accessor"        { capabilities = ["update"] }
path "auth/token/lookup-accessor"        { capabilities = ["update"] }
```

```sh
bao policy write bao-broker bao-broker.hcl
bao policy write devbox-elevated devbox-elevated.hcl   # what an approval grants

bao write auth/token/roles/devbox-elevated \
  allowed_policies=devbox-elevated \
  disallowed_policies=root,admin,bao-broker \
  orphan=true renewable=false token_type=service \
  token_explicit_max_ttl=8h

bao write auth/kubernetes/role/bao-broker \
  bound_service_account_names=bao-broker \
  bound_service_account_namespaces=bao-broker \
  audience=openbao token_policies=bao-broker \
  token_ttl=15m token_max_ttl=15m
```

`testdata/policies/` has example `bao-broker` and `devbox-elevated` policies.
Keep `sys/*`, `auth/token/create*` and the broker's own secrets denied in the
elevated policy.

Clients need their own Kubernetes-auth role with a narrow baseline policy, and an
entry in `BROKER_ROLES`.

## Configuration

Set with environment variables.

| Variable | Required | Default | Meaning |
|---|---|---|---|
| `BROKER_ROLES` | yes | | Comma-separated `role:namespace:serviceaccount:baseline-policy:elevated-policy` entries. A request is accepted only from a token matching one entry, and gets that entry's elevated policy. |
| `PUBLIC_URL` | yes | | Origin of the approval pages, for example `https://bao-broker.example.ts.net`. It's used in links and for the Origin check. |
| `NTFY_URL` | yes | | ntfy server URL. |
| `NTFY_TOPIC` | yes | | Topic for approval notifications. |
| `NTFY_TOKEN` | no | | ntfy access token. |
| `APPROVER_LOGIN` | no | | If set, only a request whose `Tailscale-User-Login` header equals this value can approve. Set it, and make sure only the proxy reaches port 8081. |
| `BAO_ADDR` | no | `http://openbao.openbao.svc:8200` | OpenBao address. |
| `BAO_K8S_MOUNT` | no | `kubernetes` | Kubernetes auth mount. |
| `BAO_ROLE` | no | `bao-broker` | The broker's own Kubernetes-auth role. |
| `BAO_SA_TOKEN_FILE` | no | `/var/run/secrets/openbao/token` | Projected ServiceAccount token used for that login. |
| `BAO_TOKEN_ROLE` | no | `devbox-elevated` | Token role used to mint elevated tokens. |
| `API_ADDR` | no | `:8080` | Client API listen address. |
| `APPROVAL_ADDR` | no | `:8081` | Approval page listen address. |

Fixed limits: an elevated token lasts at most 8 hours. Each session can have one
pending request, and at most 3 requests per hour; there are at most 10 requests
per hour in total.

## Client API

All endpoints need `Authorization: Bearer <baseline token>` and
`X-Devbox-Session: <name>`.

| Method and path | Purpose |
|---|---|
| `POST /v1/requests` | Body `{"reason": "...", "paths": ["secret/app/*"], "ttl": "1h"}`. Returns `{"id": "...", "expires_at": "..."}`. |
| `GET /v1/requests/{id}/wait` | Long-poll, about 30 seconds per call. Returns the status, and on approval the wrapping token, once. |
| `POST /v1/sessions/self/revoke` | Revoke the caller session's current elevated token. |

Unwrap the wrapping token with `POST /v1/sys/wrapping/unwrap` on OpenBao. If the
unwrap fails, treat the token as intercepted and revoke.

## Security model

- **The approval grants the elevated policy's full scope.** The `paths` in a
  request are shown to the approver and recorded in token metadata, but they
  don't narrow the token. Scope access with the elevated policy.
- **The session name is a label.** The broker verifies the role, namespace and
  ServiceAccount, but not which session in a pod sent the request. Treat agents
  that share a pod and ServiceAccount as one trust domain.
- **It's only a boundary if clients can't get around it.** A client that can mint
  ServiceAccount tokens for the broker's ServiceAccount, or that holds other
  OpenBao credentials, can bypass it. Combine it with RBAC that denies
  `serviceaccounts/token` and Secret access.
- **The approval port must be reachable only through the proxy.** Otherwise a
  caller could forge the identity header.
- **State is in memory, with a single replica.** A restart drops pending requests
  and open approval pages. Issued tokens still expire on their own, and their
  accessors are in the logs, so they can be revoked.

## Logs

JSON on stdout, one line per event: `request.created`, `notify.sent`,
`approval.viewed`, `request.approved`, `request.denied`, `request.expired`,
`token.issued` (accessor, policy, TTL), `token.delivered`, `token.revoked`,
`auth.rejected`, `ratelimit.hit`, `approval.csrf_failed` (with a reason) and
`approval.replayed`. Tokens, wrapping tokens and link tokens are never logged.

## Development

```sh
go test -race ./...

# Integration tests against a real dev server:
bao server -dev -dev-root-token-id=root &
BAO_ADDR=http://127.0.0.1:8200 BAO_TOKEN=root go test -tags integration ./...
```

The integration tests apply `testdata/policies/*.hcl` and check that:
- the broker can't mint `root` or `admin` tokens, or write policies;
- an elevated token can't reach `sys/`, `auth/token/create` or the broker's
  secrets;
- tokens are non-renewable and capped at 8 hours;
- a wrap unwraps only once;
- revoke works.

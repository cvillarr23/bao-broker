# bao-broker

Short-lived, phone-approved OpenBao elevation for devbox agent sessions
(cvillarr23/homelab-deployment#163, epic cvillarr23/devbox#1).

A devbox session normally holds only its baseline OpenBao token (KV under
`secret/<devbox-namespace>/*`). When an agent needs more, it runs
`devbox bao-elevate --reason "..."`. The broker pushes an ntfy notification
with **Approve 1h / Approve 8h / Deny**. The approver confirms on a tailnet-only
page, and the broker mints a non-renewable token from a fixed policy and hands it
to the session **response-wrapped**.

The cluster manifests, the policies and the OpenBao setup script live in
`homelab-deployment` (`apps/bao-broker/`, `scripts/openbao-bao-broker-setup.sh`).
The CLI lives in `devbox` (cvillarr23/devbox#125).

## Flow

1. The CLI sends `POST /v1/requests` (`:8080`) with
   `Authorization: Bearer <baseline token>`, `X-Devbox-Session: <name>` and
   `{reason, paths, ttl}`. It gets back `{id, expires_at}`.
2. The broker calls `auth/token/lookup-self` **with the caller's own token**, so
   the broker needs no lookup privilege. It accepts the request only if the
   token's k8s-auth `role`, `service_account_namespace` and
   `service_account_name` match a `BROKER_ROLES` entry and the token holds that
   entry's baseline policy. The baseline token is never stored or logged.
3. ntfy push: session, reason, paths, TTL and request id, plus three `view` actions. Each opens
   `PUBLIC_URL/a/<token>`: 32 random bytes, stored only as a SHA-256, valid for
   2 minutes, single use. Using any one of the three burns the other two.
4. `GET /a/<token>` (`:8081`) shows the request again without consuming the link,
   and sets a `__Host-` SameSite=Strict CSRF cookie bound by HMAC to a form
   nonce. `POST /a/<token>` checks the Origin, the cookie and the nonce. When
   `APPROVER_LOGIN` is set, it also checks the `Tailscale-User-Login` header.
   Then it consumes the link atomically, so of two racing taps exactly one wins.
5. On approval the broker calls `auth/token/create/devbox-elevated` with
   `X-Vault-Wrap-TTL: 120s`. The broker never sees the token itself, only the
   wrapping token and the wrapped accessor.
6. The CLI long-polls `GET /v1/requests/{id}/wait` (30s rounds). The wrapping
   token is returned **once**, only to the same role and session. The CLI unwraps
   it against OpenBao into a session-local file. Deny, expiry or failure return
   that status.
7. Revoke: `POST /v1/sessions/self/revoke`, or the **Revoke** button on the
   "approved" ntfy summary. A new approval for a session revokes that session's
   previous token.

Limits: one pending request per session, 3 requests per session per hour,
10 per hour in total.

## Threat model and its limits

- **The session name is self-asserted.** Every session in a devbox pod shares one
  ServiceAccount and UID. What the broker proves is the role and namespace; the
  session name is a label for the approver.
- **It isn't a boundary while the devbox pod holds cluster-admin.** Such a pod can
  mint the broker's own ServiceAccount token
  (cvillarr23/homelab-deployment#165). Until then the broker is a consent and
  audit layer.
- The approval port must be reachable **only** from the Tailscale ingress proxy.
  homelab-deployment enforces this with a NetworkPolicy. Otherwise a pod could
  forge `Tailscale-User-Login`.
- State is in memory with a single replica. A restart drops pending requests.
  Issued tokens still expire on their own, and their accessors are in the logs.

## Logs

JSON on stdout, one line per event: `request.created`, `notify.sent`,
`approval.viewed`, `request.approved`, `request.denied`, `request.expired`,
`token.issued` (accessor, policy, ttl), `token.delivered`, `token.revoked`,
`auth.rejected`, `ratelimit.hit`, `approval.csrf_failed`, `approval.replayed`.
No token, wrapping token or link token is ever logged.
`TestLogsCarryNoSecrets` checks this.

## Configuration

| env | meaning |
|---|---|
| `BROKER_ROLES` | `role:namespace:serviceaccount:baseline-policy:elevated-policy`, comma-separated |
| `PUBLIC_URL` | approval UI origin, e.g. `https://bao-broker.<tailnet>.ts.net` |
| `NTFY_URL`, `NTFY_TOPIC`, `NTFY_TOKEN` | ntfy publish target |
| `APPROVER_LOGIN` | optional; required value of `Tailscale-User-Login` |
| `BAO_ADDR` | default `http://openbao.openbao.svc:8200` |
| `BAO_ROLE`, `BAO_K8S_MOUNT`, `BAO_SA_TOKEN_FILE` | broker's own k8s login (`bao-broker`, `kubernetes`, `/var/run/secrets/openbao/token`) |
| `BAO_TOKEN_ROLE` | default `devbox-elevated` |
| `API_ADDR`, `APPROVAL_ADDR` | default `:8080`, `:8081` |

## Tests

```
go test -race ./...
# against a real dev server:
bao server -dev -dev-root-token-id=root &
BAO_ADDR=http://127.0.0.1:8200 BAO_TOKEN=root go test -tags integration ./...
```

The integration test applies `testdata/policies/*.hcl` and the `devbox-elevated`
token role. Those mirror homelab-deployment's
`scripts/openbao-bao-broker-setup.sh`, so keep the two in sync. It checks:
- the broker can't mint `admin` or `root` tokens, or write policies
- an elevated token can't touch `sys/`, `auth/token/create` or `secret/bao-broker/*`
- a token isn't renewable and is capped at 8h
- a wrap unwraps only once and dies at its TTL
- revoke works

## Limits

- **Paths are informational.** Every approved token gets the fixed elevated
  policy (`devbox-elevated`: KV v2 under `secret/`, with explicit denies on
  `sys/*`, `auth/token/create*` and the broker's own secrets). The paths an agent
  names are shown to the approver and recorded in token metadata, but they don't
  narrow the token. Enforcing them would mean the broker writing OpenBao policies
  at runtime (`sys/policy`), a far more dangerous right than it has now.
- **The session name is a label, not an identity.** Sessions in one devbox pod
  share its ServiceAccount, so the broker can verify the role, namespace and
  ServiceAccount but not which session sent `X-Devbox-Session`. It's shown to the
  approver as the session's claim. Treat agents in one pod as one trust domain
  (they already share `~/.vault-token`).
- **It's a consent and audit layer while the pod can mint ServiceAccount tokens.**
  An agent with cluster-admin can bypass it (homelab-deployment#165 narrows that).

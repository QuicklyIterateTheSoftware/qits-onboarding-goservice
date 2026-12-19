# qits-onboarding-goservice

The application **`qits-onboarding`** (epic qits-2749): one-time onboarding
tokens that bring a person, a device, a workstation or a target onto the
platform's private network. An admin (or the platform itself) mints a token on
the private API; the person on the other end redeems it once, on the public
page or with the one-line script, for a WireGuard tunnel.

- Host `onboarding.qits.<domain>`, routes `/onboarding`, database `qits_onboarding`.
- Go, module `qits.wohlben.eu/qits-onboarding-goservice`, on Postgres with sqlc
  (pgx/v5) and the qits-integrations-golib parts every Go service uses.
- This repository so far carries the private side (qits-4238). The public claim
  of `/onboarding` on qits-public, the redeem, the page and the one-line script
  come with qits-4239; the PERSON hand-over with qits-4240.

## Tokens

A token is `qits_onb_<k>_` followed by base64url(32 random bytes), unpadded:
54 characters. `<k>` is the kind letter, so the one-line script dispatches with
no network call:

| Kind | Letter | Owner | What redeeming it does |
|---|---|---|---|
| `PERSON` | `p` | the sponsor: the minting admin | a tunnel, then a registration with qits-idp (qits-4240) |
| `DEVICE` | `d` | the caller, or `ownerUserId` | a tunnel for a phone or tablet |
| `WORKSTATION` | `w` | the caller, or `ownerUserId` | a tunnel for a workstation |
| `TARGET` | `t` | none: `targetId`, a target qits-system knows | the node tunnel and the qits-system install |

- Only the token's sha256 is stored (`ob_token.token_hash`). The token string is
  in the mint answer and nowhere else: never in a list, the audit, or a log line.
- The state is derived, never stored: `REVOKED` if revoked, else `REDEEMED` if
  redeemed, else `EXPIRED` once `expiresAt` has passed, else `ACTIVE`.
- A lifetime (`ttl`) is a Go duration from `1h` to `QITS_ONBOARDING_MAX_TTL`
  (default `168h`); without one, `QITS_ONBOARDING_DEFAULT_TTL` (default `24h`).

## Private API: `/onboarding/api`

`docs/openapi.yml` is the full document, served at `/onboarding/q/openapi`.
`qits:system` is admitted everywhere.

| Method, path | Roles | |
|---|---|---|
| `POST /onboarding/api/tokens` | `qits:admin`, `qits:system` | `{kind, label, ttl?, targetId?, ownerUserId?}` → 201 `{id, kind, label, state, expiresAt, token, pageUrl, redeemUrl, line}` |
| `GET /onboarding/api/tokens?state=&kind=&limit=` | `qits:admin`, `qits:agent`, `qits:system` | → `{tokens: [...]}`, newest first, never a token or hash |
| `DELETE /onboarding/api/tokens/{id}` | `qits:admin`, `qits:system` | → 200 the token; only an ACTIVE one, else 409 `{"error":"not-active"}` |
| `GET /onboarding/api/audit?tokenId=&limit=` | `qits:admin`, `qits:agent`, `qits:system` | → `{entries: [...]}`, newest first (limit default 100, max 1000) |

Mint rules; each breach is 400 `{"error":"bad-request","detail":"…"}`:

- `PERSON` takes no `ownerUserId`; its sponsor is the caller, which must be a
  person, so a plain service client is refused.
- `DEVICE`, `WORKSTATION`: the owner is the caller. An admin may set
  `ownerUserId` for someone else; a service client must (the recovery path).
- `TARGET` needs `targetId`, read with qits-system `GET /system/api/targets/{id}`
  and the service's own bearer: a 404 there is a 400 here, qits-system out of
  reach a 502 `{"error":"upstream"}`. It takes no `ownerUserId`.

The answer carries what the person needs, built on `QITS_ONBOARDING_PUBLIC_BASE`
(default `https://public.qits.<domain>/onboarding`):

- `pageUrl`: `<base>/#t=<token>`. The token is in the fragment, so loading the
  page does not send it.
- `redeemUrl`: `<base>/redeem`.
- `line`: for a TARGET `curl -fsSL <base> | sudo env QITS_ONBOARDING_TOKEN=<token> sh`,
  for the others `curl -fsSL <base> | sh`, which asks for the token on the terminal.

For example, as an admin:

```sh
curl -fsS -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"kind":"WORKSTATION","label":"my laptop","ttl":"2h"}' \
  https://onboarding.qits.<domain>/onboarding/api/tokens
curl -fsS -H "Authorization: Bearer $TOKEN" 'https://onboarding.qits.<domain>/onboarding/api/tokens?state=ACTIVE'
curl -fsS -X DELETE -H "Authorization: Bearer $TOKEN" https://onboarding.qits.<domain>/onboarding/api/tokens/<id>
curl -fsS -H "Authorization: Bearer $TOKEN" https://onboarding.qits.<domain>/onboarding/api/audit
```

## Audit

Every mint and revoke, refused or failed ones too, writes one `ob_audit` row
(actor, roles, operation, token id, outcome, reason) and one log line with
`token_id`, `kind`, `actor` and `outcome`. `token_hint`, the first 12 hex
characters of the token's sha256, names a token without being it. A row that
cannot be written is a WARN and does not change the answer.

## Configuration

| Name | Default |
|---|---|
| `QITS_HTTP_ADDR` / `QITS_HTTPS_ADDR` | `:8080` / `:443` |
| `QITS_PUBLIC_CLAIM_ENABLED` | `true` (read; the claim itself comes with qits-4239) |
| `QITS_ONBOARDING_PUBLIC_BASE` | `https://public.qits.<QITS_DOMAIN>/onboarding` |
| `QITS_ONBOARDING_DEFAULT_TTL` / `QITS_ONBOARDING_MAX_TTL` | `24h` / `168h` |
| `QITS_NETWORK_ACCESS_URL` | `https://network-access.qits.<QITS_DOMAIN>/network-access` |
| `QITS_IDP_URL` | `https://idp.qits.<QITS_DOMAIN>/idp` |
| `QITS_SYSTEM_URL` | `https://system.qits.<QITS_DOMAIN>/system` |

The database (`QITS_RESOURCE_DB_*`), the idp client (`QITS_RESOURCE_IDP_*`) and
the certificate files come from the deployer (`.config/qits/deployments.yml`).

## When nothing connects

TODO (qits-4239): the recovery sequence — mint a DEVICE token with this
service's own client credentials from the node, over the private network,
when no tunnel works — is written here and checked live with the public side.

## Build and test

```sh
sqlc generate            # after changing migrations/ or internal/store/queries/; commit the result
go vet ./...
gotestsum --junitfile .qits-reports/go-root.xml -- -coverprofile=.qits-reports/go-cover.out ./...
```

The tests start an embedded Postgres (pgtest). The contracts suite
(`internal/contracts`) links libpact_ffi 0.5.12 with cgo: the ci-slot image has
both; elsewhere point `CGO_LDFLAGS=-L<dir>` and `LD_LIBRARY_PATH=<dir>` at the
library and give cgo a C compiler. Rewrite golden masters, pacts and entity
docs with:

```sh
QITS_GOLDEN_UPDATE=true go test ./internal/contracts/...
```

## Layout

```
main.go                     config → auth.FromEnv → telemetry → db.OpenFromEnv → db.Migrate → tlsserve.Serve
internal/config             the environment above
internal/tokens             the domain: mint, list, revoke, the token form and derived state
internal/audit              ob_audit rows and log lines
internal/api                /onboarding/api handlers, /onboarding/q health and openapi
internal/clients            the qits-system client
internal/ingress            the edge's gate, session gate and CORS (ingress: direct)
internal/store              sqlc on pgx/v5 (generated, committed) and its queries
internal/testkit            embedded Postgres, fake qits-idp, fake qits-system
internal/contracts          openapi check, golden masters, pacts, call guard, entity docs
migrations/                 V0001__onboarding.sql
docs/                       openapi.yml, entities.json, database/
```

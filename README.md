# qits-onboarding-goservice

The application **`qits-onboarding`** (epic qits-2749): one-time onboarding
tokens that bring a person, a device, a workstation or a target onto the
platform's private network. An admin (or the platform itself) mints a token on
the private API; the person on the other end redeems it once, on the public
page or with the one-line script, for a WireGuard tunnel.

- Host `onboarding.qits.<domain>`, routes `/onboarding`, database `qits_onboarding`.
- Go, module `qits.wohlben.eu/qits-onboarding-goservice`, on Postgres with sqlc
  (pgx/v5) and the qits-integrations-golib parts every Go service uses.
- The private side (qits-4238), the public side on qits-public, at
  `https://public.qits.<domain>/onboarding` (qits-4239), and on the public
  ingress, at `https://qits.public.<domain>:8443/onboarding` (qits-5347), and the
  PERSON hand-over (qits-4240).

## Tokens

A token is `qits_onb_<k>_<key>~<secret>`: `<key>` the token's download key
(below), `<secret>` base64url(32 random bytes), unpadded; 190 characters. A
token minted before qits-5197 is `qits_onb_<k>_<secret>` (54 characters) and is
redeemed until it expires. `<k>` is the kind letter, so the one-line script
dispatches with no network call:

| Kind | Letter | Owner | What redeeming it does |
|---|---|---|---|
| `PERSON` | `p` | the sponsor: the minting admin, until the hand-over | a tunnel, then a registration with qits-idp; the peer then goes to the new user |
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
(default: the public ingress when the deployer names it, else
`https://public.qits.<domain>/onboarding`; [Configuration](#configuration)):

- `pageUrl`: `<base>/?k=<key>#t=<token>`. The token is in the fragment, so loading the
  page does not send it; the key in the query gets the page past the public entry.
- `redeemUrl`: `<base>/redeem`.
- `line`: for a TARGET `curl -fsSL -H 'Qits-Key: <key>' <base> | sudo env QITS_ONBOARDING_TOKEN='<token>' sh`,
  for the others `curl -fsSL -H 'Qits-Key: <key>' <base> | sh`, which asks for the token on the
  terminal (qits-landing puts the token's environment before the last `sh`).

For example, as an admin:

```sh
curl -fsS -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"kind":"WORKSTATION","label":"my laptop","ttl":"2h"}' \
  https://onboarding.qits.<domain>/onboarding/api/tokens
curl -fsS -H "Authorization: Bearer $TOKEN" 'https://onboarding.qits.<domain>/onboarding/api/tokens?state=ACTIVE'
curl -fsS -X DELETE -H "Authorization: Bearer $TOKEN" https://onboarding.qits.<domain>/onboarding/api/tokens/<id>
curl -fsS -H "Authorization: Bearer $TOKEN" https://onboarding.qits.<domain>/onboarding/api/audit
```

## Public side: `public.qits.<domain>/onboarding`

The service claims `/onboarding` on qits-public itself (`.config/qits/public.yml`,
qits-integrations-golib `publicclaim` over its workload certificate, behind
`QITS_PUBLIC_CLAIM_ENABLED`), and registers it at the public ingress too
(`.config/qits/endpoints.yml`, `publicclaim.ServeIngress`), so that it answers at
`https://qits.public.<domain>:8443/onboarding` with the same access while the public
services move there (qits-5347; `public.yml` goes once the ingress has port 443). The
two are independent: a failure at one only logs. It serves both from its own mux
(`internal/public`):
anonymous, no cookies, `Cache-Control: no-store` on every answer. Nothing else is
public: `/onboarding/api` and `/onboarding/q` are 404 there, and the private host
never serves these routes.

| Method, path | |
|---|---|
| `GET /onboarding` | the one-line script (`text/x-shellscript`); an `Accept` naming `text/html` (a browser) gets 308 to `/onboarding/` |
| `GET /onboarding/` | the redeem page |
| `POST /onboarding/redeem` | `{token, publicKey, name, client?}` → 201 `{kind, peerId, tunnelIp, edge, next}`; `OPTIONS` is the CORS preflight |
| `GET /onboarding/qits-node-tunnel` | the node helper, from memory; 503 `Retry-After: 30` until the first fetch |

Anything else under the prefix is 404.

**The redeem** reads at most 4 KiB of JSON. `publicKey` is a WireGuard public
key (44 characters of base64 over 32 bytes); `name` a DNS label, `node` by
default for a TARGET and required otherwise. In one transaction it locks the
token row (`SELECT … FOR UPDATE`, so of two parallel redeems one wins), then:

- `DEVICE`, `WORKSTATION`, `PERSON`: qits-network-access
  `POST /network-access/api/enrollments` `{ownerUserId, name, publicKey, management}`
  for the token's owner (a PERSON's peer is the sponsor's until the hand-over).
  `management` is `MANUAL`, except for a `DEVICE` token redeemed with the optional
  body field `client: "qits-app"` (the qits Android app) or `"qits-cli"`: that peer is
  `CLIENT`, kept current by a qits client that refreshes its own config. Any other
  `client`, an unknown one too, is ignored (`MANUAL`); the `OK` audit row of a
  `CLIENT` redeem says `client=<client>`.
- `TARGET`: `POST /network-access/api/nodes/{targetId}/join` `{name, publicKey}`.
- `PERSON` also: qits-idp `POST /idp/api/register-tokens`; `next.register` is
  `https://idp.qits.<domain>/idp/register?token=…`, to open once the tunnel is up.
- the token is marked `REDEEMED` with the peer, and the transaction commits.

Both calls carry the service's own client-credentials bearer. A failure after the
peer exists revokes it (`POST /network-access/api/peers/{id}/revoke`) and leaves
the token `ACTIVE`, so the person can try again.

| Answer | When |
|---|---|
| 201 | the tunnel: `edge` exactly as qits-network-access answered it, and `next` (`register` for a PERSON, `idp` for a device or workstation, `targetId` for a TARGET) |
| 400 `bad-request` | not JSON, a missing field, a bad key or name; `detail` never echoes the token |
| 403 `token-refused` | unknown, redeemed, expired or revoked: one answer for all four (the audit row says which) |
| 409 `name-taken` | qits-network-access holds the name or the key already |
| 413 `too-large` | over 4 KiB |
| 503 `try-again`, `Retry-After: 5` | no edge has reported yet, or qits-network-access or qits-idp is out of reach |

Every answer carries `Access-Control-Allow-Origin: *`: qits-public serves the
page in a sandbox (`allow-scripts allow-forms allow-downloads`), an opaque origin, so its fetch
sends `Origin: null`. No credentials are ever involved.

Every redeem writes one `REDEEM` audit row with actor `public`, its outcome and
its reason (`unknown`, `redeemed`, `expired`, `revoked`, `bad-request`,
`name-taken`, `no-edge`, `upstream`), and the peer id when one was made.

**The page** is one static HTML file with inline CSS and JS and no outside
requests. It takes the token from `#t=` (and drops the fragment from the address
bar) or a paste field, makes an X25519 key pair with WebCrypto, sends only
`{token, publicKey, name}`, and renders the wg-quick config with the private key
filled in on the device, in the format qits-network-access's `PeerConfig` writes
(an app flavour with a `DNS` line, a Linux flavour with `resolvectl`): a textarea,
a download button (`qits.conf`, a Blob made in the page), a copy button and a QR code (`static/qrcode.js`, Kazuhiko Arase's MIT encoder,
vendored with its licence). It links the next step, the Android app
(`/artifacts/public/apk/qits-landing-kotlinapp/latest`) and the CLI
(`/artifacts/public/cli/qits/latest`). The sandbox allows downloads (`allow-downloads`), so the
config can be saved, copied or scanned; the download is built in the page from the
text shown and never sent anywhere.

**The one-line script** is POSIX `sh`. It reads the token from
`QITS_ONBOARDING_TOKEN` or asks on `/dev/tty` with echo off, and never puts it in
an argument or prints it. It dispatches on the kind letter:

- `t` (as root, systemd): fetch `/onboarding/qits-node-tunnel` to
  `/usr/local/bin/qits-node-tunnel`, run `qits-node-tunnel redeem --url <base> --name <name>`
  with the token in `QITS_ONBOARDING_TOKEN` and its key in `QITS_ONBOARDING_KEY`, wait for qits-system over the tunnel,
  and with `QITS_SYSTEM_RUNNER_REGISTRATION_TOKEN` set run its install.
- `w`, `d`, `p` (Linux): download the `qits` CLI from the public artifacts,
  check its sha256 against `latest.json`, install it to `~/.local/bin`, and run
  `qits onboarding --name <name>` with the token in `QITS_ONBOARDING_TOKEN` and
  the script's own base in `QITS_ONBOARDING_PUBLIC_BASE` (qits-4233). That one
  command redeems the token with `client: qits-cli` and brings the
  network-access companion up in Docker on the peer, exactly as `qits
  network-access up` does: the key is made in the companion's volume and never
  leaves the machine, no wg-quick file is written, and `qits network-access
  status` keeps the tunnel current from then on. **Docker is required**: the
  script hints when `docker` is not on PATH, and the CLI checks Docker before it
  spends the token (its exit 3, which the script reports as "the token was not
  used"). The CLI downloads the companion's image from the public host
  (`/artifacts/public/companion/latest.json` and `/latest`), checks its sha256
  and size and loads it into Docker, unless Docker has it already.
  `QITS_COMPANION_IMAGE=<image>:<version>` is passed on as `--companion-image`,
  an override for an image already in Docker. The next step it prints is
  the sign-in, `qits login` (the CLI prints the whole line, with `--idp-url`),
  after a PERSON's registration. Elsewhere it points at the page.

**The node helper** is fetched from qits-network-access
(`GET /network-access/api/nodes/qits-node-tunnel`) at boot, then hourly, and kept
in memory; a failed refresh keeps the last good copy. Readiness waits for the
first fetch at most 30 s. No public request causes a fetch.

## Download keys (qits-5197)

Each public entry (qits-public, the public ingress) is to answer a path that is not `access: open` only to a request with a
valid download key (qits-integrations-golib `downloadkey`), checked offline before
any service is asked. qits-onboarding is an issuer (`issuer: true` in
`.config/qits/public.yml` and `endpoints.yml`):

- **The signing key** is one Ed25519 key, made by the first task that finds none and
  stored in `ob_signing_key` (insert-if-absent and read back in one transaction, so two
  tasks starting at once sign with the same key); it survives a restart and a rollback,
  and never reaches a log, an answer, a golden master or a pact.
- **Every token carries a key**: `qits_onb_<k>_<key>~<secret>`, the key expiring with the
  token, with a fresh key id stored in `ob_token.key_id`. The key alone joins nobody: the
  redeem hashes the whole token, as before. The script, the page and the lines send it as
  `Qits-Key` (the page also as `?k=`, on the redeem for its CORS preflight and on its APK
  and CLI links); the programs the script runs get it as `QITS_ONBOARDING_KEY`.
- **Both entries learn it over their sessions** (one publicclaim `Issuer` for both, so a
  key that ends is refused at both): after
  the claim, the ended backlog (every revoked token's key, and every key redeemed at
  least 15 minutes ago, while its expiry is ahead), then the public key.
- **A key ends** at once on a revoke (`Issuer.End`), and 15 minutes after a redeem (desk
  ruling 2026-12-25: the script and `qits onboarding` download after the redeem, and may
  retry a half-finished join): every task looks every 30 s (`downloadkeys.Ender`) for
  redeems that passed the 15 minutes since its last look; an end sent twice is harmless.
- A token of the old shape has no key; its lines and page are as before.

## The PERSON hand-over

A PERSON's peer is enrolled for the sponsor at the redeem, because the person has
no user yet. `internal/adopt` hands it to the person once they have registered
with the register token the redeem minted. One loop, every 60 s, started with
the service and stopped before it shuts down. A pass works only while it holds
`pg_try_advisory_lock(0x7169747361646f70)` (`adopt.LockKey`, "qitsadop") on its
own connection, so with several replicas one works and the others skip the pass.
It reads the rows where `kind = 'PERSON'`, `redeemed_at` is set and within the
last 30 days, `adopted_at` and `revoked_at` are null, and a register token and a
peer are recorded (at most 100, oldest first), and for each:

1. qits-idp `GET /idp/api/register-tokens/{register_token_id}` → `{id, createdAt,
   consumedAt, createdUserId}`. While `createdUserId` is null nobody has
   registered: the row is left for the next pass.
2. qits-network-access `POST /network-access/api/enrollments/{peer_id}/owner`
   `{ownerUserId: createdUserId}`.

Both calls carry the service's own bearer.

| Answer | What the row gets |
|---|---|
| 200 | `adopted_user_id` and `adopted_at`; audit `ADOPT OK` |
| 409 `{"error":"not-enrolled"}`: the peer was revoked | `adopted_at`, no user; audit `ADOPT FAILED`, reason `peer-gone`; never tried again |
| 409 `{"error":"taken"}`: the new user already holds an active peer of that name | `adopted_at`, no user; audit `ADOPT FAILED`, reason `name-taken`, and a WARN line; never tried again. The peer stays the sponsor's: a person renames one of the two and hands it over in qits-network-access |
| qits-idp 404 `{"error":"not_found"}`: no such register token | `adopted_at`, no user; audit `ADOPT FAILED`, reason `register-token-gone` |
| anything else (a peer out of reach, a 5xx, a 403) | nothing: a WARN line, tried again on the next pass, no audit row |

The audit's actor is the service's client id (`QITS_RESOURCE_IDP_CLIENT_ID`,
`dev-qits-onboarding`), else `adopt`; the OK row's detail names the new owner.
A row redeemed more than 30 days ago is no longer followed.

## Audit

Every mint, revoke and redeem, refused or failed ones too, and every hand-over
that ends (above), writes one `ob_audit` row
(actor, roles, operation, token id, outcome, reason) and one log line with
`token_id`, `kind`, `actor` and `outcome`. `token_hint`, the first 12 hex
characters of the token's sha256, names a token without being it. A row that
cannot be written is a WARN and does not change the answer.

## Configuration

| Name | Default |
|---|---|
| `QITS_HTTP_ADDR` / `QITS_HTTPS_ADDR` | `:8080` / `:443` |
| `QITS_PUBLIC_CLAIM_ENABLED` | `true`: claim `/onboarding` on qits-public and register it at the public ingress (needs the workload certificate) |
| `QITS_PUBLIC_ENDPOINT_HOST` / `QITS_PUBLIC_ENDPOINT_PORT` | from the deployer (`endpoints.yml`): the public ingress; without them nothing is registered there |
| `QITS_ONBOARDING_PUBLIC_BASE` | `<public origin>/onboarding` (below) |
| `QITS_ONBOARDING_DEFAULT_TTL` / `QITS_ONBOARDING_MAX_TTL` | `24h` / `168h` |
| `QITS_NETWORK_ACCESS_URL` | `https://network-access.qits.<QITS_DOMAIN>/network-access` |
| `QITS_IDP_URL` | `https://idp.qits.<QITS_DOMAIN>/idp` |
| `QITS_SYSTEM_URL` | `https://system.qits.<QITS_DOMAIN>/system` |

The database (`QITS_RESOURCE_DB_*`), the idp client (`QITS_RESOURCE_IDP_*`) and
the certificate files come from the deployer (`.config/qits/deployments.yml`).
The **public origin** is `https://<QITS_PUBLIC_ENDPOINT_HOST>:<QITS_PUBLIC_ENDPOINT_PORT>`
when the deployer sets both (port 443 is left out), else `https://public.qits.<d>`. It
comes from the deployer and not from a constant, so the links move to the public ingress,
and lose the port when the ingress takes 443, without a change of code (qits-5347).
On it are the page and script (`/onboarding`), the CLI
(`/artifacts/public/cli/qits/latest`) and the APK
(`/artifacts/public/apk/qits-landing-kotlinapp/latest`). The other addresses the page and
script hand out are derived from `QITS_DOMAIN`: the sign-in `https://idp.qits.<d>/idp` and
qits-system `https://system.qits.<d>/system`.

## When nothing connects

Every private address needs a tunnel, and a tunnel needs a token from the private
API. When nobody holds a working tunnel, mint a DEVICE token with this service's
own client credentials, from inside its container, over the swarm's private
overlay, then redeem it on the public page, which needs no tunnel. Nothing here
writes a secret to disk or prints one.

Facts the code fixes: the service and qits-idp each serve everything on plain
HTTP `:8080` (tlsserve's default "edge" behaviour, since neither passes an
ingress option to it), the image carries `curl` and `sh`, and the deployer
injects the idp client as environment variables, not swarm secrets
(qits-deployments `idp:client`): `QITS_RESOURCE_IDP_CLIENT_ID`, which is the
client's wire alias `dev-qits-onboarding`, and `QITS_RESOURCE_IDP_CLIENT_SECRET`.
A service client minting DEVICE must name `ownerUserId`.

1. Get a shell on the swarm node running the task:
   `ssh root@<the swarm node>` (run live on 2026-12-20 as `root@46.224.171.33`,
   node `ubuntu-16gb-fsn1-1`).
2. Find the task's container:

   ```sh
   C=$(docker ps -q -f label=com.docker.swarm.service.name=dev-qits-onboarding | head -1)
   ```

3. Find the owner's user id, the qits-idp subject the token is for, from
   qits-idp's database on the private postgres:

   ```sh
   P=$(docker ps -q -f label=com.docker.swarm.service.name=dev-qits-oci-postgresql-private | head -1)
   docker exec "$P" psql -U postgres -d qits_idp_goservice -Atc 'SELECT id, username FROM idp_user'
   OWNER=<the id of your username>
   ```
4. Inside the container, take a token from qits-idp over the overlay and mint
   the DEVICE token from the service itself on `localhost:8080` (the
   credentials stay in the container's environment):

   ```sh
   docker exec -e OWNER="$OWNER" "$C" sh -c '
     set -eu
     bearer=$(curl -fsS -u "$QITS_RESOURCE_IDP_CLIENT_ID:$QITS_RESOURCE_IDP_CLIENT_SECRET" \
       -d grant_type=client_credentials http://dev-qits-idp-goservice:8080/idp/token |
       sed -n "s/.*\"access_token\":\"\([^\"]*\)\".*/\1/p")
     curl -fsS -H "Authorization: Bearer $bearer" -H "Content-Type: application/json" \
       -d "{\"kind\":\"DEVICE\",\"label\":\"recovery\",\"ttl\":\"1h\",\"ownerUserId\":\"$OWNER\"}" \
       http://localhost:8080/onboarding/api/tokens'
   ```

   `dev-qits-idp-goservice` is qits-idp's task name on the overlay (the alias
   `dev-qits-idp` does not resolve); `"$QITS_RESOURCE_IDP_URL/token"` answers
   too (both checked live on 2026-12-20). The answer is the token,
   shown once: `{id, …, token, pageUrl, redeemUrl, line}`. The row is audited as
   MINT by `dev-qits-onboarding`.
5. Open `pageUrl` (`<public origin>/onboarding/?k=<key>#t=<token>`) on the
   phone or laptop: the page redeems it and shows the config and QR code. On a
   Linux workstation run `line` instead. Bring the tunnel up, then mint everything
   else the ordinary way.
6. A token minted and not redeemed is revoked with
   `DELETE /onboarding/api/tokens/<id>` the same way, or simply expires.

If the redeem answers 503 `try-again`, no edge has reported to qits-network-access
yet; if the page does not load, qits-public or the claim is down (the service
logs `public claim` lines; `QITS_PUBLIC_CLAIM_ENABLED=false` turns off both entries).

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
main.go                     config → auth.FromEnv → telemetry → db.OpenFromEnv → db.Migrate → adopt.Run, tlsserve.Serve, publicclaim.Serve and ServeIngress
internal/config             the environment above
internal/tokens             the domain: mint, list, revoke, redeem, the token form and derived state
internal/adopt              the PERSON hand-over loop
internal/public             the public mux: script, page, redeem, node helper (static/ embedded)
internal/audit              ob_audit rows and log lines
internal/api                /onboarding/api handlers, /onboarding/q health and openapi
internal/clients            qits-system, qits-network-access and qits-idp clients
internal/ingress            the edge's gate, session gate and CORS (ingress: direct)
internal/store              sqlc on pgx/v5 (generated, committed) and its queries
internal/testkit            embedded Postgres, fakes of qits-idp, qits-system and qits-network-access
internal/contracts          openapi check, golden masters, pacts, call guard, entity docs
internal/downloadkeys       the signing key, the ended backlog and the 15-minute ender (qits-5197)
migrations/                 V0001__onboarding.sql, V0002__download_keys.sql
docs/                       openapi.yml, entities.json, database/
```

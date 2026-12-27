# qits-onboarding-goservice

Go service implementing `qits-onboarding` (epic qits-2749). Read README.md first.

## Key invariants

- **The token is a secret.** It is answered once, by `POST /onboarding/api/tokens`, and
  never stored (only its sha256), listed, audited or logged. `token_hint` (12 hex of the
  sha256) is what the record may carry. `internal/api` TestTheTokenIsNeverLoggedNorAnsweredAgain
  holds this; keep it passing when adding a log line or a field.
- **State is derived** (`tokens.StateOf`, and the same CASE in `ListTokens`): never add a
  state column. Change both places together.
- **Every mint, revoke and redeem is audited**, a refused or failed one too, through
  `audit.Recorder.Record`; an audit insert failure is a WARN and never changes the answer.
- **Two muxes.** The private handler (`internal/api`) never serves the public routes, and
  the public one (`internal/public`, claimed on qits-public and registered at the public
  ingress) serves only them: never
  `/onboarding/api` or `/onboarding/q`. TestEverythingElseIsNotFound holds both.
- **The redeem is one transaction**: lock the row, make the peer, mark it redeemed, commit;
  any failure after the peer exists revokes it. The page sends only `{token, publicKey,
  name}` (TestThePageNeverSendsThePrivateKey), and the script never puts the token in argv
  or output: helpers get it as `QITS_ONBOARDING_TOKEN`.
- **The PERSON hand-over** (`internal/adopt`) works only while holding the advisory
  lock `adopt.LockKey` (one replica at a time) and closes a row (`adopted_at`) on OK
  and on a refusal that cannot pass (peer-gone, name-taken, register-token-gone), with
  one ADOPT audit row each; a transient failure is a WARN and the next pass retries,
  never an audit row. Its row selection is `ListAdoptable`: keep it and the README's
  list in step.
- **The token form** `qits_onb_<p|d|w|t>_<key>~<base64url 32 bytes>` (qits-5197; the old
  `qits_onb_<k>_<base64url 32 bytes>` is still redeemed) is read by the one-line script, the
  page, the CLI, qits-node-tunnel, qits-landing and the Android app: changing it is a
  cross-repository change.
- **The signing key** (`ob_signing_key`, `internal/downloadkeys`) never leaves the service:
  no log line, answer, golden master or pact (`TestTheSigningKeyIsInNoGoldenMasterNorPact`,
  `TestTheKeyNeverPrintsItself`). A revoke ends its token's key at once (`EndKey`); a redeem
  ends it 15 minutes later (`downloadkeys.Ender`); the session backlog is `downloadkeys.Ended`.
- **Contracts**: `internal/contracts` holds `docs/openapi.yml` to the routes, replays
  `golden-masters/` (the CLI, qits-landing and qits-system build their pacts from them),
  writes this service's own pacts to `pacts/` and runs `contracts.Guard`: a new outbound
  call needs a pact row built from the provider's golden masters, and its provider under
  `contracts.pacts` in `.config/qits/release.yml`.
- **SQLC**: regenerate `internal/store/*.go` with `sqlc generate` whenever `migrations/`
  or `internal/store/queries/` changes, and commit it. Migrations are `V000N__<name>.sql`
  and never edited once released.

-- qits-onboarding (qits-4238): one-time onboarding tokens and their audit.
--
-- A token's state is derived, never stored: REVOKED if revoked_at is set, else
-- REDEEMED if redeemed_at is set, else EXPIRED once expires_at has passed, else
-- ACTIVE. Only the sha256 of the token string is kept; the token itself is shown
-- once, in the mint answer.
CREATE TABLE ob_token (
  id                uuid PRIMARY KEY,
  kind              text NOT NULL CHECK (kind IN ('PERSON','DEVICE','WORKSTATION','TARGET')),
  token_hash        bytea NOT NULL UNIQUE,          -- sha256 of the whole token string
  label             text NOT NULL,                  -- 1..64 chars, free text, shown in lists
  owner_user_id     text,                           -- DEVICE/WORKSTATION: owner; PERSON: sponsor (minter)
  target_id         uuid,                           -- TARGET only
  minted_by         text NOT NULL,                  -- caller sub (or client id)
  minted_at         timestamptz NOT NULL,
  expires_at        timestamptz NOT NULL,
  redeemed_at       timestamptz,
  peer_id           uuid,                           -- set at redeem
  peer_name         text,
  register_token_id uuid,                           -- PERSON: idp register token minted at redeem
  adopted_user_id   text,                           -- PERSON: who registered with it
  adopted_at        timestamptz,
  revoked_at        timestamptz,
  revoked_by        text
);
CREATE TABLE ob_audit (
  id          uuid PRIMARY KEY,
  at          timestamptz NOT NULL,
  actor       text NOT NULL,            -- caller sub / client id; 'public' for a redeem
  roles       text[] NOT NULL DEFAULT '{}',
  operation   text NOT NULL CHECK (operation IN ('MINT','REVOKE','REDEEM','ADOPT')),
  token_id    uuid,                     -- null when the token is unknown
  token_hint  text,                     -- first 12 hex of sha256(token), for unknown tokens too
  kind        text,
  outcome     text NOT NULL CHECK (outcome IN ('OK','REFUSED','FAILED')),
  reason      text,                     -- unknown|used|expired|revoked|bad-request|name-taken|no-edge|upstream
  peer_id     uuid,
  detail      text
);
CREATE INDEX ob_audit_at ON ob_audit (at DESC);
CREATE INDEX ob_audit_token ON ob_audit (token_id);

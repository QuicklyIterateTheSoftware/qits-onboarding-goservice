-- qits-onboarding (qits-5197): download keys. A token is minted as
-- qits_onb_<k>_<key>~<secret>, its <key> a download key (qits-integrations-golib
-- downloadkey) that the public entries check before they forward a request.
--
-- ob_signing_key holds the service's one Ed25519 signing key: generated once, by
-- the first task that finds none (INSERT ... ON CONFLICT DO NOTHING, then everyone
-- reads the stored one), and kept here so it survives a restart and a rollback.
-- Its seed is the private key: it never leaves this table but into the running
-- service, never into a log, an answer, a golden master or a pact.
CREATE TABLE ob_signing_key (
  id         smallint PRIMARY KEY CHECK (id = 1),     -- one key
  seed       bytea NOT NULL CHECK (length(seed) = 32), -- the Ed25519 private key seed
  created_at timestamptz NOT NULL
);

-- The key id of the token's download key, base64url of its 16 bytes (22
-- characters), as an `ended` line names it. Null for a token of the old shape
-- qits_onb_<k>_<secret>, which carries no key.
ALTER TABLE ob_token ADD COLUMN key_id text;

-- The ended keys: revoked, or redeemed (ended 15 minutes after the redeem), and
-- not yet expired.
CREATE INDEX ob_token_keyed ON ob_token (expires_at) WHERE key_id IS NOT NULL;

-- name: InsertToken :one
INSERT INTO ob_token (id, kind, token_hash, label, owner_user_id, target_id, minted_by, minted_at, expires_at)
VALUES (@id, @kind, @token_hash, @label, sqlc.narg('owner_user_id'), sqlc.narg('target_id'), @minted_by, @minted_at, @expires_at)
RETURNING *;

-- name: GetToken :one
SELECT * FROM ob_token WHERE id = @id;

-- name: ListTokens :many
-- The state filter is the derived state at @now: REVOKED, REDEEMED, EXPIRED or ACTIVE.
SELECT * FROM ob_token
WHERE (sqlc.narg('kind')::text IS NULL OR kind = sqlc.narg('kind')::text)
  AND (sqlc.narg('state')::text IS NULL OR sqlc.narg('state')::text = CASE
        WHEN revoked_at IS NOT NULL THEN 'REVOKED'
        WHEN redeemed_at IS NOT NULL THEN 'REDEEMED'
        WHEN expires_at <= @now::timestamptz THEN 'EXPIRED'
        ELSE 'ACTIVE' END)
ORDER BY minted_at DESC, id DESC
LIMIT @max_rows;

-- name: RevokeActiveToken :one
-- Revokes the token only while it is ACTIVE at @now; no row when it is not.
UPDATE ob_token SET revoked_at = @now::timestamptz, revoked_by = @revoked_by
WHERE id = @id AND revoked_at IS NULL AND redeemed_at IS NULL AND expires_at > @now::timestamptz
RETURNING *;

-- name: LockTokenByHash :one
-- The redeem's first step: the token row, locked until the transaction ends, so a
-- parallel second redeem waits here and then reads it REDEEMED.
SELECT * FROM ob_token WHERE token_hash = @token_hash FOR UPDATE;

-- name: MarkRedeemed :one
-- The redeem's last step, inside the transaction that holds the row's lock.
UPDATE ob_token SET redeemed_at = @now::timestamptz, peer_id = @peer_id, peer_name = @peer_name,
                    register_token_id = sqlc.narg('register_token_id')
WHERE id = @id AND redeemed_at IS NULL AND revoked_at IS NULL
RETURNING *;

-- name: ListAdoptable :many
-- The PERSON hand-over's work (internal/adopt): redeemed PERSON tokens whose
-- register token is not yet followed through, neither revoked nor older than
-- @since (the 30-day window), oldest first.
SELECT * FROM ob_token
WHERE kind = 'PERSON'
  AND redeemed_at IS NOT NULL
  AND adopted_at IS NULL
  AND revoked_at IS NULL
  AND redeemed_at > @since::timestamptz
  AND register_token_id IS NOT NULL
  AND peer_id IS NOT NULL
ORDER BY redeemed_at, id
LIMIT @max_rows;

-- name: MarkAdopted :one
-- Ends the hand-over of a PERSON token: adopted_user_id is the user who
-- registered, null when the peer could not be handed over (the audit says why).
UPDATE ob_token SET adopted_at = @now::timestamptz, adopted_user_id = sqlc.narg('adopted_user_id')
WHERE id = @id AND adopted_at IS NULL
RETURNING *;

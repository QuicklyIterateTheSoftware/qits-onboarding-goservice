-- name: InsertSigningKeyIfAbsent :exec
-- The first task to start stores its fresh key; every other insert does nothing.
INSERT INTO ob_signing_key (id, seed, created_at) VALUES (1, @seed, @created_at)
ON CONFLICT (id) DO NOTHING;

-- name: GetSigningKey :one
SELECT seed FROM ob_signing_key WHERE id = 1;

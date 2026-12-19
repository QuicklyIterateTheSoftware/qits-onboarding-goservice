-- name: InsertAudit :exec
INSERT INTO ob_audit (id, at, actor, roles, operation, token_id, token_hint, kind, outcome, reason, peer_id, detail)
VALUES (@id, @at, @actor, @roles, @operation, sqlc.narg('token_id'), sqlc.narg('token_hint'), sqlc.narg('kind'),
        @outcome, sqlc.narg('reason'), sqlc.narg('peer_id'), sqlc.narg('detail'));

-- name: ListAudit :many
SELECT * FROM ob_audit
WHERE (sqlc.narg('token_id')::uuid IS NULL OR token_id = sqlc.narg('token_id')::uuid)
ORDER BY at DESC, id DESC
LIMIT @max_rows;

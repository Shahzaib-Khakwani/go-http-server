-- name: CreateChirp :one
INSERT INTO chirpss (id, created_at, updated_at, body, user_id)
VALUES (
    gen_random_uuid(),
    NOW(),
    NOW(),
    $1,
    $2
)
RETURNING *;

-- name: Getchirpss :many
SELECT * FROM chirpss ORDER BY created_at DESC;

-- name: GetChirp :one
SELECT * FROM chirpss WHERE id = $1;

-- name: DeleteChirp :exec
DELETE FROM chirpss WHERE id = $1;

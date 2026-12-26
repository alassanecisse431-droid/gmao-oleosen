-- Documents joints (fiches techniques, photos, PDF...) : stockés dans PostgreSQL, donc inclus dans les sauvegardes.
CREATE TABLE files (
    id          TEXT PRIMARY KEY,
    name        TEXT NOT NULL,
    mime        TEXT NOT NULL,
    size        INT  NOT NULL,
    data        BYTEA NOT NULL,
    uploaded_by INT REFERENCES users(id) ON DELETE SET NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
